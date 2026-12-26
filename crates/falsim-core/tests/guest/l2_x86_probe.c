/*
 * Minimal x86_64 L2 KVM determinism probe run inside an L1 Falsim with
 * `nested_kvm=true`. Exercises:
 *   1. KVM_GET_SUPPORTED_CPUID determinism (TSC + TSC_DEADLINE advertised;
 *      RDRAND, RDSEED, VMX, SVM, and PMU hidden).
 *   2. KVM_CREATE_IRQCHIP + KVM_CREATE_PIT2 + 64-bit long mode L2 guest.
 *   3. Trapped L2 RDTSC across I/O exits (monotonic & deterministic 1 GHz).
 *   4. L2 LAPIC one-shot timer (50 ms) + HLT -> L1 hrtimer -> L0 virtual time
 *      fast-forward -> vector 0x30 IRQ delivery into L2 IDT.
 *   5. KVM_GET_CLOCK monotonic deterministic delta.
 */
#define _GNU_SOURCE
#include "l2_x86_vm.h"

static void emit_l2_code(uint8_t *ram) {
    /*
     * Main L2 payload at GPA_CODE (0x10000):
     *   rdtsc
     *   shl rdx, 32; or rax, rdx
     *   mov [0x20000], rax          ; t0
     *   mov al, 0x41; out 0xe9, al  ; IO exit marker
     *   rdtsc
     *   shl rdx, 32; or rax, rdx
     *   mov [0x20008], rax          ; t1
     *   mov edi, 0xfee00000         ; LAPIC base
     *   mov dword [rdi+0x0f0], 0x1ff       ; SVR enable + spurious 0xff
     *   mov dword [rdi+0x3e0], 0x0b        ; divide config = 1
     *   mov dword [rdi+0x320], 0x30        ; LVT timer = one-shot vector 0x30
     *   mov dword [rdi+0x380], 50000000    ; initial count = 50 ms at 1 GHz
     *   sti
     *   hlt
     *   cli
     *   rdtsc
     *   shl rdx, 32; or rax, rdx
     *   mov [0x20010], rax          ; t2
     *   xor eax, eax; out 0xf4, al  ; clean exit
     *   hlt
     */
    static const uint8_t main_code[] = {
        /* rdtsc; shl rdx, 32; or rax, rdx */
        0x0f, 0x31,
        0x48, 0xc1, 0xe2, 0x20,
        0x48, 0x09, 0xd0,
        /* mov rbx, 0x20000; mov [rbx], rax */
        0x48, 0xc7, 0xc3, 0x00, 0x00, 0x02, 0x00,
        0x48, 0x89, 0x03,
        /* mov al, 0x41; out 0xe9, al */
        0xb0, 0x41,
        0xe6, PORT_MARK,
        /* rdtsc; shl rdx, 32; or rax, rdx; mov [rbx+8], rax */
        0x0f, 0x31,
        0x48, 0xc1, 0xe2, 0x20,
        0x48, 0x09, 0xd0,
        0x48, 0x89, 0x43, 0x08,
        /* mov ecx, 0x10 (MSR_IA32_TSC); rdmsr; shl rdx, 32; or rax, rdx; mov [rbx+0x28], rax */
        0xb9, 0x10, 0x00, 0x00, 0x00,
        0x0f, 0x32,
        0x48, 0xc1, 0xe2, 0x20,
        0x48, 0x09, 0xd0,
        0x48, 0x89, 0x43, 0x28,
        /* mov edi, 0xfee00000 */
        0xbf, 0x00, 0x00, 0xe0, 0xfe,
        /* mov dword [rdi+0x0f0], 0x1ff */
        0xc7, 0x87, 0xf0, 0x00, 0x00, 0x00, 0xff, 0x01, 0x00, 0x00,
        /* mov dword [rdi+0x3e0], 0x0b */
        0xc7, 0x87, 0xe0, 0x03, 0x00, 0x00, 0x0b, 0x00, 0x00, 0x00,
        /* mov dword [rdi+0x320], 0x30 */
        0xc7, 0x87, 0x20, 0x03, 0x00, 0x00, 0x30, 0x00, 0x00, 0x00,
        /* mov dword [rdi+0x380], 50000000 (0x02faf080) */
        0xc7, 0x87, 0x80, 0x03, 0x00, 0x00, 0x80, 0xf0, 0xfa, 0x02,
        /* sti; hlt; cli */
        0xfb,
        0xf4,
        0xfa,
        /* rdtsc; shl rdx, 32; or rax, rdx; mov [rbx+16], rax */
        0x0f, 0x31,
        0x48, 0xc1, 0xe2, 0x20,
        0x48, 0x09, 0xd0,
        0x48, 0x89, 0x43, 0x10,
        /* xor eax, eax; out 0xf4, al; hlt */
        0x31, 0xc0,
        0xe6, PORT_EXIT,
        0xf4,
    };

    /*
     * Vector 0x30 ISR at GPA_ISR (0x11000):
     *   push rax; push rdi
     *   mov edi, 0x20020
     *   inc qword [rdi]
     *   mov edi, 0xfee000b0
     *   mov dword [rdi], 0          ; LAPIC EOI
     *   pop rdi; pop rax
     *   iretq
     */
    static const uint8_t isr_code[] = {
        0x50,
        0x57,
        0xbf, 0x20, 0x00, 0x02, 0x00,
        0x48, 0xff, 0x07,
        0xbf, 0xb0, 0x00, 0xe0, 0xfe,
        0xc7, 0x07, 0x00, 0x00, 0x00, 0x00,
        0x5f,
        0x58,
        0x48, 0xcf,
    };

    memcpy(ram + GPA_CODE, main_code, sizeof(main_code));
    memcpy(ram + GPA_ISR, isr_code, sizeof(isr_code));
}

/* Checks supported CPUID determinism guarantees from L1 KVM. */
static void check_supported_cpuid(const struct l2_cpuid *cpuid) {
    bool has_tsc = false;
    bool has_tsc_deadline = false;
    for (uint32_t i = 0; i < cpuid->hdr.nent; i++) {
        const struct kvm_cpuid_entry2 *e = &cpuid->entries[i];
        if (e->function == 1 && e->index == 0) {
            has_tsc = (e->edx & (1U << 4)) != 0;
            has_tsc_deadline = (e->ecx & (1U << 24)) != 0;
            if (e->ecx & (1U << 30))
                die("L1 KVM advertised RDRAND in supported CPUID");
            if (e->ecx & (1U << 5))
                die("L1 KVM advertised VMX in supported CPUID");
        } else if (e->function == 7 && e->index == 0) {
            if (e->ebx & (1U << 18))
                die("L1 KVM advertised RDSEED in supported CPUID");
        } else if (e->function == 0x80000001U && e->index == 0) {
            if (e->ecx & (1U << 2))
                die("L1 KVM advertised SVM in supported CPUID");
        }
    }
    if (!has_tsc || !has_tsc_deadline)
        die("L1 KVM did not advertise emulated TSC + TSC_DEADLINE_TIMER");
    printf("L2_CPUID_OK\n");
    fflush(stdout);
}

int main(void) {
    struct l2_vm vm;
    l2_open_kvm(&vm);
    check_supported_cpuid(&vm.cpuid);

    l2_create_vm(&vm);
    uint8_t *ram = vm.ram;
    emit_l2_code(ram);
    l2_write_idt_gate(ram, 0x30, GPA_ISR);
    struct l2_vcpu vcpu = l2_create_vcpu(&vm, 0, GPA_CODE);

    struct kvm_clock_data clk0 = {0}, clk1 = {0};
    if (ioctl(vm.fd, KVM_GET_CLOCK, &clk0) < 0)
        die("KVM_GET_CLOCK before");

    if (l2_run_to_exit(&vcpu) != 1)
        die("L2 guest did not complete cleanly");

    if (ioctl(vm.fd, KVM_GET_CLOCK, &clk1) < 0)
        die("KVM_GET_CLOCK after");

    uint64_t t0 = 0, t1 = 0, t2 = 0, irqs = 0, msr_tsc = 0;
    memcpy(&t0, ram + GPA_DATA + 0, 8);
    memcpy(&t1, ram + GPA_DATA + 8, 8);
    memcpy(&t2, ram + GPA_DATA + 16, 8);
    memcpy(&irqs, ram + GPA_DATA + 32, 8);
    memcpy(&msr_tsc, ram + GPA_DATA + 40, 8);

    uint64_t dt_io = t1 - t0;
    uint64_t dt_timer = t2 - t1;
    uint64_t dt_clk = clk1.clock - clk0.clock;

    printf("L2_TSC_T0=%llu\n", (unsigned long long)t0);
    printf("L2_TSC_T1=%llu\n", (unsigned long long)t1);
    printf("L2_MSR_TSC=%llu\n", (unsigned long long)msr_tsc);
    printf("L2_TSC_T2=%llu\n", (unsigned long long)t2);
    printf("L2_TSC_DT_IO=%llu\n", (unsigned long long)dt_io);
    printf("L2_TSC_DT_TIMER=%llu\n", (unsigned long long)dt_timer);
    printf("L2_KVMCLOCK_DT=%llu\n", (unsigned long long)dt_clk);
    printf("L2_IRQ_COUNT=%llu\n", (unsigned long long)irqs);

    if (t1 <= t0)
        die("L2 RDTSC did not advance across IO exit");
    if (msr_tsc < t1 || msr_tsc > t2)
        die("L2 RDMSR(MSR_IA32_TSC) not consistent with emulated TSC");
    if (irqs != 1)
        die("L2 LAPIC timer interrupt count != 1");
    if (dt_timer < 45000000ULL)
        die("L2 RDTSC did not advance by ~50 ms across LAPIC timer HLT");
    if (dt_clk < 45000000ULL)
        die("KVM_GET_CLOCK did not advance by ~50 ms");

    printf("L2_X86_PROBE_OK\n");
    fflush(stdout);
    return 0;
}
