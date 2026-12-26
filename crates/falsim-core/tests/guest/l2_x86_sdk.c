/*
 * An L2 guest that uses the SDK of the node it runs in, through the
 * hypercalls of guest/linux/falsim_l2.h: it counts a probe in the node's
 * coverage region, and writes to the node's /dev/falsim and
 * /dev/falsim-stdout. The VMM, which is this program, does nothing for it.
 */
#define _GNU_SOURCE
#include <falsim.h>
#include <falsim_l2.h>
#include <linux/kvm_para.h>

#include "l2_x86_vm.h"

#define L2_HITS     1000U
#define HUGE_PAGE   (2ULL << 20)
/* Tables for the region, which is above what l2_setup_tables() maps. */
#define GPA_PDPT_COV 0x008000ULL
#define GPA_PD_COV   0x009000ULL

/* Makes the hypercall in the registers, then exits. */
extern const uint8_t l2_vmcall[], l2_vmcall_end[];
extern const uint8_t l2_vmmcall[], l2_vmmcall_end[];
/* Adds one to the counter at RDI, RCX times, then exits. */
extern const uint8_t l2_count[], l2_count_end[];

__asm__(
    ".pushsection .rodata\n"
    "l2_vmcall:\n"
    "    vmcall\n"
    "    outb %al, $0xf4\n"
    "l2_vmcall_end:\n"
    "l2_vmmcall:\n"
    "    vmmcall\n"
    "    outb %al, $0xf4\n"
    "l2_vmmcall_end:\n"
    "l2_count:\n"
    "1:  lock incq (%rdi)\n"
    "    decq %rcx\n"
    "    jnz 1b\n"
    "    outb %al, $0xf4\n"
    "l2_count_end:\n"
    ".popsection\n");

_Static_assert(PORT_EXIT == 0xf4, "the L2 programs spell it out");
_Static_assert(FALSIM_L2_COVERAGE_SIZE == FALSIM_COV_SIZE, "the region is mapped whole");

static bool is_amd(const struct l2_vm *vm) {
    for (unsigned i = 0; i < vm->cpuid.hdr.nent; i++)
        if (vm->cpuid.entries[i].function == 0)
            return memcmp(&vm->cpuid.entries[i].ebx, "Auth", 4) == 0;
    die("no CPUID leaf 0");
    return false;
}

/* Runs `code` in the guest with the registers of `regs`, and gives them back. */
static void run_code(struct l2_vm *vm, struct l2_vcpu *vcpu, const uint8_t *code,
                     const uint8_t *end, struct kvm_regs *regs) {
    memcpy(vm->ram + GPA_CODE, code, (size_t)(end - code));
    regs->rflags = 0x2;
    regs->rip = GPA_CODE;
    regs->rsp = GPA_STACK;
    if (ioctl(vcpu->fd, KVM_SET_REGS, regs) < 0)
        die("KVM_SET_REGS");
    l2_run_to_exit(vcpu);
    if (ioctl(vcpu->fd, KVM_GET_REGS, regs) < 0)
        die("KVM_GET_REGS");
}

static int64_t hypercall(struct l2_vm *vm, struct l2_vcpu *vcpu, uint64_t nr, uint64_t a0,
                         uint64_t a1, uint64_t a2) {
    struct kvm_regs regs = { .rax = nr, .rbx = a0, .rcx = a1, .rdx = a2 };
    if (is_amd(vm))
        run_code(vm, vcpu, l2_vmmcall, l2_vmmcall_end, &regs);
    else
        run_code(vm, vcpu, l2_vmcall, l2_vmcall_end, &regs);
    return (int64_t)regs.rax;
}

static void expect(const char *what, int64_t got, int64_t want) {
    if (got == want)
        return;
    fprintf(stderr, "%s returned %lld, not %lld\n", what, (long long)got, (long long)want);
    exit(1);
}

static int64_t write_line(struct l2_vm *vm, struct l2_vcpu *vcpu, uint64_t stream,
                          const char *line) {
    strcpy((char *)vm->ram + GPA_DATA, line);
    return hypercall(vm, vcpu, FALSIM_L2_HC_WRITE, stream, GPA_DATA, strlen(line));
}

/* Maps `len` bytes at `gpa` where they are, in the guest's own tables. */
static void map_identity(struct l2_vm *vm, uint64_t gpa, uint64_t len) {
    uint64_t *pml4 = (uint64_t *)(vm->ram + GPA_PML4);
    uint64_t *pdpt = (uint64_t *)(vm->ram + GPA_PDPT_COV);
    uint64_t *pd = (uint64_t *)(vm->ram + GPA_PD_COV);

    if (gpa % HUGE_PAGE != 0 || (gpa >> 39) == 0)
        die("the region is at an address this program cannot map");
    pml4[(gpa >> 39) & 511] = GPA_PDPT_COV | 0x03ULL;
    pdpt[(gpa >> 30) & 511] = GPA_PD_COV | 0x03ULL;
    for (uint64_t at = gpa; at < gpa + len; at += HUGE_PAGE)
        pd[(at >> 21) & 511] = at | 0x83ULL;
}

int main(void) {
    struct l2_vm vm;
    l2_open_kvm(&vm);
    l2_create_vm(&vm);
    struct l2_vcpu vcpu = l2_create_vcpu(&vm, 0, GPA_CODE);

    /* The site is the node's, hit once here, and then by the guest. */
    FALSIM_PROBE("l2_sdk_probe");
    unsigned char *cov = falsim_cov();
    if (!cov)
        die("this node has no coverage region");
    unsigned char *site =
        falsim_site(cov, falsim_hash("l2_sdk_probe"), "l2_sdk_probe", FALSIM_KIND_PROBE);
    uint64_t *hits = (uint64_t *)(site + FALSIM_SITE_HITS);

    int64_t gpa = hypercall(&vm, &vcpu, FALSIM_L2_HC_COVERAGE, 0, 0, 0);
    if (gpa <= 0)
        expect("the coverage hypercall", gpa, 1);
    expect("a second coverage hypercall",
           hypercall(&vm, &vcpu, FALSIM_L2_HC_COVERAGE, 0, 0, 0), gpa);
    map_identity(&vm, (uint64_t)gpa, FALSIM_L2_COVERAGE_SIZE);
    struct kvm_regs regs = {
        .rcx = L2_HITS,
        .rdi = (uint64_t)gpa + (uint64_t)((unsigned char *)hits - cov),
    };
    run_code(&vm, &vcpu, l2_count, l2_count_end, &regs);
    if (__atomic_load_n(hits, __ATOMIC_ACQUIRE) != 1 + L2_HITS)
        die("the guest's hits did not reach the node's coverage region");

    expect("a mark", write_line(&vm, &vcpu, FALSIM_L2_MARK, "falsim-sdk 1 sometimes hit l2_sdk_mark"), 0);
    expect("output", write_line(&vm, &vcpu, FALSIM_L2_STDOUT, "L2_SAYS_HELLO\n"), 0);
    expect("a schedule point", hypercall(&vm, &vcpu, FALSIM_L2_HC_WRITE, FALSIM_L2_MARK, 0, 0), 0);
    expect("a write to no device", write_line(&vm, &vcpu, 9, "x"), -KVM_EINVAL);
    expect("a write that is too long",
           hypercall(&vm, &vcpu, FALSIM_L2_HC_WRITE, FALSIM_L2_MARK, GPA_DATA,
                     FALSIM_L2_WRITE_MAX + 1),
           -KVM_E2BIG);
    expect("a write of memory the guest has not",
           hypercall(&vm, &vcpu, FALSIM_L2_HC_WRITE, FALSIM_L2_MARK, 1ULL << 32, 1), -KVM_EFAULT);
    expect("the hypercall after the last",
           hypercall(&vm, &vcpu, FALSIM_L2_HC_WRITE + 1, 0, 0, 0), -KVM_ENOSYS);

    printf("L2_X86_SDK_OK gpa=%#llx\n", (unsigned long long)gpa);
    return 0;
}
