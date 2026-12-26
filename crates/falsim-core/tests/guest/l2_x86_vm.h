/*
 * What the L2 KVM test programs share: a VM with 2 MiB of RAM, an in-kernel
 * irqchip and PIT, and vCPUs that start in 64-bit long mode on an identity
 * map which also covers the LAPIC page.
 */
#ifndef L2_X86_VM_H
#define L2_X86_VM_H

#include <errno.h>
#include <fcntl.h>
#include <linux/kvm.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>

#define L2_RAM_SIZE (2U << 20)
#define GPA_PML4    0x001000ULL
#define GPA_PDPT    0x002000ULL
#define GPA_PD_LOW  0x003000ULL
#define GPA_PD_APIC 0x005000ULL
#define GPA_GDT     0x006000ULL
#define GPA_IDT     0x007000ULL
/* The first vCPU's stack; each later one's is a page below the last. */
#define GPA_STACK   0x00f000ULL
#define GPA_CODE    0x010000ULL
#define GPA_ISR     0x011000ULL
#define GPA_DATA    0x020000ULL

#define PORT_MARK   0xe9
#define PORT_EXIT   0xf4

struct l2_cpuid {
    struct kvm_cpuid2 hdr;
    struct kvm_cpuid_entry2 entries[256];
};

struct l2_vm {
    int kvm;
    int fd;
    uint8_t *ram;
    struct l2_cpuid cpuid;
};

struct l2_vcpu {
    int fd;
    struct kvm_run *run;
};

static inline void die(const char *msg) {
    fprintf(stderr, "%s FAIL: %s (errno=%d: %s)\n", program_invocation_short_name, msg,
            errno, strerror(errno));
    exit(1);
}

static inline void l2_write_idt_gate(uint8_t *ram, unsigned vec, uint64_t handler) {
    uint8_t *e = ram + GPA_IDT + (size_t)vec * 16;
    uint16_t off_lo = (uint16_t)(handler & 0xffffU);
    uint16_t sel = 0x08;
    uint8_t ist = 0;
    uint8_t type_attr = 0x8e; /* Present, DPL=0, 64-bit interrupt gate */
    uint16_t off_mid = (uint16_t)((handler >> 16) & 0xffffU);
    uint32_t off_hi = (uint32_t)(handler >> 32);
    uint32_t zero = 0;

    memcpy(e + 0, &off_lo, 2);
    memcpy(e + 2, &sel, 2);
    e[4] = ist;
    e[5] = type_attr;
    memcpy(e + 6, &off_mid, 2);
    memcpy(e + 8, &off_hi, 4);
    memcpy(e + 12, &zero, 4);
}

static inline void l2_setup_tables(uint8_t *ram) {
    uint64_t *pml4 = (uint64_t *)(ram + GPA_PML4);
    uint64_t *pdpt = (uint64_t *)(ram + GPA_PDPT);
    uint64_t *pd_low = (uint64_t *)(ram + GPA_PD_LOW);
    uint64_t *pd_apic = (uint64_t *)(ram + GPA_PD_APIC);
    uint64_t *gdt = (uint64_t *)(ram + GPA_GDT);

    /* Identity map 0..2 MiB (2 MiB huge page) and 0xfee00000..0xfef00000 (LAPIC MMIO). */
    pml4[0] = GPA_PDPT | 0x03ULL;
    pdpt[0] = GPA_PD_LOW | 0x03ULL;
    pd_low[0] = 0x00000000ULL | 0x83ULL; /* P | RW | PS */

    /* 0xfee00000 is in PDPT[3] (3 GiB..4 GiB), PD entry (0x3ee00000 >> 21) = 503. */
    pdpt[3] = GPA_PD_APIC | 0x03ULL;
    pd_apic[503] = 0xfee00000ULL | 0x9bULL; /* P | RW | PWT | PCD | PS */

    /* Minimal 64-bit GDT: null, 64-bit code (0x08), data (0x10). */
    gdt[0] = 0;
    gdt[1] = 0x00af9a000000ffffULL;
    gdt[2] = 0x00cf92000000ffffULL;
}

/* Opens /dev/kvm and reads the CPUID it supports. */
static inline void l2_open_kvm(struct l2_vm *vm) {
    vm->kvm = open("/dev/kvm", O_RDWR | O_CLOEXEC);
    if (vm->kvm < 0)
        die("open /dev/kvm");
    if (ioctl(vm->kvm, KVM_GET_API_VERSION, 0) != 12)
        die("KVM_GET_API_VERSION != 12");

    memset(&vm->cpuid, 0, sizeof(vm->cpuid));
    vm->cpuid.hdr.nent = 256;
    if (ioctl(vm->kvm, KVM_GET_SUPPORTED_CPUID, &vm->cpuid.hdr) < 0)
        die("KVM_GET_SUPPORTED_CPUID");
}

static inline void l2_create_vm(struct l2_vm *vm) {
    vm->fd = ioctl(vm->kvm, KVM_CREATE_VM, 0);
    if (vm->fd < 0)
        die("KVM_CREATE_VM");

    if (ioctl(vm->fd, KVM_SET_TSS_ADDR, 0xfffbd000UL) < 0)
        die("KVM_SET_TSS_ADDR");
    if (ioctl(vm->fd, KVM_CREATE_IRQCHIP, 0) < 0)
        die("KVM_CREATE_IRQCHIP");
    struct kvm_pit_config pit = { .flags = KVM_PIT_SPEAKER_DUMMY };
    if (ioctl(vm->fd, KVM_CREATE_PIT2, &pit) < 0)
        die("KVM_CREATE_PIT2");

    vm->ram = mmap(NULL, L2_RAM_SIZE, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (vm->ram == MAP_FAILED)
        die("mmap L2 RAM");
    memset(vm->ram, 0, L2_RAM_SIZE);

    struct kvm_userspace_memory_region region = {
        .slot = 0,
        .flags = 0,
        .guest_phys_addr = 0,
        .memory_size = L2_RAM_SIZE,
        .userspace_addr = (uint64_t)(uintptr_t)vm->ram,
    };
    if (ioctl(vm->fd, KVM_SET_USER_MEMORY_REGION, &region) < 0)
        die("KVM_SET_USER_MEMORY_REGION");

    l2_setup_tables(vm->ram);
}

/* Creates vCPU `id`, runnable in long mode at `rip`. */
static inline struct l2_vcpu l2_create_vcpu(struct l2_vm *vm, unsigned id, uint64_t rip) {
    struct l2_vcpu vcpu;

    vcpu.fd = ioctl(vm->fd, KVM_CREATE_VCPU, id);
    if (vcpu.fd < 0)
        die("KVM_CREATE_VCPU");
    if (ioctl(vcpu.fd, KVM_SET_CPUID2, &vm->cpuid.hdr) < 0)
        die("KVM_SET_CPUID2");

    struct kvm_sregs sregs;
    if (ioctl(vcpu.fd, KVM_GET_SREGS, &sregs) < 0)
        die("KVM_GET_SREGS");
    sregs.cr3 = GPA_PML4;
    sregs.cr4 = (1ULL << 5); /* PAE */
    sregs.cr0 = (1ULL << 0) | (1ULL << 31); /* PE | PG */
    sregs.efer = (1ULL << 8) | (1ULL << 10); /* LME | LMA */
    sregs.gdt.base = GPA_GDT;
    sregs.gdt.limit = 23;
    sregs.idt.base = GPA_IDT;
    sregs.idt.limit = 0xfff;
    memset(&sregs.cs, 0, sizeof(sregs.cs));
    sregs.cs.selector = 0x08;
    sregs.cs.type = 11;
    sregs.cs.present = 1;
    sregs.cs.s = 1;
    sregs.cs.l = 1;
    sregs.cs.g = 1;
    sregs.cs.limit = 0xffffffffU;
    struct kvm_segment data_seg = {
        .base = 0,
        .limit = 0xffffffffU,
        .selector = 0x10,
        .type = 3,
        .present = 1,
        .s = 1,
        .db = 1,
        .g = 1,
    };
    sregs.ds = data_seg;
    sregs.es = data_seg;
    sregs.fs = data_seg;
    sregs.gs = data_seg;
    sregs.ss = data_seg;
    if (ioctl(vcpu.fd, KVM_SET_SREGS, &sregs) < 0)
        die("KVM_SET_SREGS");

    struct kvm_regs regs;
    memset(&regs, 0, sizeof(regs));
    regs.rflags = 0x2;
    regs.rip = rip;
    regs.rsp = GPA_STACK - id * 0x1000ULL;
    if (ioctl(vcpu.fd, KVM_SET_REGS, &regs) < 0)
        die("KVM_SET_REGS");

    /* With an in-kernel irqchip, all but the first vCPU wait for a SIPI. */
    struct kvm_mp_state mp = { .mp_state = KVM_MP_STATE_RUNNABLE };
    if (ioctl(vcpu.fd, KVM_SET_MP_STATE, &mp) < 0)
        die("KVM_SET_MP_STATE");

    int run_size = ioctl(vm->kvm, KVM_GET_VCPU_MMAP_SIZE, 0);
    if (run_size < 0)
        die("KVM_GET_VCPU_MMAP_SIZE");
    vcpu.run = mmap(NULL, (size_t)run_size, PROT_READ | PROT_WRITE, MAP_SHARED, vcpu.fd, 0);
    if (vcpu.run == MAP_FAILED)
        die("mmap kvm_run");
    return vcpu;
}

/*
 * Runs a vCPU until it writes to PORT_EXIT or halts for good. Prints each
 * byte it writes to PORT_MARK, and returns how many there were.
 */
static inline int l2_run_to_exit(struct l2_vcpu *vcpu) {
    struct kvm_run *run = vcpu->run;
    int marks = 0;

    for (;;) {
        if (ioctl(vcpu->fd, KVM_RUN, 0) < 0) {
            if (errno == EINTR)
                continue;
            die("KVM_RUN");
        }
        switch (run->exit_reason) {
        case KVM_EXIT_IO: {
            uint8_t val = *((uint8_t *)run + run->io.data_offset);
            if (run->io.direction != KVM_EXIT_IO_OUT)
                die("unexpected port read");
            if (run->io.port == PORT_EXIT)
                return marks;
            if (run->io.port != PORT_MARK)
                die("write to an unexpected port");
            marks++;
            printf("L2_IO_MARK=0x%02x\n", val);
            fflush(stdout);
            break;
        }
        case KVM_EXIT_HLT:
            return marks;
        case KVM_EXIT_INTR:
            break;
        default:
            fprintf(stderr, "unexpected KVM_EXIT reason=%u\n", run->exit_reason);
            exit(1);
        }
    }
}

#endif
