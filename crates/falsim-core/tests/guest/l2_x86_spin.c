/*
 * L2 guests that wait by spinning, run inside an L1 Falsim with
 * `nested_kvm=true`. An L2 loop makes no exit to Falsim's monitor, so unless
 * L1 KVM steps in, virtual time stands still and nothing else in the node
 * ever runs:
 *   1. One vCPU spins until an L1 thread, asleep at first, stores a flag.
 *   2. Two vCPUs pass a turn back and forth, each spinning for its own.
 *   3. As 1, in a VM whose VMM asked for no exits on PAUSE.
 */
#define _GNU_SOURCE
#include <pthread.h>
#include <time.h>

#include "l2_x86_vm.h"

#define FLAG_DELAY_NS 20000000L
#define TURNS         200U

/* The L2 programs' shared words, from GPA_DATA. */
struct l2_shared {
    uint32_t started;
    uint32_t flag;
    uint32_t turn;
};

/* mov [started], 1; then spin with PAUSE until [flag] is set; exit. */
extern const uint8_t l2_wait_flag[], l2_wait_flag_end[];
/* vCPU EDI of two takes every other turn, up to TURNS of them; exit. */
extern const uint8_t l2_take_turns[], l2_take_turns_end[];

__asm__(
    ".pushsection .rodata\n"
    "l2_wait_flag:\n"
    "    movl $1, 0x20000\n"
    "1:  pause\n"
    "    cmpl $0, 0x20004\n"
    "    je 1b\n"
    "    xorl %eax, %eax\n"
    "    outb %al, $0xf4\n"
    "    hlt\n"
    "l2_wait_flag_end:\n"
    "l2_take_turns:\n"
    "1:  movl 0x20008, %eax\n"
    "    cmpl $200, %eax\n"
    "    jae 3f\n"
    "    movl %eax, %edx\n"
    "    andl $1, %edx\n"
    "    cmpl %edi, %edx\n"
    "    je 2f\n"
    "    pause\n"
    "    jmp 1b\n"
    "2:  incl %eax\n"
    "    movl %eax, 0x20008\n"
    "    jmp 1b\n"
    "3:  xorl %eax, %eax\n"
    "    outb %al, $0xf4\n"
    "    hlt\n"
    "l2_take_turns_end:\n"
    ".popsection\n");

_Static_assert(GPA_DATA == 0x20000 && TURNS == 200 && PORT_EXIT == 0xf4,
               "the L2 programs spell these out");

static uint64_t now_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) < 0)
        die("clock_gettime");
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static struct l2_shared *shared_of(struct l2_vm *vm) {
    return (struct l2_shared *)(vm->ram + GPA_DATA);
}

static void *run_vcpu(void *vcpu) {
    l2_run_to_exit(vcpu);
    return NULL;
}

static pthread_t spawn_vcpu(struct l2_vcpu *vcpu) {
    pthread_t thread;
    if ((errno = pthread_create(&thread, NULL, run_vcpu, vcpu)) != 0)
        die("pthread_create");
    return thread;
}

static void join(pthread_t thread) {
    if ((errno = pthread_join(thread, NULL)) != 0)
        die("pthread_join");
}

static void wait_for_an_l1_thread(const char *name, bool ask_for_no_exits) {
    struct l2_vm vm;
    l2_open_kvm(&vm);
    l2_create_vm(&vm);

    if (ask_for_no_exits) {
        struct kvm_enable_cap cap = {
            .cap = KVM_CAP_X86_DISABLE_EXITS,
            .args = { KVM_X86_DISABLE_EXITS_PAUSE },
        };
        int offered = ioctl(vm.fd, KVM_CHECK_EXTENSION, KVM_CAP_X86_DISABLE_EXITS);
        if (offered != 0)
            die("L1 KVM offers to run an inner guest with exits disabled");
        if (ioctl(vm.fd, KVM_ENABLE_CAP, &cap) == 0)
            die("L1 KVM agreed to run an inner guest with exits disabled");
    }

    memcpy(vm.ram + GPA_CODE, l2_wait_flag, (size_t)(l2_wait_flag_end - l2_wait_flag));
    struct l2_vcpu vcpu = l2_create_vcpu(&vm, 0, GPA_CODE);
    struct l2_shared *shared = shared_of(&vm);

    uint64_t start = now_ns();
    pthread_t thread = spawn_vcpu(&vcpu);
    struct timespec delay = { .tv_nsec = FLAG_DELAY_NS };
    if (nanosleep(&delay, NULL) < 0)
        die("nanosleep");
    if (__atomic_load_n(&shared->started, __ATOMIC_ACQUIRE) != 1)
        die("the vCPU had not started to spin when the sleep ended");
    __atomic_store_n(&shared->flag, 1, __ATOMIC_RELEASE);
    join(thread);
    printf("%s_NS=%llu\n", name, (unsigned long long)(now_ns() - start));
    fflush(stdout);
}

static void take_turns(void) {
    struct l2_vm vm;
    l2_open_kvm(&vm);
    l2_create_vm(&vm);
    memcpy(vm.ram + GPA_CODE, l2_take_turns, (size_t)(l2_take_turns_end - l2_take_turns));

    struct l2_vcpu vcpus[2];
    for (unsigned id = 0; id < 2; id++) {
        struct kvm_regs regs;
        vcpus[id] = l2_create_vcpu(&vm, id, GPA_CODE);
        if (ioctl(vcpus[id].fd, KVM_GET_REGS, &regs) < 0)
            die("KVM_GET_REGS");
        regs.rdi = id;
        if (ioctl(vcpus[id].fd, KVM_SET_REGS, &regs) < 0)
            die("KVM_SET_REGS");
    }

    uint64_t start = now_ns();
    pthread_t threads[2] = { spawn_vcpu(&vcpus[0]), spawn_vcpu(&vcpus[1]) };
    join(threads[0]);
    join(threads[1]);
    if (shared_of(&vm)->turn != TURNS)
        die("the vCPUs stopped before the last turn");
    printf("L2_TURNS=%u L2_TURNS_NS=%llu\n", TURNS, (unsigned long long)(now_ns() - start));
    fflush(stdout);
}

int main(void) {
    wait_for_an_l1_thread("L2_WAIT", false);
    take_turns();
    wait_for_an_l1_thread("L2_WAIT_EXITS_REFUSED", true);
    printf("L2_X86_SPIN_OK\n");
    fflush(stdout);
    return 0;
}
