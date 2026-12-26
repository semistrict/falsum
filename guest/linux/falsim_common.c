// SPDX-License-Identifier: GPL-2.0
/*
 * Architecture-independent Falsim guest kernel support.
 *
 * Shared by both x86_64 (arch/x86/kernel/cpu/falsim.c) and ARM64
 * (arch/arm64/kernel/falsim.c): trace record emission, lockless I/O and
 * wakeup ring, kernel console, inspection worker, deterministic stalls,
 * virtual CPU count (falsum.cpus=), process/file/signal/syscall tracepoints,
 * and the lightweight recording char/TTY devices (/dev/falsim-stdout,
 * /dev/falsim-stderr, /dev/falsim, /dev/falsim-tty0..1).
 *
 * Interactive console I/O uses standard virtio-console (/dev/hvc0).
 */

#include <linux/atomic.h>
#include <linux/binfmts.h>
#include <linux/bitops.h>
#include <linux/clockchips.h>
#include <linux/console.h>
#include <linux/cpumask.h>
#include <linux/delay.h>
#include <linux/elf.h>
#include <linux/err.h>
#include <linux/falsim_l2.h>
#include <linux/fcntl.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/fs_struct.h>
#include <linux/futex.h>
#include <linux/hardirq.h>
#include <linux/init.h>
#include <linux/kstrtox.h>
#include <linux/miscdevice.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/namei.h>
#include <linux/net.h>
#include <linux/pid_namespace.h>
#include <linux/poll.h>
#include <linux/random.h>
#include <linux/reboot.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/sched/signal.h>
#include <linux/sched/task_stack.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/task_work.h>
#include <linux/tty.h>
#include <linux/tty_driver.h>
#include <linux/uaccess.h>
#include <linux/umh.h>
#ifdef CONFIG_UPROBES
#include <linux/unaligned.h>
#include <linux/uprobes.h>
#endif
#include <linux/wait.h>
#include <linux/workqueue.h>

#include <uapi/linux/sched/types.h>

#include <trace/events/sched.h>
#include <trace/events/signal.h>
#include <trace/events/syscalls.h>

#ifdef CONFIG_X86
#include <asm/cpufeatures.h>
#include <asm/msr.h>
#endif
#include <asm/hypervisor.h>
#include <asm/io.h>
#include <asm/syscall.h>
#include <asm/unistd.h>

#include "falsim_common.h"

struct falsim_shared falsim_shared __aligned(PAGE_SIZE);
static u8 falsim_buf[FALSIM_RECORD_MAX] __aligned(PAGE_SIZE);
u8 falsim_io_buf[FALSIM_IO_BUF_SIZE] __aligned(PAGE_SIZE);
struct falsim_syscall_cov falsim_syscall_cov __aligned(PAGE_SIZE);

/* Set once the platform is initialized, and read where tracing is off. */
bool falsim_running __ro_after_init;

void __init falsim_common_init_shared(void)
{
	u32 arch = 0;

#ifdef CONFIG_X86
	arch = FALSIM_SYSCALL_ARCH_X86_64;
#elif defined(CONFIG_ARM64)
	arch = FALSIM_SYSCALL_ARCH_ARM64;
#endif

	falsim_shared.interface = FALSIM_INTERFACE;
	falsim_shared.io_buf = __pa_symbol(falsim_io_buf);
	falsim_shared.io_size = FALSIM_IO_BUF_SIZE;

	falsim_syscall_cov.hdr.magic = FALSIM_SYSCALL_COV_MAGIC;
	falsim_syscall_cov.hdr.version = FALSIM_SYSCALL_COV_VERSION;
	falsim_syscall_cov.hdr.arch = arch;
	falsim_syscall_cov.hdr.l1_cap = FALSIM_SYSCALL_L1_CAP;
	falsim_syscall_cov.hdr.l2_cap = FALSIM_SYSCALL_L2_CAP;

	falsim_shared.syscall_cov_buf = __pa_symbol(&falsim_syscall_cov);
	falsim_shared.syscall_cov_size = sizeof(falsim_syscall_cov);
	falsim_shared.syscall_cov_arch = arch;
	/*
	 * Advertise supported optional trace/exit fast-path capabilities in
	 * the upper capability bitmask before PORT_SETUP. Older monitors never
	 * set the lower activation bits, so switch buffering stays disabled
	 * unless a capable monitor explicitly enables FALSIM_TRACE_FLAG_BUFFER_SWITCH
	 * during PORT_SETUP (#3019).
	 */
	falsim_shared.trace_flags = FALSIM_TRACE_CAP_BUFFER_SWITCH
#ifdef CONFIG_ARM64
				  | FALSIM_TRACE_CAP_DEFERRED_IRQ
#endif
				  ;
}

enum falsim_io_kind {
	FALSIM_IO_WRITE = 1,		/* data: u64 pos, u32 count */
	FALSIM_IO_READ_OPEN = 2,	/* data: path */
	FALSIM_IO_WRITE_OPEN = 3,	/* data: path */
	/*
	 * A thread made runnable. tid is the woken thread; ino and dev are
	 * 0; data: u32 the waking thread, 0 in an interrupt, and u8 how,
	 * one of enum falsim_wake_how. 4 is the monitor's, for records lost.
	 */
	FALSIM_IO_WAKE = 5,
	/*
	 * A context switch buffered without an exit when trace_flags has
	 * FALSIM_TRACE_FLAG_BUFFER_SWITCH set. tid is next->pid, dev is
	 * next->tgid, ino is falsim_shared.now, and data holds u16 flags,
	 * s32 blocked syscall (or -1), and next->comm bytes.
	 */
	FALSIM_IO_SWITCH = 6,
};

/* What woke a thread, in a wake record. */
enum falsim_wake_how {
	FALSIM_WAKE_TASK = 0,		/* a thread, by a system call */
	FALSIM_WAKE_HARDIRQ = 1,	/* an interrupt: a timer firing */
	FALSIM_WAKE_SOFTIRQ = 2,	/* a timer list entry or other softirq */
	/*
	 * A thread waiting for one of this file's own locks, handed it by
	 * the thread that let it go: a wait the workload did not make.
	 */
	FALSIM_WAKE_PLATFORM = 3,
};

struct falsim_io_record {
	u16 len;		/* the whole record, header included */
	u8 kind;
	u8 pad;
	u32 tid;
	u64 ino;		/* with dev, the file */
	u32 dev;
	u8 data[];
} __packed;

/*
 * Attempts to append one record without touching `io_lost` when full.
 * Interrupts are off, and io_head moves only once the record is whole, so
 * the monitor never sees a record half written.
 */
static bool falsim_io_try_append_raw(u8 kind, u32 tid, u64 ino, u32 dev,
				     const void *data, size_t len)
{
	struct falsim_io_record *rec;
	unsigned long irqflags;
	u32 head, size;

	len = min_t(size_t, len, PATH_MAX);
	size = sizeof(*rec) + len;
	local_irq_save(irqflags);
	head = READ_ONCE(falsim_shared.io_head);
	if (head + size > FALSIM_IO_BUF_SIZE) {
		local_irq_restore(irqflags);
		return false;
	}
	rec = (struct falsim_io_record *)(falsim_io_buf + head);
	rec->len = size;
	rec->kind = kind;
	rec->pad = 0;
	rec->tid = tid;
	rec->ino = ino;
	rec->dev = dev;
	memcpy(rec->data, data, len);
	WRITE_ONCE(falsim_shared.io_head, head + size);
	local_irq_restore(irqflags);
	return true;
}

/*
 * Appends one record, counting drops in `io_lost` when full.
 */
static void falsim_io_append_raw(u8 kind, u32 tid, u64 ino, u32 dev,
				 const void *data, size_t len)
{
	unsigned long irqflags;

	if (falsim_io_try_append_raw(kind, tid, ino, dev, data, len))
		return;
	local_irq_save(irqflags);
	WRITE_ONCE(falsim_shared.io_lost,
		   READ_ONCE(falsim_shared.io_lost) + 1);
	local_irq_restore(irqflags);
}

/* Appends one record about `file`, made by the current thread. */
static void falsim_io_append(u8 kind, struct file *file, const void *data,
			     size_t len)
{
	struct inode *inode = file_inode(file);

	falsim_io_append_raw(kind, current->pid, inode->i_ino,
			     inode->i_sb->s_dev, data, len);
}

/*
 * Kernel-entry clock: a task spinning on non-exiting syscalls (such as
 * epoll_wait(..., 0), poll(0), getpid(), or non-blocking read()) would never
 * advance virtual time or yield the single vCPU. After this many consecutive
 * syscalls without a monitor exit, yield() deterministically so virtual time
 * moves and runnable or sleeping peer threads can make progress.
 */
#define FALSIM_SYSCALL_YIELD_BUDGET	1024U
static u32 falsim_syscalls_since_exit;

/*
 * Write one record to the monitor. The record is assembled in a single
 * static buffer with interrupts off: the vCPU is the only CPU, and nothing
 * in this kernel raises an NMI, so nothing else can touch the buffer
 * between the copy and the emit exit.
 */
void falsim_emit(u16 kind, u16 flags, u32 pid, u32 tid, u32 aux,
		 const void *a, size_t alen, const void *b, size_t blen)
{
	struct falsim_record *rec = (struct falsim_record *)falsim_buf;
	unsigned long irqflags;

	alen = min(alen, FALSIM_PAYLOAD_MAX);
	blen = min(blen, FALSIM_PAYLOAD_MAX - alen);

	local_irq_save(irqflags);
	rec->len = sizeof(*rec) + alen + blen;
	rec->kind = kind;
	rec->flags = flags;
	rec->pid = pid;
	rec->tid = tid;
	rec->aux = aux;
	if (alen)
		memcpy(rec->data, a, alen);
	if (blen)
		memcpy(rec->data + alen, b, blen);
	falsim_arch_emit(__pa_symbol(falsim_buf));
	WRITE_ONCE(falsim_syscalls_since_exit, 0);
	local_irq_restore(irqflags);
	falsim_arch_after_emit();
}

/*
 * The kernel's "cycle counter" for entropy collection. Reading the virtual
 * clock would cost an exit per sample, which the jitter entropy collector
 * takes by the million at boot. A splitmix64 sequence varies like a cycle
 * counter as far as health tests can tell, costs nothing, and is identical
 * on every run. Actual entropy comes from the monitor's boot seed.
 */
noinstr unsigned long falsim_get_entropy(void)
{
	static u64 state;
	u64 z;

#ifdef CONFIG_X86
	if (!falsim_running)
		return cpu_feature_enabled(X86_FEATURE_TSC) ? rdtsc() : 0;
#endif

	z = (state += 0x9e3779b97f4a7c15ULL);
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
	z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
	return z ^ (z >> 31);
}

/*
 * The scheduler's clock: the virtual time the monitor wrote at the last
 * exit. Reading it costs no exit, so the scheduler can call it as often
 * as it likes, and it moves exactly as the rest of the guest's time does.
 */
noinstr u64 falsim_sched_clock(void)
{
	return READ_ONCE(falsim_shared.now);
}

static u64 falsim_last_clock_now;
static u32 falsim_same_clock_reads;

/*
 * Virtual clocksource read. When the monitor configures clock_stride > 1
 * (exits-clock clusters), reads return falsim_shared.now directly without a
 * VM exit until clock_stride consecutive reads observe the same timestamp,
 * keeping clock reads monotonic and spin loops bounded while removing most
 * clock exits deterministically across record, replay, and explore.
 */
u64 falsim_common_clock_read(void)
{
	u32 stride = READ_ONCE(falsim_shared.clock_stride);
	u64 now = READ_ONCE(falsim_shared.now);
	unsigned long irqflags;

	if (stride > 1 && now != 0) {
		bool do_exit = false;

		local_irq_save(irqflags);
		if (now != falsim_last_clock_now) {
			falsim_last_clock_now = now;
			falsim_same_clock_reads = 1;
		} else if (++falsim_same_clock_reads >= stride) {
			falsim_same_clock_reads = 0;
			do_exit = true;
		}
		local_irq_restore(irqflags);
		if (!do_exit)
			return now;
	}
	falsim_arch_clock_exit();
	barrier();
	now = READ_ONCE(falsim_shared.now);
	if (stride > 1) {
		local_irq_save(irqflags);
		falsim_last_clock_now = now;
		falsim_same_clock_reads = 0;
		local_irq_restore(irqflags);
	}
	return now;
}

/*
 * A yield costs one exit, as a system call and a context switch cost time
 * on real hardware. Without one, a thread that yields in a loop until
 * another thread acts makes no exit at all: the scheduler's clock stands
 * still, so the loop uses up none of its slice, and no timer or interrupt
 * comes due for the thread it waits on.
 */
void falsim_yield(void)
{
	WRITE_ONCE(falsim_syscalls_since_exit, 0);
	if (falsim_running)
		falsim_arch_yield();
}

/*
 * Inspection: in a run forked from a recording, the monitor asks what the
 * machine looks like inside at that step, such as a file's contents. The
 * request is a list of NUL-terminated arguments in falsim_shared.request,
 * and the answer comes from /init started with --inspect and those
 * arguments, which reports through the Falsim devices like any process.
 * A recording never carries a request, so this changes no recorded run.
 */
#define FALSIM_INSPECT_ARGS	8

static bool falsim_inspecting;
static DECLARE_WAIT_QUEUE_HEAD(falsim_inspect_done);
static pid_t falsim_inspect_running;

/*
 * Stops every user process but init where it stands. Called from the
 * interrupt so the machine stops at the exact step the monitor asked about
 * rather than whenever the worker gets to run. Linux never stops init with
 * a signal, so init is held at its next system call in falsim_probe_sys_enter.
 */
static void falsim_stop_user_tasks(void)
{
	struct task_struct *p, *t;

	rcu_read_lock();
	for_each_process_thread(p, t) {
		if ((t->flags & PF_KTHREAD) || is_global_init(p))
			continue;
		send_sig(SIGSTOP, t, 1);
	}
	rcu_read_unlock();
}

static void falsim_inspect(struct work_struct *work)
{
	static char request[FALSIM_REQUEST_MAX + 1];
	static char *argv[FALSIM_INSPECT_ARGS + 3];
	static char running[sizeof("FALSIM_RUNNING=-2147483648")];
	static char *envp[] = { "PATH=/bin", running, NULL };
	u32 len = min_t(u32, READ_ONCE(falsim_shared.request_len),
			FALSIM_REQUEST_MAX);
	int argc = 0;
	char *arg;

	memcpy(request, falsim_shared.request, len);
	request[len] = '\0';

	argv[argc++] = "/init";
	argv[argc++] = "--inspect";
	for (arg = request; arg < request + len && argc < ARRAY_SIZE(argv) - 1;
	     arg += strlen(arg) + 1)
		argv[argc++] = arg;
	argv[argc] = NULL;
	snprintf(running, sizeof(running), "FALSIM_RUNNING=%d",
		 READ_ONCE(falsim_inspect_running));

	call_usermodehelper(argv[0], argv, envp, UMH_WAIT_PROC);

	WRITE_ONCE(falsim_inspecting, false);
	wake_up_all(&falsim_inspect_done);
}

/* Power off, restart and halt wait for a running inspection. */
static int falsim_reboot_notify(struct notifier_block *nb,
				unsigned long action, void *data)
{
	wait_event(falsim_inspect_done, !READ_ONCE(falsim_inspecting));
	return NOTIFY_DONE;
}

static struct notifier_block falsim_reboot_nb = {
	.notifier_call = falsim_reboot_notify,
};

static DECLARE_WORK(falsim_inspect_work, falsim_inspect);

/*
 * Stalls: under a schedule seed, the monitor asks for the task running at
 * a step to sleep for a while when it next returns to user space. The
 * sleep is on a high resolution timer, so it ends at a deterministic
 * point of virtual time.
 */
struct falsim_stall {
	struct callback_head work;
	u32 ns;
};

static void falsim_stall_now(struct callback_head *head)
{
	struct falsim_stall *stall = container_of(head, struct falsim_stall, work);
	unsigned long us = max(stall->ns / NSEC_PER_USEC, 1U);

	kfree(stall);
	usleep_range(us, us);
}

static void falsim_stall_current(void)
{
	struct falsim_stall *stall;

	if (!current->mm || (current->flags & PF_KTHREAD))
		return;
	stall = kmalloc(sizeof(*stall), GFP_ATOMIC);
	if (!stall)
		return;
	stall->ns = READ_ONCE(falsim_shared.stall_ns);
	init_task_work(&stall->work, falsim_stall_now);
	if (task_work_add(current, &stall->work, TWA_RESUME))
		kfree(stall);
}

/*
 * Shared pending-interrupt dispatcher called by both the x86 IDT callback
 * and the ARM64 IRQ / GICv3 SPI handler after acknowledging the arch IRQ.
 */
static void falsim_sysgenid_bump(void);

void falsim_common_dispatch_pending(u32 pending)
{
	struct clock_event_device *evt = falsim_arch_clockevent();

	if ((pending & FALSIM_PENDING_TIMER) && evt && evt->event_handler)
		evt->event_handler(evt);

	if (pending & FALSIM_PENDING_PREEMPT) {
		set_tsk_need_resched(current);
		set_preempt_need_resched();
	}

	if (pending & FALSIM_PENDING_STALL)
		falsim_stall_current();

	if (pending & FALSIM_PENDING_RESEED) {
		falsim_rng_reseed(falsim_shared.reseed,
				  sizeof(falsim_shared.reseed));
		falsim_sysgenid_bump();
	}

	if (pending & FALSIM_PENDING_INSPECT) {
		WRITE_ONCE(falsim_inspecting, true);
		WRITE_ONCE(falsim_inspect_running,
			   (current->flags & PF_KTHREAD) || !current->mm ?
			   0 : task_tgid_nr(current));
		falsim_stop_user_tasks();
		/*
		 * An inspection can be a shell that runs for as long as
		 * someone types into it, so it goes on the queue for long work.
		 */
		queue_work(system_long_wq, &falsim_inspect_work);
		set_tsk_need_resched(current);
		set_preempt_need_resched();
	}
}

static void falsim_console_write(struct console *con, const char *s,
				 unsigned int n)
{
	falsim_emit(FALSIM_EV_CONSOLE, 0, 0, 0, 0, s, n, NULL, 0);
}

struct console falsim_console = {
	.name	= "falsim",
	.write	= falsim_console_write,
	.flags	= CON_PRINTBUFFER | CON_ANYTIME,
	.index	= -1,
};

/*
 * The CPUs user space is told it has, from falsum.cpus= on the command
 * line. The machine has one vCPU, so a count above one lets programs size
 * their thread pools while interleaving on the one vCPU. The affinity
 * system calls, /proc/cpuinfo and sysfs online/possible/present/enabled
 * lists answer with the count.
 */
static unsigned int falsim_cpus __ro_after_init = 1;

static int __init falsim_parse_cpus(char *arg)
{
	unsigned int cpus;

	if (kstrtouint(arg, 10, &cpus) || cpus < 1 || cpus > BITS_PER_LONG) {
		pr_warn("falsim: ignoring falsum.cpus=%s\n", arg);
		return 1;
	}
	falsim_cpus = cpus;
	return 1;
}
__setup("falsum.cpus=", falsim_parse_cpus);

unsigned int falsim_user_cpus(void)
{
	return falsim_cpus;
}

void falsim_remember_cpus(struct task_struct *p, const struct cpumask *mask)
{
	if (falsim_cpus == 1)
		return;
	WRITE_ONCE(p->falsim_pinned,
		   cpumask_bits(mask)[0] & GENMASK(falsim_cpus - 1, 0));
}

void falsim_report_cpus(const struct task_struct *p, struct cpumask *mask)
{
	unsigned long pinned;

	if (falsim_cpus == 1)
		return;
	pinned = READ_ONCE(p->falsim_pinned);
	cpumask_bits(mask)[0] = pinned ? pinned : GENMASK(falsim_cpus - 1, 0);
}

const struct cpumask *falsim_fold_cpus(const struct cpumask *mask)
{
	if (falsim_cpus == 1)
		return mask;
	if (!(cpumask_bits(mask)[0] & GENMASK(falsim_cpus - 1, 0)))
		return mask;
	return cpumask_of(0);
}

/*
 * Events. Everything below reports what the guest does; none of it changes
 * what the guest does, beyond the exit each record costs.
 */

#ifdef CONFIG_UPROBES
/*
 * Go garbage collector background sweeper yield probes.
 *
 * At GOMAXPROCS > 1 on a single vCPU, Go's bgsweep goroutine can spin in user
 * space without system calls when another thread holds sweep.active and
 * sched.npidle > 0 causes goschedIfBusy() to return without yielding. Attaching
 * kernel uprobes to runtime.freeSomeWbufs and runtime.goschedIfBusy on Go
 * ELF64 binaries turns each spin iteration into a deterministic yield() (one
 * falsim_yield() exit plus scheduler handoff) with zero PMU or wall-clock
 * dependence.
 */

#define FALSIM_GO_MAX_PROBES		2
#define FALSIM_GO_PCLN_MAGIC_118	0xfffffff0U
#define FALSIM_GO_PCLN_MAGIC_120	0xfffffff1U
#define FALSIM_R_X86_64_RELATIVE	8U
#define FALSIM_R_AARCH64_RELATIVE	1027U
#define FALSIM_GO_CHUNK			4096U
#define FALSIM_GO_MODDATA_WORDS		24U
#define FALSIM_GO_MODDATA_BYTES		(FALSIM_GO_MODDATA_WORDS * sizeof(u64))
#define FALSIM_GO_MAX_CANDS		16U

struct falsim_gopclnhdr {
	u32 magic;
	u8 pad1;
	u8 pad2;
	u8 min_lc;
	u8 ptr_size;
	u64 nfunc;
	u64 nfiles;
	u64 text_start;
	u64 funcname_off;
	u64 cu_off;
	u64 filetab_off;
	u64 pctab_off;
	u64 pcln_off;
} __packed;

struct falsim_go_sec {
	u64 addr;
	u64 off;
	u64 size;
	bool present;
};

struct falsim_go_entry {
	struct list_head list;
	struct inode *inode;
	struct uprobe *uprobes[FALSIM_GO_MAX_PROBES];
	struct uprobe_consumer ucs[FALSIM_GO_MAX_PROBES];
	unsigned int nr_uprobes;
	atomic_t refs;
};

struct falsim_go_proc {
	struct list_head list;
	pid_t tgid;
	struct falsim_go_entry *entry;
	union {
		struct callback_head tw;
		struct work_struct work;
	};
};

struct falsim_go_exec_ctx {
	struct callback_head tw;
	struct file *file;
};

static const char *const falsim_go_targets[FALSIM_GO_MAX_PROBES] = {
	"runtime.freeSomeWbufs",
	"runtime.goschedIfBusy",
};

static DEFINE_MUTEX(falsim_go_lock);
static DEFINE_SPINLOCK(falsim_go_proc_lock);
static LIST_HEAD(falsim_go_entries);
static LIST_HEAD(falsim_go_procs);
static atomic_t falsim_go_active = ATOMIC_INIT(0);

static void falsim_unlock(struct mutex *lock);

static int falsim_go_yield_handler(struct uprobe_consumer *uc,
				   struct pt_regs *regs, __u64 *data)
{
	yield();
	return 0;
}

static bool falsim_read_exact(struct file *file, void *buf, size_t len,
			      loff_t pos)
{
	ssize_t n = kernel_read(file, buf, len, &pos);

	return n == (ssize_t)len;
}

static bool falsim_sec_name_eq(struct file *file, u64 str_off, u64 str_size,
			       u32 name_idx, const char *want)
{
	char tmp[32];
	size_t want_len = strlen(want);

	if (want_len + 1 > sizeof(tmp) || want_len + 1 > str_size ||
	    (u64)name_idx > str_size - (want_len + 1))
		return false;
	if (!falsim_read_exact(file, tmp, want_len + 1, str_off + name_idx))
		return false;
	return memcmp(tmp, want, want_len + 1) == 0;
}

static u64 falsim_go_check_moduledata(const u8 *buf, u64 pcln_addr,
				      const struct falsim_gopclnhdr *hdr)
{
	u64 minpc, maxpc;

	if (get_unaligned_le64(buf) != pcln_addr)
		return 0;
	if (get_unaligned_le64(buf + 8) != pcln_addr + hdr->funcname_off)
		return 0;
	if (get_unaligned_le64(buf + 32) != pcln_addr + hdr->cu_off)
		return 0;
	if (get_unaligned_le64(buf + 56) != pcln_addr + hdr->filetab_off)
		return 0;
	if (get_unaligned_le64(buf + 128) != pcln_addr + hdr->pcln_off)
		return 0;
	if (get_unaligned_le64(buf + 136) != hdr->nfunc + 1)
		return 0;

	minpc = get_unaligned_le64(buf + 160);
	maxpc = get_unaligned_le64(buf + 168);
	return (minpc != 0 && minpc < maxpc) ? minpc : 0;
}

/*
 * Locate runtime.moduledata in PIE binaries using at most two linear passes
 * over .rela.dyn: first collect offsets whose relative addend points at
 * .gopclntab, then read those 192-byte slices and apply matching relocations
 * in a single second pass.
 */
static u64 falsim_go_find_moduledata_rela(struct file *file,
					  const struct falsim_go_sec *secs,
					  unsigned int nr_secs,
					  const struct falsim_go_sec *rela,
					  u64 pcln_addr,
					  const struct falsim_gopclnhdr *hdr)
{
	struct elf64_rela *ents;
	u8 *cand_bufs = NULL;
	u64 cand_vaddr[FALSIM_GO_MAX_CANDS];
	u64 cand_foff[FALSIM_GO_MAX_CANDS];
	unsigned int nr_cands = 0, c;
	u64 pos = 0, result = 0;

	if (!rela->present || rela->size < sizeof(*ents) ||
	    rela->size > (16ULL << 20))
		return 0;

	ents = kmalloc(FALSIM_GO_CHUNK, GFP_KERNEL);
	if (!ents)
		return 0;

	while (pos < rela->size && nr_cands < FALSIM_GO_MAX_CANDS) {
		size_t todo = min_t(u64, FALSIM_GO_CHUNK, rela->size - pos);
		size_t count = todo / sizeof(*ents);
		size_t i;

		if (count == 0)
			break;
		if (!falsim_read_exact(file, ents, count * sizeof(*ents),
				       rela->off + pos))
			break;
		for (i = 0; i < count && nr_cands < FALSIM_GO_MAX_CANDS; i++) {
			u32 rtype = ELF64_R_TYPE(ents[i].r_info);
			u64 roff = ents[i].r_offset;
			unsigned int s;

			if ((rtype != FALSIM_R_X86_64_RELATIVE &&
			     rtype != FALSIM_R_AARCH64_RELATIVE) ||
			    (u64)ents[i].r_addend != pcln_addr)
				continue;

			for (s = 0; s < nr_secs; s++) {
				u64 rel;
				bool dup = false;

				if (!secs[s].present ||
				    secs[s].size < FALSIM_GO_MODDATA_BYTES ||
				    secs[s].size > (8ULL << 20))
					continue;
				if (roff < secs[s].addr ||
				    roff - secs[s].addr >
				    secs[s].size - FALSIM_GO_MODDATA_BYTES)
					continue;
				rel = roff - secs[s].addr;
				for (c = 0; c < nr_cands; c++) {
					if (cand_vaddr[c] == roff) {
						dup = true;
						break;
					}
				}
				if (!dup) {
					cand_vaddr[nr_cands] = roff;
					cand_foff[nr_cands] = secs[s].off + rel;
					nr_cands++;
				}
				break;
			}
		}
		pos += count * sizeof(*ents);
	}

	if (nr_cands == 0)
		goto out;

	cand_bufs = kmalloc_array(nr_cands, FALSIM_GO_MODDATA_BYTES,
				  GFP_KERNEL);
	if (!cand_bufs)
		goto out;

	for (c = 0; c < nr_cands; c++) {
		if (!falsim_read_exact(file,
				       cand_bufs + c * FALSIM_GO_MODDATA_BYTES,
				       FALSIM_GO_MODDATA_BYTES, cand_foff[c]))
			memset(cand_bufs + c * FALSIM_GO_MODDATA_BYTES, 0,
			       FALSIM_GO_MODDATA_BYTES);
	}

	pos = 0;
	while (pos < rela->size) {
		size_t todo = min_t(u64, FALSIM_GO_CHUNK, rela->size - pos);
		size_t count = todo / sizeof(*ents);
		size_t i;

		if (count == 0)
			break;
		if (!falsim_read_exact(file, ents, count * sizeof(*ents),
				       rela->off + pos))
			break;
		for (i = 0; i < count; i++) {
			u32 rtype = ELF64_R_TYPE(ents[i].r_info);
			u64 roff = ents[i].r_offset;

			if (rtype != FALSIM_R_X86_64_RELATIVE &&
			    rtype != FALSIM_R_AARCH64_RELATIVE)
				continue;
			for (c = 0; c < nr_cands; c++) {
				u64 base = cand_vaddr[c];

				if (roff < base ||
				    roff - base >
				    FALSIM_GO_MODDATA_BYTES - sizeof(u64))
					continue;
				put_unaligned_le64((u64)ents[i].r_addend,
						   cand_bufs +
						   c * FALSIM_GO_MODDATA_BYTES +
						   (roff - base));
			}
		}
		pos += count * sizeof(*ents);
	}

	for (c = 0; c < nr_cands; c++) {
		result = falsim_go_check_moduledata(
				cand_bufs + c * FALSIM_GO_MODDATA_BYTES,
				pcln_addr, hdr);
		if (result != 0)
			break;
	}
out:
	kfree(cand_bufs);
	kfree(ents);
	return result;
}

static u64 falsim_go_find_moduledata_raw(struct file *file,
					 const struct falsim_go_sec *sec,
					 u64 pcln_addr,
					 const struct falsim_gopclnhdr *hdr)
{
	u8 *buf;
	u64 pos = 0;
	u64 result = 0;
	size_t step = FALSIM_GO_CHUNK - FALSIM_GO_MODDATA_BYTES;

	if (!sec->present || sec->size < FALSIM_GO_MODDATA_BYTES ||
	    sec->size > (8ULL << 20))
		return 0;

	buf = kmalloc(FALSIM_GO_CHUNK, GFP_KERNEL);
	if (!buf)
		return 0;

	while (pos < sec->size) {
		size_t len = min_t(u64, FALSIM_GO_CHUNK, sec->size - pos);
		size_t off;

		if (len < FALSIM_GO_MODDATA_BYTES)
			break;
		if (!falsim_read_exact(file, buf, len, sec->off + pos))
			break;

		for (off = 0; off + FALSIM_GO_MODDATA_BYTES <= len; off += 8) {
			result = falsim_go_check_moduledata(buf + off,
							    pcln_addr, hdr);
			if (result != 0)
				goto out;
		}
		if (pos + len >= sec->size)
			break;
		pos += step;
	}
out:
	kfree(buf);
	return result;
}

static void falsim_go_find_funcname_offs(struct file *file, u64 base, u64 len,
					 s32 name_offs[FALSIM_GO_MAX_PROBES])
{
	u8 *buf;
	u64 pos = 0;
	const size_t overlap = 64;
	unsigned int i, found = 0;

	for (i = 0; i < FALSIM_GO_MAX_PROBES; i++)
		name_offs[i] = -1;
	if (len == 0 || len > (32ULL << 20))
		return;

	buf = kmalloc(FALSIM_GO_CHUNK, GFP_KERNEL);
	if (!buf)
		return;

	while (pos < len && found < FALSIM_GO_MAX_PROBES) {
		size_t chunk = min_t(u64, FALSIM_GO_CHUNK, len - pos);
		size_t off;

		if (!falsim_read_exact(file, buf, chunk, base + pos))
			break;

		for (off = 0; off < chunk && found < FALSIM_GO_MAX_PROBES; off++) {
			if (pos + off > 0 && (off == 0 || buf[off - 1] != '\0'))
				continue;
			for (i = 0; i < FALSIM_GO_MAX_PROBES; i++) {
				size_t tlen;

				if (name_offs[i] >= 0)
					continue;
				tlen = strlen(falsim_go_targets[i]);
				if (off + tlen + 1 > chunk)
					continue;
				if (memcmp(buf + off, falsim_go_targets[i],
					   tlen + 1) == 0) {
					name_offs[i] = (s32)(pos + off);
					found++;
					break;
				}
			}
		}
		if (pos + chunk >= len)
			break;
		pos += chunk - overlap;
	}
	kfree(buf);
}

static bool falsim_go_vaddr_to_foff(struct file *file,
				    const struct elf64_hdr *ehdr,
				    u64 file_size, u64 vaddr, loff_t *out)
{
	struct elf64_phdr ph;
	u64 ph_bytes;
	u16 i;

	if (ehdr->e_phentsize != sizeof(ph) || ehdr->e_phnum > 128)
		return false;
	ph_bytes = (u64)ehdr->e_phnum * sizeof(ph);
	if (ehdr->e_phoff > file_size || ph_bytes > file_size - ehdr->e_phoff)
		return false;

	for (i = 0; i < ehdr->e_phnum; i++) {
		u64 ph_off = ehdr->e_phoff + (u64)i * sizeof(ph);

		if (!falsim_read_exact(file, &ph, sizeof(ph), ph_off))
			return false;
		if (ph.p_type != PT_LOAD || !(ph.p_flags & PF_X))
			continue;
		if (vaddr >= ph.p_vaddr &&
		    vaddr - ph.p_vaddr < ph.p_filesz) {
			u64 rel = vaddr - ph.p_vaddr;

			if (ph.p_offset <= file_size &&
			    rel < file_size - ph.p_offset) {
				u64 foff = ph.p_offset + rel;

				if (IS_ALIGNED(foff, UPROBE_SWBP_INSN_SIZE)) {
					*out = (loff_t)foff;
					return true;
				}
			}
		}
	}
	return false;
}

static unsigned int falsim_go_find_symtab_vaddrs(struct file *file,
						 const struct falsim_go_sec *symtab,
						 const struct falsim_go_sec *strtab,
						 u64 vaddrs[FALSIM_GO_MAX_PROBES])
{
	struct elf64_sym *syms;
	u64 pos = 0;
	unsigned int found = 0, i;

	for (i = 0; i < FALSIM_GO_MAX_PROBES; i++)
		vaddrs[i] = 0;
	if (!symtab->present || !strtab->present ||
	    symtab->size > (32ULL << 20))
		return 0;

	syms = kmalloc(FALSIM_GO_CHUNK, GFP_KERNEL);
	if (!syms)
		return 0;

	while (pos < symtab->size && found < FALSIM_GO_MAX_PROBES) {
		size_t todo = min_t(u64, FALSIM_GO_CHUNK, symtab->size - pos);
		size_t count = todo / sizeof(*syms);
		size_t j;

		if (count == 0)
			break;
		if (!falsim_read_exact(file, syms, count * sizeof(*syms),
				       symtab->off + pos))
			break;
		for (j = 0; j < count && found < FALSIM_GO_MAX_PROBES; j++) {
			if (ELF64_ST_TYPE(syms[j].st_info) != STT_FUNC ||
			    syms[j].st_value == 0)
				continue;
			for (i = 0; i < FALSIM_GO_MAX_PROBES; i++) {
				if (vaddrs[i] != 0)
					continue;
				if (falsim_sec_name_eq(file, strtab->off,
						       strtab->size,
						       syms[j].st_name,
						       falsim_go_targets[i])) {
					vaddrs[i] = syms[j].st_value;
					found++;
					break;
				}
			}
		}
		pos += count * sizeof(*syms);
	}
	kfree(syms);
	return found;
}

static unsigned int falsim_go_find_probes(struct file *file,
					  loff_t offsets[FALSIM_GO_MAX_PROBES])
{
	struct elf64_hdr ehdr;
	struct elf64_shdr shstr, sh;
	struct falsim_go_sec pcln = {}, text = {}, gomod = {}, noptr = {};
	struct falsim_go_sec data = {}, rela = {}, symtab = {}, strtab = {};
	struct falsim_gopclnhdr hdr;
	bool has_interp = false;
	loff_t raw_size = i_size_read(file_inode(file));
	u64 file_size, sh_bytes;
	u64 vaddrs[FALSIM_GO_MAX_PROBES] = {};
	u64 text_base = 0;
	s32 name_offs[FALSIM_GO_MAX_PROBES];
	unsigned int nr_out = 0, i;
	u16 s;

	if (raw_size < (loff_t)sizeof(ehdr))
		return 0;
	file_size = (u64)raw_size;
	if (!falsim_read_exact(file, &ehdr, sizeof(ehdr), 0))
		return 0;
	if (memcmp(ehdr.e_ident, ELFMAG, SELFMAG) != 0 ||
	    ehdr.e_ident[EI_CLASS] != ELFCLASS64 ||
	    ehdr.e_ident[EI_DATA] != ELFDATA2LSB ||
	    (ehdr.e_type != ET_EXEC && ehdr.e_type != ET_DYN))
		return 0;
	if (ehdr.e_shentsize != sizeof(sh) || ehdr.e_shnum == 0 ||
	    ehdr.e_shnum > 4096 || ehdr.e_shstrndx >= ehdr.e_shnum)
		return 0;
	sh_bytes = (u64)ehdr.e_shnum * sizeof(sh);
	if (ehdr.e_shoff > file_size || sh_bytes > file_size - ehdr.e_shoff)
		return 0;
	if (!falsim_read_exact(file, &shstr, sizeof(shstr),
			       ehdr.e_shoff + (u64)ehdr.e_shstrndx * sizeof(sh)))
		return 0;
	if (shstr.sh_offset > file_size ||
	    shstr.sh_size > file_size - shstr.sh_offset)
		return 0;

	for (s = 0; s < ehdr.e_shnum; s++) {
		if (!falsim_read_exact(file, &sh, sizeof(sh),
				       ehdr.e_shoff + (u64)s * sizeof(sh)))
			return 0;
		if (sh.sh_offset > file_size ||
		    sh.sh_size > file_size - sh.sh_offset)
			continue;
		if (falsim_sec_name_eq(file, shstr.sh_offset, shstr.sh_size,
				       sh.sh_name, ".gopclntab")) {
			pcln = (struct falsim_go_sec){
				sh.sh_addr, sh.sh_offset, sh.sh_size, true
			};
		} else if (falsim_sec_name_eq(file, shstr.sh_offset,
					      shstr.sh_size, sh.sh_name,
					      ".text")) {
			text = (struct falsim_go_sec){
				sh.sh_addr, sh.sh_offset, sh.sh_size, true
			};
		} else if (falsim_sec_name_eq(file, shstr.sh_offset,
					      shstr.sh_size, sh.sh_name,
					      ".go.module")) {
			gomod = (struct falsim_go_sec){
				sh.sh_addr, sh.sh_offset, sh.sh_size, true
			};
		} else if (falsim_sec_name_eq(file, shstr.sh_offset,
					      shstr.sh_size, sh.sh_name,
					      ".noptrdata")) {
			noptr = (struct falsim_go_sec){
				sh.sh_addr, sh.sh_offset, sh.sh_size, true
			};
		} else if (falsim_sec_name_eq(file, shstr.sh_offset,
					      shstr.sh_size, sh.sh_name,
					      ".data")) {
			data = (struct falsim_go_sec){
				sh.sh_addr, sh.sh_offset, sh.sh_size, true
			};
		} else if (sh.sh_type == SHT_RELA &&
			   falsim_sec_name_eq(file, shstr.sh_offset,
					      shstr.sh_size, sh.sh_name,
					      ".rela.dyn")) {
			rela = (struct falsim_go_sec){
				sh.sh_addr, sh.sh_offset, sh.sh_size, true
			};
		} else if (sh.sh_type == SHT_SYMTAB &&
			   falsim_sec_name_eq(file, shstr.sh_offset,
					      shstr.sh_size, sh.sh_name,
					      ".symtab")) {
			symtab = (struct falsim_go_sec){
				sh.sh_addr, sh.sh_offset, sh.sh_size, true
			};
			if (sh.sh_link < ehdr.e_shnum) {
				struct elf64_shdr strsh;

				if (falsim_read_exact(file, &strsh,
						      sizeof(strsh),
						      ehdr.e_shoff +
						      (u64)sh.sh_link *
						      sizeof(strsh)) &&
				    strsh.sh_offset <= file_size &&
				    strsh.sh_size <= file_size - strsh.sh_offset) {
					strtab = (struct falsim_go_sec){
						strsh.sh_addr, strsh.sh_offset,
						strsh.sh_size, true
					};
				}
			}
		} else if (falsim_sec_name_eq(file, shstr.sh_offset,
					      shstr.sh_size, sh.sh_name,
					      ".interp")) {
			has_interp = true;
		}
	}

	if (!pcln.present || pcln.size < sizeof(hdr))
		return 0;
	if (!falsim_read_exact(file, &hdr, sizeof(hdr), pcln.off))
		return 0;
	if ((hdr.magic != FALSIM_GO_PCLN_MAGIC_118 &&
	     hdr.magic != FALSIM_GO_PCLN_MAGIC_120) ||
	    hdr.ptr_size != 8 || hdr.nfunc == 0 || hdr.nfunc > 500000)
		return 0;

	text_base = hdr.text_start;
	if (text_base == 0 && rela.present) {
		const struct falsim_go_sec secs[3] = { gomod, noptr, data };

		text_base = falsim_go_find_moduledata_rela(file, secs,
							   ARRAY_SIZE(secs),
							   &rela, pcln.addr,
							   &hdr);
	}
	if (text_base == 0)
		text_base = falsim_go_find_moduledata_raw(file, &gomod,
							  pcln.addr, &hdr);
	if (text_base == 0)
		text_base = falsim_go_find_moduledata_raw(file, &noptr,
							  pcln.addr, &hdr);
	if (text_base == 0)
		text_base = falsim_go_find_moduledata_raw(file, &data,
							  pcln.addr, &hdr);

	if (text_base != 0 || (!has_interp && text.present)) {
		u64 fn_end;
		u64 ftab_off, ftab_bytes;
		u32 *ftab_buf = NULL;
		u8 *finfo_buf = NULL;
		u64 finfo_base = 0;
		size_t finfo_len = 0;
		unsigned int want = 0, got = 0;
		u64 idx;

		if (text_base == 0)
			text_base = text.addr;

		fn_end = hdr.cu_off > hdr.funcname_off ?
			 min(hdr.cu_off, pcln.size) : pcln.size;
		if (hdr.funcname_off < fn_end)
			falsim_go_find_funcname_offs(file,
						     pcln.off + hdr.funcname_off,
						     fn_end - hdr.funcname_off,
						     name_offs);
		else
			for (i = 0; i < FALSIM_GO_MAX_PROBES; i++)
				name_offs[i] = -1;

		for (i = 0; i < FALSIM_GO_MAX_PROBES; i++)
			if (name_offs[i] >= 0)
				want++;

		ftab_off = hdr.pcln_off;
		ftab_bytes = hdr.nfunc * 8ULL;
		if (want > 0 && ftab_off < pcln.size &&
		    ftab_bytes <= pcln.size - ftab_off) {
			ftab_buf = kmalloc(FALSIM_GO_CHUNK, GFP_KERNEL);
			finfo_buf = kmalloc(FALSIM_GO_CHUNK, GFP_KERNEL);
		}

		for (idx = 0; ftab_buf && finfo_buf && idx < hdr.nfunc && got < want; ) {
			size_t batch = min_t(u64, FALSIM_GO_CHUNK / 8,
					     hdr.nfunc - idx);
			size_t b;

			if (!falsim_read_exact(file, ftab_buf, batch * 8,
					       pcln.off + ftab_off + idx * 8))
				break;
			for (b = 0; b < batch && got < want; b++) {
				u32 entry_off = ftab_buf[b * 2];
				u32 func_off = ftab_buf[b * 2 + 1];
				u64 noff_pos;
				s32 fname_off;

				if ((u64)func_off + 8 > pcln.size - ftab_off)
					continue;
				noff_pos = pcln.off + ftab_off + (u64)func_off + 4;
				if (finfo_len < 4 || noff_pos < finfo_base ||
				    noff_pos - finfo_base > finfo_len - 4) {
					size_t rlen = min_t(u64, FALSIM_GO_CHUNK,
							    (pcln.off + pcln.size) - noff_pos);

					if (rlen < 4 ||
					    !falsim_read_exact(file, finfo_buf,
							       rlen, noff_pos))
						continue;
					finfo_base = noff_pos;
					finfo_len = rlen;
				}
				fname_off = (s32)get_unaligned_le32(
						finfo_buf + (noff_pos - finfo_base));
				for (i = 0; i < FALSIM_GO_MAX_PROBES; i++) {
					if (vaddrs[i] == 0 &&
					    name_offs[i] >= 0 &&
					    fname_off == name_offs[i]) {
						vaddrs[i] = text_base + entry_off;
						got++;
						break;
					}
				}
			}
			idx += batch;
		}
		kfree(ftab_buf);
		kfree(finfo_buf);
	}

	if (vaddrs[0] == 0 && vaddrs[1] == 0)
		falsim_go_find_symtab_vaddrs(file, &symtab, &strtab, vaddrs);

	for (i = 0; i < FALSIM_GO_MAX_PROBES; i++) {
		loff_t foff;
		unsigned int j;
		bool dup = false;

		if (vaddrs[i] == 0)
			continue;
		if (!falsim_go_vaddr_to_foff(file, &ehdr, file_size,
					     vaddrs[i], &foff))
			continue;
		for (j = 0; j < nr_out; j++) {
			if (offsets[j] == foff) {
				dup = true;
				break;
			}
		}
		if (!dup)
			offsets[nr_out++] = foff;
	}
	return nr_out;
}

static void falsim_go_entry_put_locked(struct falsim_go_entry *entry)
{
	unsigned int i;

	if (!atomic_dec_and_test(&entry->refs))
		return;
	list_del(&entry->list);
	for (i = 0; i < entry->nr_uprobes; i++)
		uprobe_unregister_nosync(entry->uprobes[i], &entry->ucs[i]);
	if (entry->nr_uprobes > 0)
		uprobe_unregister_sync();
	iput(entry->inode);
	kfree(entry);
}

static void falsim_go_detach_tgid_locked(pid_t tgid)
{
	struct falsim_go_proc *proc, *found = NULL;
	unsigned long flags;

	spin_lock_irqsave(&falsim_go_proc_lock, flags);
	list_for_each_entry(proc, &falsim_go_procs, list) {
		if (proc->tgid == tgid) {
			list_del(&proc->list);
			atomic_dec(&falsim_go_active);
			found = proc;
			break;
		}
	}
	spin_unlock_irqrestore(&falsim_go_proc_lock, flags);

	if (found) {
		falsim_go_entry_put_locked(found->entry);
		kfree(found);
	}
}

static void falsim_go_exec_work(struct callback_head *tw)
{
	struct falsim_go_exec_ctx *ctx =
		container_of(tw, struct falsim_go_exec_ctx, tw);
	struct file *file = ctx->file;
	struct inode *inode = d_real_inode(file_dentry(file));
	struct falsim_go_entry *entry = NULL, *cur;
	struct falsim_go_proc *proc;
	loff_t offsets[FALSIM_GO_MAX_PROBES];
	unsigned int nr = 0, i;
	unsigned long flags;

	kfree(ctx);

	mutex_lock(&falsim_go_lock);
	falsim_go_detach_tgid_locked(current->tgid);
	if (current->flags & PF_EXITING) {
		falsim_unlock(&falsim_go_lock);
		fput(file);
		return;
	}

	list_for_each_entry(cur, &falsim_go_entries, list) {
		if (cur->inode == inode) {
			atomic_inc(&cur->refs);
			entry = cur;
			break;
		}
	}

	if (!entry) {
		nr = falsim_go_find_probes(file, offsets);
		if (nr > 0) {
			struct inode *pinned = igrab(inode);

			if (pinned) {
				entry = kzalloc(sizeof(*entry), GFP_KERNEL);
				if (!entry) {
					iput(pinned);
				} else {
					entry->inode = pinned;
					atomic_set(&entry->refs, 1);
					for (i = 0; i < nr; i++) {
						struct uprobe *u;

						entry->ucs[entry->nr_uprobes].handler =
							falsim_go_yield_handler;
						u = uprobe_register(pinned,
								    offsets[i],
								    0,
								    &entry->ucs[entry->nr_uprobes]);
						if (!IS_ERR(u))
							entry->uprobes[entry->nr_uprobes++] = u;
					}
					if (entry->nr_uprobes == 0) {
						iput(pinned);
						kfree(entry);
						entry = NULL;
					} else {
						list_add(&entry->list,
							 &falsim_go_entries);
					}
				}
			}
		}
	}

	if (entry) {
		proc = kmalloc(sizeof(*proc), GFP_KERNEL);
		if (proc) {
			proc->tgid = current->tgid;
			proc->entry = entry;
			spin_lock_irqsave(&falsim_go_proc_lock, flags);
			list_add(&proc->list, &falsim_go_procs);
			atomic_inc(&falsim_go_active);
			spin_unlock_irqrestore(&falsim_go_proc_lock, flags);
		} else {
			falsim_go_entry_put_locked(entry);
		}
	}
	falsim_unlock(&falsim_go_lock);
	fput(file);
}

static void falsim_go_exit_work(struct callback_head *tw)
{
	struct falsim_go_proc *proc =
		container_of(tw, struct falsim_go_proc, tw);

	mutex_lock(&falsim_go_lock);
	falsim_go_entry_put_locked(proc->entry);
	falsim_unlock(&falsim_go_lock);
	kfree(proc);
}

static void falsim_go_exit_work_fallback(struct work_struct *work)
{
	struct falsim_go_proc *proc =
		container_of(work, struct falsim_go_proc, work);

	mutex_lock(&falsim_go_lock);
	falsim_go_entry_put_locked(proc->entry);
	falsim_unlock(&falsim_go_lock);
	kfree(proc);
}

static void falsim_go_on_exec(struct task_struct *p, struct linux_binprm *bprm)
{
	struct falsim_go_exec_ctx *ctx;

	if (!bprm->file || !S_ISREG(file_inode(bprm->file)->i_mode))
		return;
	ctx = kmalloc(sizeof(*ctx), GFP_ATOMIC);
	if (!ctx)
		return;
	init_task_work(&ctx->tw, falsim_go_exec_work);
	ctx->file = get_file(bprm->file);
	if (task_work_add(p, &ctx->tw, TWA_RESUME)) {
		fput(ctx->file);
		kfree(ctx);
	}
}

static void falsim_go_on_fork(struct task_struct *parent,
			      struct task_struct *child)
{
	struct falsim_go_proc *cur, *copy;
	struct falsim_go_entry *entry = NULL;
	unsigned long flags;

	if (child->tgid == parent->tgid ||
	    atomic_read(&falsim_go_active) == 0)
		return;

	spin_lock_irqsave(&falsim_go_proc_lock, flags);
	list_for_each_entry(cur, &falsim_go_procs, list) {
		if (cur->tgid == parent->tgid) {
			entry = cur->entry;
			atomic_inc(&entry->refs);
			break;
		}
	}
	spin_unlock_irqrestore(&falsim_go_proc_lock, flags);

	if (!entry)
		return;

	copy = kmalloc(sizeof(*copy), GFP_ATOMIC);
	if (!copy) {
		/*
		 * Rare OOM during fork: keep entry pinned rather than freeing
		 * an active uprobe from atomic context.
		 */
		return;
	}
	copy->tgid = child->tgid;
	copy->entry = entry;
	spin_lock_irqsave(&falsim_go_proc_lock, flags);
	list_add(&copy->list, &falsim_go_procs);
	atomic_inc(&falsim_go_active);
	spin_unlock_irqrestore(&falsim_go_proc_lock, flags);
}

static void falsim_go_on_exit(struct task_struct *p, bool group_dead)
{
	struct falsim_go_proc *cur, *found = NULL;
	unsigned long flags;

	if (!group_dead || atomic_read(&falsim_go_active) == 0)
		return;

	spin_lock_irqsave(&falsim_go_proc_lock, flags);
	list_for_each_entry(cur, &falsim_go_procs, list) {
		if (cur->tgid == p->tgid) {
			list_del(&cur->list);
			atomic_dec(&falsim_go_active);
			found = cur;
			break;
		}
	}
	spin_unlock_irqrestore(&falsim_go_proc_lock, flags);

	if (!found)
		return;

	init_task_work(&found->tw, falsim_go_exit_work);
	if (task_work_add(p, &found->tw, TWA_NONE)) {
		INIT_WORK(&found->work, falsim_go_exit_work_fallback);
		schedule_work(&found->work);
	}
}
#else
static inline void falsim_go_on_exec(struct task_struct *p,
				     struct linux_binprm *bprm) {}
static inline void falsim_go_on_fork(struct task_struct *parent,
				     struct task_struct *child) {}
static inline void falsim_go_on_exit(struct task_struct *p, bool group_dead) {}
#endif

static void falsim_probe_exec(void *data, struct task_struct *p,
			      pid_t old_pid, struct linux_binprm *bprm)
{
	static char args[1024];
	struct mm_struct *mm = p->mm;
	size_t len = 0;

	/*
	 * The arguments sit on the new stack, written moments ago by exec, so
	 * a no-fault copy finds them resident.
	 */
	if (mm && mm->arg_end > mm->arg_start) {
		len = min_t(size_t, mm->arg_end - mm->arg_start, sizeof(args));
		if (copy_from_user_nofault(args, (void __user *)mm->arg_start,
					   len))
			len = 0;
	}

	falsim_emit(FALSIM_EV_EXEC, 0, p->tgid, p->pid, old_pid,
		    bprm->filename, strlen(bprm->filename) + 1, args, len);
	falsim_go_on_exec(p, bprm);
}

static void falsim_probe_fork(void *data, struct task_struct *parent,
			      struct task_struct *child)
{
	u16 flags = child->tgid == parent->tgid ? FALSIM_FLAG_THREAD : 0;

	child->falsim_sc_nr = -1;
	child->falsim_sc_count = 0;
	falsim_emit(FALSIM_EV_FORK, flags, parent->tgid, parent->pid,
		    child->pid, NULL, 0, NULL, 0);
	falsim_go_on_fork(parent, child);
}

/*
 * Every context switch, from finish_task_switch(): the task the CPU runs
 * from here on, as a record of its own, so the switch is an exit.
 */
void falsim_switch(struct task_struct *next, struct task_struct *prev)
{
	u16 flags = next->mm ? 0 : FALSIM_FLAG_NO_MEMORY;
	s32 syscall = -1;

	if (!falsim_running)
		return;

	falsim_arch_on_switch(next);

	/*
	 * The task that left the CPU: still queued, rather than waiting out
	 * a delayed dequeue, means it was preempted or yielded; otherwise it
	 * blocked. A program's task that blocked did so in a system call,
	 * which syscall_get_nr() names.
	 */
	if (prev->on_rq && !prev->se.sched_delayed)
		flags |= FALSIM_FLAG_PREV_RUNNABLE;
	else if (prev->mm)
		syscall = syscall_get_nr(prev, task_pt_regs(prev));
	if (READ_ONCE(falsim_shared.trace_flags) &
	    FALSIM_TRACE_FLAG_BUFFER_SWITCH) {
		u8 data[sizeof(u16) + sizeof(s32) + TASK_COMM_LEN];
		size_t comm_len = strnlen(next->comm, TASK_COMM_LEN);
		size_t payload_len = sizeof(flags) + sizeof(syscall) + comm_len;

		memcpy(data, &flags, sizeof(flags));
		memcpy(data + sizeof(flags), &syscall, sizeof(syscall));
		memcpy(data + sizeof(flags) + sizeof(syscall),
		       next->comm, comm_len);
		if (falsim_io_try_append_raw(FALSIM_IO_SWITCH, next->pid,
					     READ_ONCE(falsim_shared.now),
					     next->tgid, data, payload_len))
			return;
		/*
		 * I/O ring is full: force a deterministic clock exit so the
		 * monitor drains all buffered records and resets io_head to 0,
		 * then re-append without ever losing a context switch.
		 */
		falsim_arch_clock_exit();
		if (falsim_io_try_append_raw(FALSIM_IO_SWITCH, next->pid,
					     READ_ONCE(falsim_shared.now),
					     next->tgid, data, payload_len))
			return;
	}
	falsim_emit(FALSIM_EV_SWITCH, flags, next->tgid, next->pid, prev->pid,
		    &syscall, sizeof(syscall),
		    next->comm, strnlen(next->comm, TASK_COMM_LEN));
}

/*
 * Set while this file lets one of its own locks go, so a wake that hands
 * the lock to a waiting thread is told apart from the workload's own.
 */
static bool falsim_releasing;

static void falsim_unlock(struct mutex *lock)
{
	WRITE_ONCE(falsim_releasing, true);
	mutex_unlock(lock);
	WRITE_ONCE(falsim_releasing, false);
}

/*
 * Every wakeup, from the sched_waking tracepoint: which thread was made
 * runnable and what did it, appended to falsim_io_buf without an exit.
 */
static void falsim_probe_waking(void *data, struct task_struct *p)
{
	struct {
		u32 waker;
		u8 how;
	} __packed w;

	if (!falsim_running)
		return;
	if (READ_ONCE(falsim_releasing)) {
		w.waker = current->pid;
		w.how = FALSIM_WAKE_PLATFORM;
	} else if (in_hardirq()) {
		w.waker = 0;
		w.how = FALSIM_WAKE_HARDIRQ;
	} else if (in_serving_softirq()) {
		w.waker = 0;
		w.how = FALSIM_WAKE_SOFTIRQ;
	} else {
		w.waker = current->pid;
		w.how = FALSIM_WAKE_TASK;
	}
	falsim_io_append_raw(FALSIM_IO_WAKE, p->pid, 0, 0, &w, sizeof(w));
}

static void falsim_probe_exit(void *data, struct task_struct *p,
			      bool group_dead)
{
	u16 flags = group_dead ? 0 : FALSIM_FLAG_THREAD;
	const char *comm = group_dead ? p->group_leader->comm : p->comm;

	falsim_emit(FALSIM_EV_EXIT, flags, p->tgid, p->pid, p->exit_code,
		    comm, strnlen(comm, TASK_COMM_LEN), NULL, 0);
	falsim_go_on_exit(p, group_dead);
}

static void falsim_probe_signal(void *data, int sig,
				struct kernel_siginfo *info,
				struct k_sigaction *ka)
{
	struct {
		s32 code;
		u64 addr;
	} __packed detail = {};

	if (sig == SIGKILL && (current->signal->flags & SIGNAL_GROUP_EXIT)) {
		int cause = current->signal->group_exit_code & 0x7f;

		if (!cause || cause == SIGKILL || sig_kernel_coredump(cause) ||
		    current->pid != current->tgid)
			return;
		falsim_emit(FALSIM_EV_SIGNAL, 0, current->tgid, current->pid,
			    cause, &detail, sizeof(detail), NULL, 0);
		return;
	}

	if (info) {
		detail.code = info->si_code;
		if (sig == SIGSEGV || sig == SIGBUS || sig == SIGILL ||
		    sig == SIGFPE)
			detail.addr = (u64)info->si_addr;
	}

	falsim_emit(FALSIM_EV_SIGNAL, 0, current->tgid, current->pid, sig,
		    &detail, sizeof(detail), NULL, 0);
}

/*
 * Paths for file events. The system call tracepoints may fault and sleep
 * here, so the argument is read even when it is not resident, and one
 * mutex guards the buffers a sleeping reporter would otherwise share.
 */
static DEFINE_MUTEX(falsim_path_lock);
static char falsim_path_a[PATH_MAX], falsim_path_b[PATH_MAX];
static char falsim_path_arg[PATH_MAX], falsim_path_dir[PATH_MAX];

static void falsim_strip_deleted(char *path)
{
	static const char deleted[] = " (deleted)";
	size_t len = strlen(path), tail = sizeof(deleted) - 1;

	if (len > tail && !strcmp(path + len - tail, deleted))
		path[len - tail] = '\0';
}

/*
 * Resolves a path argument in the process's root the same way d_path names
 * an open file, while keeping the final component as given (since it may be
 * gone by the time an unlink or rename is reported).
 */
static bool falsim_user_path(char *dst, int dfd, unsigned long src)
{
	char *rel = falsim_path_arg, *dirs = falsim_path_dir;
	char *last, *at;
	struct path base, dir;
	struct file *file;
	size_t len;
	long n;

	n = strncpy_from_user(rel, (const char __user *)src, PATH_MAX);
	if (n <= 0 || n >= PATH_MAX)
		return false;

	while (n > 1 && rel[n - 1] == '/')
		rel[--n] = '\0';
	last = strrchr(rel, '/');
	if (last)
		*last++ = '\0';
	else
		last = rel;
	if (!*last)
		return false;

	if (rel[0] == '/' || last == rel + 1) {
		strscpy(dirs, last == rel + 1 ? "/" : rel, PATH_MAX);
	} else {
		if (dfd == AT_FDCWD) {
			get_fs_pwd(current->fs, &base);
		} else {
			file = fget_raw(dfd);
			if (!file)
				return false;
			base = file->f_path;
			path_get(&base);
			fput(file);
		}
		at = d_path(&base, dirs, PATH_MAX);
		path_put(&base);
		if (IS_ERR(at))
			return false;
		len = strlen(at);
		memmove(dirs, at, len + 1);
		if (last != rel) {
			if (len + 1 + strlen(rel) >= PATH_MAX)
				return false;
			dirs[len++] = '/';
			strscpy(dirs + len, rel, PATH_MAX - len);
		}
	}

	if (kern_path(dirs, LOOKUP_FOLLOW | LOOKUP_DIRECTORY, &dir))
		return false;
	at = d_path(&dir, dst, PATH_MAX);
	path_put(&dir);
	if (IS_ERR(at))
		return false;
	len = strlen(at);
	memmove(dst, at, len + 1);
	if (len == 1)
		len = 0;
	if (len + 1 + strlen(last) >= PATH_MAX)
		return false;
	dst[len++] = '/';
	strscpy(dst + len, last, PATH_MAX - len);
	return true;
}

static void falsim_report_open(long fd, unsigned long flags)
{
	struct file *file;
	char *path;

	if ((flags & O_ACCMODE) == O_RDONLY && !(flags & (O_CREAT | O_TRUNC)))
		return;
	file = fget(fd);
	if (!file)
		return;
	path = d_path(&file->f_path, falsim_path_a, PATH_MAX);
	if (!IS_ERR(path)) {
		falsim_strip_deleted(path);
		falsim_emit(FALSIM_EV_OPEN, 0, current->tgid, current->pid,
			    flags, path, strlen(path), NULL, 0);
	}
	fput(file);
}

static void falsim_report_unlink(int dfd, unsigned long path)
{
	if (!falsim_user_path(falsim_path_a, dfd, path))
		return;

	falsim_emit(FALSIM_EV_UNLINK, 0, current->tgid, current->pid, 0,
		    falsim_path_a, strlen(falsim_path_a), NULL, 0);
}

static void falsim_report_rename(int from_dfd, unsigned long from,
				 int to_dfd, unsigned long to)
{
	if (!falsim_user_path(falsim_path_a, from_dfd, from) ||
	    !falsim_user_path(falsim_path_b, to_dfd, to))
		return;

	falsim_emit(FALSIM_EV_RENAME, 0, current->tgid, current->pid, 0,
		    falsim_path_a, strlen(falsim_path_a) + 1,
		    falsim_path_b, strlen(falsim_path_b));
}

static void falsim_report_close(unsigned int fd)
{
	struct file *file = fget(fd);
	char *path;

	if (!file)
		return;
	if ((file->f_mode & FMODE_WRITE) &&
	    S_ISREG(file_inode(file)->i_mode) && file_count(file) == 2) {
		path = d_path(&file->f_path, falsim_path_a, PATH_MAX);
		if (!IS_ERR(path)) {
			falsim_strip_deleted(path);
			falsim_emit(FALSIM_EV_CLOSE, 0, current->tgid,
				    current->pid, 0, path, strlen(path),
				    NULL, 0);
		}
	}
	fput(file);
}

/*
 * Zero-exit presence-only syscall coverage (Level 1 + Level 2).
 *
 * Level 1 records (nr, outcome) where outcome is 0 for success or 1..4095 for
 * -errno. Level 2 adds structured argument selectors for multiplexed syscalls:
 *
 * - Pure enums / sub-op selectors (ioctl cmd, fcntl cmd, futex op, madvise,
 *   prctl, epoll_ctl, socket domain/type, setsockopt/getsockopt level/optname,
 *   clock_gettime, lseek, flock, shutdown, rt_sigaction, waitid, sched_setattr,
 *   etc.) are stored as exact masked values in the bounded L2 hash table.
 * - Bitmask-like flag arguments (fallocate mode, openat/openat2 flags, mmap
 *   flags, mremap, userfaultfd, clone/clone3, renameat2, send/recv flags, etc.)
 *   are decomposed per set bit (0..63), avoiding 2^N combinatorial corpus
 *   explosion while still rewarding each newly exercised semantic flag bit
 *   paired with ok or -errno. For open/openat/openat2, O_ACCMODE (the 2-bit
 *   access-mode enum) is extracted separately from the remaining flag bits.
 */
enum falsim_sc_spec_mode {
	FALSIM_SC_SPEC_NONE = 0,
	FALSIM_SC_SPEC_ENUM,		/* args[a] & mask -> ENUM0/ENUM1 */
	FALSIM_SC_SPEC_PAIR,		/* (args[a] << 16) | (args[b] & mask) -> PAIR */
	FALSIM_SC_SPEC_BITMASK,		/* args[a] & mask -> BIT0/BIT1 */
	FALSIM_SC_SPEC_USER_U64_OPEN,	/* *(u64 __user *)args[a]: O_ACCMODE + bits */
	FALSIM_SC_SPEC_USER_U64_BITS,	/* *(u64 __user *)args[a] & mask -> BIT0/BIT1 */
	FALSIM_SC_SPEC_USER_U32_ENUM,	/* *(u32 __user *)(args[a] + b) & mask -> ENUM */
};

struct falsim_sc_arg_spec {
	u8 mode;
	u8 arg_a;
	u8 arg_b;
	u64 mask;
};

struct falsim_sc_rule {
	u16 nr;
	struct falsim_sc_arg_spec slot[2];
};

#define SC_NONE \
	{ .mode = FALSIM_SC_SPEC_NONE }
#define SC_ENUM(arg, m) \
	{ .mode = FALSIM_SC_SPEC_ENUM, .arg_a = (arg), .mask = (m) }
#define SC_PAIR(a, b, m) \
	{ .mode = FALSIM_SC_SPEC_PAIR, .arg_a = (a), .arg_b = (b), .mask = (m) }
#define SC_BITS(arg, m) \
	{ .mode = FALSIM_SC_SPEC_BITMASK, .arg_a = (arg), .mask = (m) }
#define SC_USER_OPEN(arg) \
	{ .mode = FALSIM_SC_SPEC_USER_U64_OPEN, .arg_a = (arg), .mask = ~0ULL }
#define SC_USER_BITS(arg, m) \
	{ .mode = FALSIM_SC_SPEC_USER_U64_BITS, .arg_a = (arg), .mask = (m) }
#define SC_USER_U32_ENUM(arg, off, m) \
	{ .mode = FALSIM_SC_SPEC_USER_U32_ENUM, .arg_a = (arg), .arg_b = (off), .mask = (m) }

static const struct falsim_sc_rule falsim_sc_rules[] = {
	/* Pure enums and sub-op multiplexers */
#ifdef __NR_ioctl
	{ __NR_ioctl, { SC_ENUM(1, 0xffffffffULL), SC_NONE } },
#endif
#ifdef __NR_fcntl
	{ __NR_fcntl, { SC_ENUM(1, 0xffffffffULL), SC_NONE } },
#endif
#ifdef __NR_futex
	{ __NR_futex, { SC_ENUM(1, FUTEX_CMD_MASK), SC_NONE } },
#endif
#ifdef __NR_futex_waitv
	{ __NR_futex_waitv, { SC_BITS(2, 0xffffffffULL), SC_NONE } },
#endif
#ifdef __NR_madvise
	{ __NR_madvise, { SC_ENUM(2, 0xffffffffULL), SC_NONE } },
#endif
#ifdef __NR_fadvise64
	{ __NR_fadvise64, { SC_ENUM(3, 0xffffffffULL), SC_NONE } },
#endif
#ifdef __NR_prctl
	{ __NR_prctl, { SC_ENUM(0, 0xffffffffULL), SC_NONE } },
#endif
#ifdef __NR_epoll_ctl
	{ __NR_epoll_ctl, { SC_ENUM(1, 0xffffffffULL), SC_NONE } },
#endif
#ifdef __NR_epoll_create1
	{ __NR_epoll_create1, { SC_BITS(0, 0xffffffffULL), SC_NONE } },
#endif
#ifdef __NR_socket
	{ __NR_socket, {
		SC_PAIR(0, 1, ~(u64)(SOCK_NONBLOCK | SOCK_CLOEXEC)),
		SC_BITS(1, (u64)(SOCK_NONBLOCK | SOCK_CLOEXEC))
	} },
#endif
#ifdef __NR_socketpair
	{ __NR_socketpair, {
		SC_PAIR(0, 1, ~(u64)(SOCK_NONBLOCK | SOCK_CLOEXEC)),
		SC_BITS(1, (u64)(SOCK_NONBLOCK | SOCK_CLOEXEC))
	} },
#endif
#ifdef __NR_setsockopt
	{ __NR_setsockopt, { SC_PAIR(1, 2, 0xffffULL), SC_NONE } },
#endif
#ifdef __NR_getsockopt
	{ __NR_getsockopt, { SC_PAIR(1, 2, 0xffffULL), SC_NONE } },
#endif
#ifdef __NR_shutdown
	{ __NR_shutdown, { SC_ENUM(1, 0xffffffffULL), SC_NONE } },
#endif
#ifdef __NR_clock_gettime
	{ __NR_clock_gettime, { SC_ENUM(0, 0xffffffffULL), SC_NONE } },
#endif
#ifdef __NR_clock_getres
	{ __NR_clock_getres, { SC_ENUM(0, 0xffffffffULL), SC_NONE } },
#endif
#ifdef __NR_clock_nanosleep
	{ __NR_clock_nanosleep, { SC_ENUM(0, 0xffffffffULL), SC_BITS(1, 0xffffffffULL) } },
#endif
#ifdef __NR_timerfd_create
	{ __NR_timerfd_create, { SC_ENUM(0, 0xffffffffULL), SC_BITS(1, 0xffffffffULL) } },
#endif
#ifdef __NR_timerfd_settime
	{ __NR_timerfd_settime, { SC_BITS(1, 0xffffffffULL), SC_NONE } },
#endif
#ifdef __NR_sched_setattr
	{ __NR_sched_setattr, {
		SC_USER_U32_ENUM(1, offsetof(struct sched_attr, sched_policy), 0xffffffffULL),
		SC_BITS(2, 0xffffffffULL)
	} },
#endif
#ifdef __NR_sched_setscheduler
	{ __NR_sched_setscheduler, { SC_ENUM(1, 0xffffffffULL), SC_NONE } },
#endif
#ifdef __NR_waitid
	{ __NR_waitid, { SC_ENUM(0, 0xffffffffULL), SC_BITS(3, 0xffffffffULL) } },
#endif
#ifdef __NR_wait4
	{ __NR_wait4, { SC_BITS(2, 0xffffffffULL), SC_NONE } },
#endif
#ifdef __NR_rt_sigaction
	{ __NR_rt_sigaction, { SC_ENUM(0, 0xffffffffULL), SC_NONE } },
#endif
#ifdef __NR_rt_sigprocmask
	{ __NR_rt_sigprocmask, { SC_ENUM(0, 0xffffffffULL), SC_NONE } },
#endif
#ifdef __NR_kill
	{ __NR_kill, { SC_ENUM(1, 0xffffffffULL), SC_NONE } },
#endif
#ifdef __NR_tgkill
	{ __NR_tgkill, { SC_ENUM(2, 0xffffffffULL), SC_NONE } },
#endif
#ifdef __NR_tkill
	{ __NR_tkill, { SC_ENUM(1, 0xffffffffULL), SC_NONE } },
#endif
#ifdef __NR_lseek
	{ __NR_lseek, { SC_ENUM(2, 0xffffffffULL), SC_NONE } },
#endif
#ifdef __NR_flock
	{ __NR_flock, { SC_ENUM(1, 0xffULL), SC_NONE } },
#endif
#ifdef __NR_getrlimit
	{ __NR_getrlimit, { SC_ENUM(0, 0xffffffffULL), SC_NONE } },
#endif
#ifdef __NR_setrlimit
	{ __NR_setrlimit, { SC_ENUM(0, 0xffffffffULL), SC_NONE } },
#endif
#ifdef __NR_prlimit64
	{ __NR_prlimit64, { SC_ENUM(1, 0xffffffffULL), SC_NONE } },
#endif
#ifdef __NR_bpf
	{ __NR_bpf, { SC_ENUM(0, 0xffffffffULL), SC_NONE } },
#endif
#ifdef __NR_keyctl
	{ __NR_keyctl, { SC_ENUM(0, 0xffffffffULL), SC_NONE } },
#endif
#ifdef __NR_seccomp
	{ __NR_seccomp, { SC_ENUM(0, 0xffffffffULL), SC_BITS(1, 0xffffffffULL) } },
#endif
#ifdef __NR_ptrace
	{ __NR_ptrace, { SC_ENUM(0, 0xffffffffULL), SC_NONE } },
#endif
#ifdef __NR_membarrier
	{ __NR_membarrier, { SC_ENUM(0, 0xffffffffULL), SC_BITS(1, 0xffffffffULL) } },
#endif
#ifdef __NR_io_uring_register
	{ __NR_io_uring_register, { SC_ENUM(1, 0xffffffffULL), SC_NONE } },
#endif
#ifdef __NR_io_uring_enter
	{ __NR_io_uring_enter, { SC_BITS(3, 0xffffffffULL), SC_NONE } },
#endif
#ifdef __NR_quotactl
	{ __NR_quotactl, { SC_ENUM(0, 0xffffffffULL), SC_NONE } },
#endif
#ifdef __NR_syslog
	{ __NR_syslog, { SC_ENUM(0, 0xffffffffULL), SC_NONE } },
#endif
#ifdef __NR_kcmp
	{ __NR_kcmp, { SC_ENUM(2, 0xffffffffULL), SC_NONE } },
#endif
#ifdef __NR_ioprio_set
	{ __NR_ioprio_set, { SC_ENUM(0, 0xffffffffULL), SC_NONE } },
#endif
#ifdef __NR_ioprio_get
	{ __NR_ioprio_get, { SC_ENUM(0, 0xffffffffULL), SC_NONE } },
#endif
#ifdef __NR_getpriority
	{ __NR_getpriority, { SC_ENUM(0, 0xffffffffULL), SC_NONE } },
#endif
#ifdef __NR_setpriority
	{ __NR_setpriority, { SC_ENUM(0, 0xffffffffULL), SC_NONE } },
#endif
#ifdef __NR_mbind
	{ __NR_mbind, { SC_ENUM(2, 0xffffffffULL), SC_BITS(5, 0xffffffffULL) } },
#endif
#ifdef __NR_set_mempolicy
	{ __NR_set_mempolicy, { SC_ENUM(0, 0xffffffffULL), SC_NONE } },
#endif
	/* Bitmask flag arguments (per-bit decomposition) */
#ifdef __NR_fallocate
	{ __NR_fallocate, { SC_BITS(1, 0xffffffffULL), SC_NONE } },
#endif
#ifdef __NR_open
	{ __NR_open, { SC_ENUM(1, O_ACCMODE), SC_BITS(1, 0xffffffffULL & ~(u64)O_ACCMODE) } },
#endif
#ifdef __NR_openat
	{ __NR_openat, { SC_ENUM(2, O_ACCMODE), SC_BITS(2, 0xffffffffULL & ~(u64)O_ACCMODE) } },
#endif
#ifdef __NR_openat2
	{ __NR_openat2, { SC_USER_OPEN(2), SC_NONE } },
#endif
#ifdef __NR_mmap
	{ __NR_mmap, { SC_ENUM(2, 0x7ULL), SC_BITS(3, 0xffffffffULL) } },
#endif
#ifdef __NR_mprotect
	{ __NR_mprotect, { SC_ENUM(2, 0x7ULL), SC_NONE } },
#endif
#ifdef __NR_mremap
	{ __NR_mremap, { SC_BITS(3, 0xffffffffULL), SC_NONE } },
#endif
#ifdef __NR_msync
	{ __NR_msync, { SC_BITS(2, 0xffffffffULL), SC_NONE } },
#endif
#ifdef __NR_userfaultfd
	{ __NR_userfaultfd, { SC_BITS(0, 0xffffffffULL), SC_NONE } },
#endif
#ifdef __NR_clone
	{ __NR_clone, { SC_BITS(0, 0xffffffffULL & ~(u64)CSIGNAL), SC_NONE } },
#endif
#ifdef __NR_clone3
	{ __NR_clone3, { SC_USER_BITS(0, ~0ULL), SC_NONE } },
#endif
#ifdef __NR_unshare
	{ __NR_unshare, { SC_BITS(0, 0xffffffffULL), SC_NONE } },
#endif
#ifdef __NR_renameat2
	{ __NR_renameat2, { SC_BITS(4, 0xffffffffULL), SC_NONE } },
#endif
#ifdef __NR_sendto
	{ __NR_sendto, { SC_BITS(3, 0xffffffffULL), SC_NONE } },
#endif
#ifdef __NR_recvfrom
	{ __NR_recvfrom, { SC_BITS(3, 0xffffffffULL), SC_NONE } },
#endif
#ifdef __NR_sendmsg
	{ __NR_sendmsg, { SC_BITS(2, 0xffffffffULL), SC_NONE } },
#endif
#ifdef __NR_recvmsg
	{ __NR_recvmsg, { SC_BITS(2, 0xffffffffULL), SC_NONE } },
#endif
#ifdef __NR_sendmmsg
	{ __NR_sendmmsg, { SC_BITS(3, 0xffffffffULL), SC_NONE } },
#endif
#ifdef __NR_recvmmsg
	{ __NR_recvmmsg, { SC_BITS(3, 0xffffffffULL), SC_NONE } },
#endif
#ifdef __NR_accept4
	{ __NR_accept4, { SC_BITS(3, 0xffffffffULL), SC_NONE } },
#endif
#ifdef __NR_pipe2
	{ __NR_pipe2, { SC_BITS(1, 0xffffffffULL), SC_NONE } },
#endif
#ifdef __NR_dup3
	{ __NR_dup3, { SC_BITS(2, 0xffffffffULL), SC_NONE } },
#endif
#ifdef __NR_eventfd2
	{ __NR_eventfd2, { SC_BITS(1, 0xffffffffULL), SC_NONE } },
#endif
#ifdef __NR_signalfd4
	{ __NR_signalfd4, { SC_BITS(3, 0xffffffffULL), SC_NONE } },
#endif
#ifdef __NR_inotify_init1
	{ __NR_inotify_init1, { SC_BITS(0, 0xffffffffULL), SC_NONE } },
#endif
#ifdef __NR_memfd_create
	{ __NR_memfd_create, { SC_BITS(1, 0xffffffffULL), SC_NONE } },
#endif
#ifdef __NR_getrandom
	{ __NR_getrandom, { SC_BITS(2, 0xffffffffULL), SC_NONE } },
#endif
#ifdef __NR_statx
	{ __NR_statx, { SC_BITS(2, 0xffffffffULL), SC_NONE } },
#endif
#ifdef __NR_unlinkat
	{ __NR_unlinkat, { SC_BITS(2, 0xffffffffULL), SC_NONE } },
#endif
#ifdef __NR_sync_file_range
	{ __NR_sync_file_range, { SC_BITS(3, 0xffffffffULL), SC_NONE } },
#endif
#ifdef __NR_preadv2
	{ __NR_preadv2, { SC_BITS(5, 0xffffffffULL), SC_NONE } },
#endif
#ifdef __NR_pwritev2
	{ __NR_pwritev2, { SC_BITS(5, 0xffffffffULL), SC_NONE } },
#endif
#ifdef __NR_mount
	{ __NR_mount, { SC_BITS(3, 0xffffffffULL), SC_NONE } },
#endif
#ifdef __NR_umount2
	{ __NR_umount2, { SC_BITS(1, 0xffffffffULL), SC_NONE } },
#endif
#ifdef __NR_splice
	{ __NR_splice, { SC_BITS(5, 0xffffffffULL), SC_NONE } },
#endif
#ifdef __NR_pidfd_open
	{ __NR_pidfd_open, { SC_BITS(1, 0xffffffffULL), SC_NONE } },
#endif
};

#define FALSIM_SC_RULE_MAP_LEN	1024U
static u8 falsim_sc_rule_index[FALSIM_SC_RULE_MAP_LEN] __ro_after_init;

static void __init falsim_syscall_cov_build_index(void)
{
	size_t i;

	BUILD_BUG_ON(ARRAY_SIZE(falsim_sc_rules) >= 255);
	for (i = 0; i < ARRAY_SIZE(falsim_sc_rules); i++) {
		u16 nr = falsim_sc_rules[i].nr;

		if (WARN_ON(nr >= FALSIM_SC_RULE_MAP_LEN))
			continue;
		falsim_sc_rule_index[nr] = (u8)(i + 1);
	}
}

static inline u64 falsim_sc_key(u16 nr, u16 outcome, u8 kind, u32 val)
{
	return ((u64)(nr & 0xfffU) << 52) |
	       ((u64)(outcome & 0xfffU) << 40) |
	       ((u64)kind << 32) |
	       (u64)val;
}

static inline u32 falsim_sc_hash(u64 key)
{
	u64 z = key;

	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
	z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
	return (u32)(z ^ (z >> 31));
}

/*
 * Inserts a packed presence key into an open-addressed power-of-two table.
 * Already-present keys return without writing so repeated syscalls dirty no
 * guest pages. Bounded linear probing keeps worst-case lookups O(1) without
 * maintaining a mutable occupancy counter that a host clear could race with.
 */
static void falsim_sc_insert(u64 *table, u32 cap, atomic_t *dropped_ptr,
			     u64 key)
{
	u32 mask = cap - 1;
	u32 idx = falsim_sc_hash(key) & mask;
	u32 limit = cap < FALSIM_SYSCALL_MAX_PROBE ? cap : FALSIM_SYSCALL_MAX_PROBE;
	u32 step;

	for (step = 0; step < limit; step++) {
		u32 slot = (idx + step) & mask;
		u64 cur = READ_ONCE(table[slot]);

		if (cur == key)
			return;
		if (cur == 0) {
			u64 prev = cmpxchg64(&table[slot], 0, key);

			if (prev == 0 || prev == key)
				return;
		}
	}
	if (READ_ONCE(table[idx]) != 0)
		atomic_inc(dropped_ptr);
}

static void falsim_syscall_cov_enter(struct pt_regs *regs, long id)
{
	unsigned long args[6];
	const struct falsim_sc_rule *rule;
	u8 ridx;
	int i;

	current->falsim_sc_count = 0;
	if (unlikely(id < 0 || is_global_init(current) ||
		     READ_ONCE(falsim_inspecting))) {
		current->falsim_sc_nr = -1;
		return;
	}

	current->falsim_sc_nr = (s32)id;
	if (unlikely(id >= FALSIM_SC_RULE_MAP_LEN))
		return;
	ridx = falsim_sc_rule_index[id];
	if (!ridx)
		return;

	rule = &falsim_sc_rules[ridx - 1];
	syscall_get_arguments(current, regs, args);
	for (i = 0; i < 2; i++) {
		const struct falsim_sc_arg_spec *s = &rule->slot[i];
		u8 count = current->falsim_sc_count;

		if (s->mode == FALSIM_SC_SPEC_NONE || count >= 2)
			break;
		switch (s->mode) {
		case FALSIM_SC_SPEC_ENUM:
			current->falsim_sc_kind[count] =
				i == 0 ? FALSIM_SC_KIND_ENUM0 : FALSIM_SC_KIND_ENUM1;
			current->falsim_sc_val[count] =
				(u32)(args[s->arg_a] & s->mask);
			current->falsim_sc_count = count + 1;
			break;
		case FALSIM_SC_SPEC_PAIR:
			current->falsim_sc_kind[count] = FALSIM_SC_KIND_PAIR;
			current->falsim_sc_val[count] =
				(((u32)args[s->arg_a] & 0xffffU) << 16) |
				((u32)(args[s->arg_b] & s->mask) & 0xffffU);
			current->falsim_sc_count = count + 1;
			break;
		case FALSIM_SC_SPEC_BITMASK: {
			u64 bits = (u64)args[s->arg_a] & s->mask;

			if (bits) {
				current->falsim_sc_kind[count] =
					i == 0 ? FALSIM_SC_KIND_BIT0 : FALSIM_SC_KIND_BIT1;
				current->falsim_sc_val[count] = bits;
				current->falsim_sc_count = count + 1;
			}
			break;
		}
		case FALSIM_SC_SPEC_USER_U64_OPEN: {
			u64 flags = 0;

			if (args[s->arg_a] &&
			    !copy_from_user_nofault(&flags,
						    (const u64 __user *)args[s->arg_a],
						    sizeof(flags))) {
				current->falsim_sc_kind[0] = FALSIM_SC_KIND_ENUM0;
				current->falsim_sc_val[0] = (u32)(flags & O_ACCMODE);
				current->falsim_sc_count = 1;
				flags &= ~(u64)O_ACCMODE;
				if (flags) {
					current->falsim_sc_kind[1] = FALSIM_SC_KIND_BIT1;
					current->falsim_sc_val[1] = flags;
					current->falsim_sc_count = 2;
				}
			}
			break;
		}
		case FALSIM_SC_SPEC_USER_U64_BITS: {
			u64 flags = 0;

			if (args[s->arg_a] &&
			    !copy_from_user_nofault(&flags,
						    (const u64 __user *)args[s->arg_a],
						    sizeof(flags))) {
				flags &= s->mask;
				if (flags) {
					current->falsim_sc_kind[count] =
						i == 0 ? FALSIM_SC_KIND_BIT0 : FALSIM_SC_KIND_BIT1;
					current->falsim_sc_val[count] = flags;
					current->falsim_sc_count = count + 1;
				}
			}
			break;
		}
		case FALSIM_SC_SPEC_USER_U32_ENUM: {
			u32 val = 0;

			if (args[s->arg_a] &&
			    !copy_from_user_nofault(&val,
						    (const u32 __user *)((const u8 __user *)args[s->arg_a] + s->arg_b),
						    sizeof(val))) {
				current->falsim_sc_kind[count] =
					i == 0 ? FALSIM_SC_KIND_ENUM0 : FALSIM_SC_KIND_ENUM1;
				current->falsim_sc_val[count] =
					(u32)((u64)val & s->mask);
				current->falsim_sc_count = count + 1;
			}
			break;
		}
		}
	}
}

static void falsim_syscall_cov_exit(long id, long ret)
{
	u16 nr, outcome;
	u8 count, i;
	bool match;

	if (unlikely(id < 0 || is_global_init(current) ||
		     READ_ONCE(falsim_inspecting))) {
		current->falsim_sc_nr = -1;
		current->falsim_sc_count = 0;
		return;
	}

	nr = id >= 4095 ? 4095U : (u16)id;
	outcome = IS_ERR_VALUE((unsigned long)ret) ? (u16)(-ret) : 0U;
	match = (current->falsim_sc_nr == (s32)id);
	count = match ? min_t(u8, current->falsim_sc_count, 2) : 0;

	falsim_sc_insert(falsim_syscall_cov.l1, FALSIM_SYSCALL_L1_CAP,
			 &falsim_syscall_cov.hdr.l1_dropped,
			 falsim_sc_key(nr, outcome, FALSIM_SC_KIND_BASE, 0));

	for (i = 0; i < count; i++) {
		u8 kind = current->falsim_sc_kind[i];
		u64 val = current->falsim_sc_val[i];

		if (kind == FALSIM_SC_KIND_BIT0 || kind == FALSIM_SC_KIND_BIT1) {
			while (val) {
				u32 bit = __ffs64(val);

				val &= val - 1;
				falsim_sc_insert(falsim_syscall_cov.l2,
						 FALSIM_SYSCALL_L2_CAP,
						 &falsim_syscall_cov.hdr.l2_dropped,
						 falsim_sc_key(nr, outcome, kind, bit));
			}
		} else if (kind != 0) {
			falsim_sc_insert(falsim_syscall_cov.l2,
					 FALSIM_SYSCALL_L2_CAP,
					 &falsim_syscall_cov.hdr.l2_dropped,
					 falsim_sc_key(nr, outcome, kind, (u32)val));
		}
	}

	current->falsim_sc_nr = -1;
	current->falsim_sc_count = 0;
}

static void falsim_probe_sys_enter(void *data, struct pt_regs *regs, long id)
{
	unsigned long args[6];

	if (unlikely(READ_ONCE(falsim_inspecting)) && is_global_init(current))
		wait_event_idle(falsim_inspect_done, !READ_ONCE(falsim_inspecting));

	if (unlikely(++falsim_syscalls_since_exit >= FALSIM_SYSCALL_YIELD_BUDGET)) {
		WRITE_ONCE(falsim_syscalls_since_exit, 0);
		if (falsim_arch_is_compat_syscall() || id != __NR_sched_yield)
			yield();
	}

	if (falsim_arch_is_compat_syscall())
		return;

	falsim_syscall_cov_enter(regs, id);

	if (id == __NR_close) {
		syscall_get_arguments(current, regs, args);
		mutex_lock(&falsim_path_lock);
		falsim_report_close(args[0]);
		falsim_unlock(&falsim_path_lock);
	} else if (
#ifdef __NR_dup2
		   id == __NR_dup2 ||
#endif
		   id == __NR_dup3) {
		syscall_get_arguments(current, regs, args);
		if (args[0] != args[1]) {
			mutex_lock(&falsim_path_lock);
			falsim_report_close(args[1]);
			falsim_unlock(&falsim_path_lock);
		}
	}
}

static void falsim_io_write(struct pt_regs *regs, long id, long ret)
{
	unsigned long args[6];
	loff_t __user *off_out;
	struct file *file;
	unsigned int fd;
	loff_t end;
	struct {
		u64 pos;
		u32 count;
	} __packed w;

	switch (id) {
	case __NR_write:
	case __NR_writev:
	case __NR_pwrite64:
	case __NR_pwritev:
	case __NR_pwritev2:
	case __NR_sendfile:
		syscall_get_arguments(current, regs, args);
		fd = args[0];
		break;
	case __NR_copy_file_range:
		syscall_get_arguments(current, regs, args);
		fd = args[2];
		break;
	default:
		return;
	}
	file = fget(fd);
	if (!file)
		return;
	if (!S_ISREG(file_inode(file)->i_mode)) {
		fput(file);
		return;
	}

	off_out = (loff_t __user *)args[3];
	if (id == __NR_pwrite64 || id == __NR_pwritev ||
	    (id == __NR_pwritev2 && (long)args[3] != -1))
		w.pos = args[3];
	else if (id == __NR_copy_file_range && off_out &&
		 !get_user(end, off_out))
		w.pos = end - ret;
	else
		w.pos = file->f_pos - ret;
	w.count = ret;
	falsim_io_append(FALSIM_IO_WRITE, file, &w, sizeof(w));
	fput(file);
}

static void falsim_io_open(long fd)
{
	struct file *file = fget(fd);
	char *path;
	u8 kind;

	if (!file)
		return;
	kind = (file->f_mode & FMODE_WRITE) ? FALSIM_IO_WRITE_OPEN :
					      FALSIM_IO_READ_OPEN;
	if (S_ISREG(file_inode(file)->i_mode)) {
		path = d_path(&file->f_path, falsim_path_a, PATH_MAX);
		if (!IS_ERR(path)) {
			falsim_strip_deleted(path);
			falsim_io_append(kind, file, path, strlen(path));
		}
	}
	fput(file);
}

static void falsim_report_changes(struct pt_regs *regs, long id, long ret)
{
	unsigned long args[6];
	u64 how_flags;

	switch (id) {
#ifdef __NR_open
	case __NR_open:
#endif
	case __NR_openat:
	case __NR_openat2:
#ifdef __NR_creat
	case __NR_creat:
#endif
#ifdef __NR_unlink
	case __NR_unlink:
#endif
	case __NR_unlinkat:
#ifdef __NR_rename
	case __NR_rename:
#endif
	case __NR_renameat:
	case __NR_renameat2:
		break;
	default:
		return;
	}

	syscall_get_arguments(current, regs, args);
	mutex_lock(&falsim_path_lock);
	switch (id) {
#ifdef __NR_open
	case __NR_open:
		falsim_report_open(ret, args[1]);
		break;
#endif
	case __NR_openat:
		falsim_report_open(ret, args[2]);
		break;
	case __NR_openat2:
		if (!get_user(how_flags, (u64 __user *)args[2]))
			falsim_report_open(ret, how_flags);
		break;
#ifdef __NR_creat
	case __NR_creat:
		falsim_report_open(ret, O_CREAT | O_WRONLY | O_TRUNC);
		break;
#endif
#ifdef __NR_unlink
	case __NR_unlink:
		falsim_report_unlink(AT_FDCWD, args[0]);
		break;
#endif
	case __NR_unlinkat:
		falsim_report_unlink(args[0], args[1]);
		break;
#ifdef __NR_rename
	case __NR_rename:
		falsim_report_rename(AT_FDCWD, args[0], AT_FDCWD, args[1]);
		break;
#endif
	case __NR_renameat:
	case __NR_renameat2:
		falsim_report_rename(args[0], args[1], args[2], args[3]);
		break;
	}
	switch (id) {
#ifdef __NR_open
	case __NR_open:
#endif
	case __NR_openat:
	case __NR_openat2:
#ifdef __NR_creat
	case __NR_creat:
#endif
		falsim_io_open(ret);
		break;
	}
	falsim_unlock(&falsim_path_lock);
}

static void falsim_probe_sys_exit(void *data, struct pt_regs *regs, long ret)
{
	long id = syscall_get_nr(current, regs);
	struct inode *inode;
	struct file *file;
	char *path;

	if (falsim_arch_is_compat_syscall())
		return;

	falsim_syscall_cov_exit(id, ret);

	if (ret < 0)
		return;
	falsim_report_changes(regs, id, ret);
	if (ret > 0)
		falsim_io_write(regs, id, ret);

	switch (id) {
#ifdef __NR_open
	case __NR_open:
#endif
	case __NR_openat:
	case __NR_openat2:
		break;
	default:
		return;
	}
	file = fget(ret);
	if (!file)
		return;
	inode = file_inode(file);
	if (!(file->f_mode & FMODE_WRITE) && S_ISREG(inode->i_mode) &&
	    atomic_read(&inode->i_writecount) > 0) {
		mutex_lock(&falsim_path_lock);
		path = d_path(&file->f_path, falsim_path_a, PATH_MAX);
		if (!IS_ERR(path)) {
			falsim_strip_deleted(path);
			falsim_emit(FALSIM_EV_READ_OPEN, 0, current->tgid,
				    current->pid, file->f_flags, path,
				    strlen(path), NULL, 0);
		}
		falsim_unlock(&falsim_path_lock);
	}
	fput(file);
}

/*
 * /dev/falsim-stdout and /dev/falsim-stderr tag every write with the pid
 * that made it; /dev/falsim accepts timeline marks and 0-byte schedule points.
 */
static DEFINE_MUTEX(falsim_write_lock);
static u8 falsim_bounce[4096];

static ssize_t falsim_write(struct file *file, const char __user *ubuf,
			    size_t len, u16 kind, u32 aux)
{
	size_t done = 0;

	mutex_lock(&falsim_write_lock);
	while (done < len) {
		size_t n = min(len - done, sizeof(falsim_bounce));

		if (copy_from_user(falsim_bounce, ubuf + done, n)) {
			falsim_unlock(&falsim_write_lock);
			return done ? done : -EFAULT;
		}
		falsim_emit(kind, 0, current->tgid, current->pid, aux,
			    falsim_bounce, n, NULL, 0);
		done += n;
	}
	falsim_unlock(&falsim_write_lock);
	return done;
}

static ssize_t falsim_stdout_write(struct file *file, const char __user *buf,
				   size_t len, loff_t *off)
{
	return falsim_write(file, buf, len, FALSIM_EV_OUTPUT, 1);
}

static ssize_t falsim_stderr_write(struct file *file, const char __user *buf,
				   size_t len, loff_t *off)
{
	return falsim_write(file, buf, len, FALSIM_EV_OUTPUT, 2);
}

static ssize_t falsim_mark_write(struct file *file, const char __user *buf,
				 size_t len, loff_t *off)
{
	if (len == 0) {
		falsim_yield();
		return 0;
	}
	return falsim_write(file, buf, len, FALSIM_EV_MARK, 0);
}

/*
 * /dev/sysgenid: read-only 4-byte VM generation counter page (Linux SysGenID /
 * UBE interface). Exposing this lets crypto libraries such as AWS-LC opt out of
 * CPU-jitter timing loops (which reject deterministic virtual clocks) in favor
 * of getrandom(), and detect hypervisor RNG reseeds immediately.
 *
 * Contract: the generation increments on FALSIM_PENDING_RESEED (seeded forks
 * and branches that reseed the guest CRNG), and stays unchanged on exact replay
 * and same-seed schedule exploration so identical-seed schedules keep identical
 * RNG state. Read-only mmap() returns the live u32 counter page; open()/read()/
 * poll() implement a per-open change watcher (blocks or returns -EAGAIN until
 * the counter advances past the descriptor's last-seen value, never EOF).
 */
static u32 falsim_sysgenid_page[PAGE_SIZE / sizeof(u32)] __aligned(PAGE_SIZE);
static DECLARE_WAIT_QUEUE_HEAD(falsim_sysgenid_waitq);

struct falsim_sysgenid_watcher {
	struct mutex lock;
	u32 seen_gen;
};

static void falsim_sysgenid_bump(void)
{
	u32 next = READ_ONCE(falsim_sysgenid_page[0]) + 1;

	WRITE_ONCE(falsim_sysgenid_page[0], next);
	smp_wmb();
	wake_up_interruptible_all(&falsim_sysgenid_waitq);
}

static int falsim_sysgenid_open(struct inode *inode, struct file *file)
{
	struct falsim_sysgenid_watcher *w;

	w = kmalloc(sizeof(*w), GFP_KERNEL);
	if (!w)
		return -ENOMEM;
	mutex_init(&w->lock);
	WRITE_ONCE(w->seen_gen, READ_ONCE(falsim_sysgenid_page[0]));
	file->private_data = w;
	return 0;
}

static int falsim_sysgenid_release(struct inode *inode, struct file *file)
{
	struct falsim_sysgenid_watcher *w = file->private_data;

	if (w) {
		mutex_destroy(&w->lock);
		kfree(w);
	}
	return 0;
}

static ssize_t falsim_sysgenid_read(struct file *file, char __user *buf,
				    size_t len, loff_t *off)
{
	struct falsim_sysgenid_watcher *w = file->private_data;
	u32 cur;
	int ret;

	if (len < sizeof(cur))
		return -EINVAL;

	ret = mutex_lock_interruptible(&w->lock);
	if (ret)
		return ret;

	for (;;) {
		cur = READ_ONCE(falsim_sysgenid_page[0]);
		if (cur != w->seen_gen)
			break;
		if (file->f_flags & O_NONBLOCK) {
			mutex_unlock(&w->lock);
			return -EAGAIN;
		}
		mutex_unlock(&w->lock);
		ret = wait_event_interruptible(
			falsim_sysgenid_waitq,
			READ_ONCE(falsim_sysgenid_page[0]) != READ_ONCE(w->seen_gen));
		if (ret)
			return ret;
		ret = mutex_lock_interruptible(&w->lock);
		if (ret)
			return ret;
	}

	if (copy_to_user(buf, &cur, sizeof(cur))) {
		mutex_unlock(&w->lock);
		return -EFAULT;
	}
	WRITE_ONCE(w->seen_gen, cur);
	mutex_unlock(&w->lock);
	return sizeof(cur);
}

static __poll_t falsim_sysgenid_poll(struct file *file, poll_table *wait)
{
	struct falsim_sysgenid_watcher *w = file->private_data;

	poll_wait(file, &falsim_sysgenid_waitq, wait);
	if (READ_ONCE(falsim_sysgenid_page[0]) != READ_ONCE(w->seen_gen))
		return EPOLLIN | EPOLLRDNORM;
	return 0;
}

static int falsim_sysgenid_mmap(struct file *file, struct vm_area_struct *vma)
{
	if (vma->vm_flags & VM_WRITE)
		return -EACCES;
	if (vma->vm_pgoff != 0 || (vma->vm_end - vma->vm_start) > PAGE_SIZE)
		return -EINVAL;
	vm_flags_clear(vma, VM_MAYWRITE);
	return remap_pfn_range(vma, vma->vm_start,
			       PFN_DOWN(__pa_symbol(falsim_sysgenid_page)),
			       vma->vm_end - vma->vm_start,
			       vma->vm_page_prot);
}

static const struct file_operations falsim_sysgenid_fops = {
	.owner		= THIS_MODULE,
	.open		= falsim_sysgenid_open,
	.release	= falsim_sysgenid_release,
	.read		= falsim_sysgenid_read,
	.poll		= falsim_sysgenid_poll,
	.mmap		= falsim_sysgenid_mmap,
	.llseek		= noop_llseek,
};

/*
 * What the KVM of a node with nested_kvm does for its guests' SDK calls
 * (linux/falsim_l2.h). The process is the VMM's, and the thread the vCPU's.
 */
int falsim_l2_write(unsigned long stream, const void *buf, size_t len)
{
	bool output = stream == FALSIM_L2_STDOUT || stream == FALSIM_L2_STDERR;

	if (!output && stream != FALSIM_L2_MARK)
		return -EINVAL;
	if (len == 0) {
		if (!output)
			falsim_yield();
		return 0;
	}
	falsim_emit(output ? FALSIM_EV_OUTPUT : FALSIM_EV_MARK, 0,
		    current->tgid, current->pid, stream, buf, len, NULL, 0);
	return 0;
}

/*
 * Opens the coverage region as init sees it: a VMM may run in a root of its
 * own that has no /dev/falsim-cov, or as a user who may not open it.
 */
struct file *falsim_l2_coverage_file(void)
{
	struct file *file;
	struct path root;

	get_fs_root(init_pid_ns.child_reaper->fs, &root);
	scoped_with_kernel_creds()
		file = file_open_root(&root, "dev/falsim-cov",
				      O_RDWR | O_LARGEFILE, 0);
	path_put(&root);
	return file;
}

static const struct file_operations falsim_stdout_fops = {
	.owner	= THIS_MODULE,
	.write	= falsim_stdout_write,
};

static const struct file_operations falsim_stderr_fops = {
	.owner	= THIS_MODULE,
	.write	= falsim_stderr_write,
};

static const struct file_operations falsim_mark_fops = {
	.owner	= THIS_MODULE,
	.write	= falsim_mark_write,
};

static struct miscdevice falsim_devices[] = {
	{ MISC_DYNAMIC_MINOR, "falsim-stdout", &falsim_stdout_fops,
	  .mode = 0666 },
	{ MISC_DYNAMIC_MINOR, "falsim-stderr", &falsim_stderr_fops,
	  .mode = 0666 },
	{ MISC_DYNAMIC_MINOR, "falsim", &falsim_mark_fops, .mode = 0666 },
	{ MISC_DYNAMIC_MINOR, "sysgenid", &falsim_sysgenid_fops, .mode = 0444 },
};

/*
 * /dev/falsim-tty0 and /dev/falsim-tty1: raw TTY wrappers over stdout/stderr
 * so guest programs see isatty() == true while every write is still recorded
 * with the pid that made it.
 */
#define FALSIM_TTY_LINES	2
#define FALSIM_TTY_ROOM		65536

static struct tty_driver *falsim_tty_driver;
static struct tty_port falsim_tty_ports[FALSIM_TTY_LINES];
static const struct tty_port_operations falsim_tty_port_ops;

static int falsim_tty_open(struct tty_struct *tty, struct file *filp)
{
	set_bit(TTY_NO_WRITE_SPLIT, &tty->flags);
	return tty_port_open(&falsim_tty_ports[tty->index], tty, filp);
}

static void falsim_tty_close(struct tty_struct *tty, struct file *filp)
{
	tty_port_close(&falsim_tty_ports[tty->index], tty, filp);
}

static void falsim_tty_hangup(struct tty_struct *tty)
{
	tty_port_hangup(&falsim_tty_ports[tty->index]);
}

static ssize_t falsim_tty_write(struct tty_struct *tty, const u8 *buf,
				size_t count)
{
	u32 fd = tty->index + 1;
	size_t done = 0;

	while (done < count) {
		size_t n = min(count - done, FALSIM_PAYLOAD_MAX);

		falsim_emit(FALSIM_EV_OUTPUT, 0, current->tgid, current->pid,
			    fd, buf + done, n, NULL, 0);
		done += n;
	}
	return count;
}

static unsigned int falsim_tty_write_room(struct tty_struct *tty)
{
	return FALSIM_TTY_ROOM;
}

static const struct tty_operations falsim_tty_ops = {
	.open		= falsim_tty_open,
	.close		= falsim_tty_close,
	.hangup		= falsim_tty_hangup,
	.write		= falsim_tty_write,
	.write_room	= falsim_tty_write_room,
};

static int __init falsim_tty_init(void)
{
	struct tty_driver *driver;
	struct ktermios *t;
	int i, err;

	driver = tty_alloc_driver(FALSIM_TTY_LINES,
				  TTY_DRIVER_RESET_TERMIOS |
				  TTY_DRIVER_REAL_RAW);
	if (IS_ERR(driver))
		return PTR_ERR(driver);

	driver->driver_name = "falsim-tty";
	driver->name = "falsim-tty";
	driver->type = TTY_DRIVER_TYPE_SERIAL;
	driver->subtype = SERIAL_TYPE_NORMAL;
	driver->init_termios = tty_std_termios;
	t = &driver->init_termios;
	t->c_iflag &= ~(IGNBRK | BRKINT | PARMRK | ISTRIP | INLCR | IGNCR |
			ICRNL | IXON);
	t->c_oflag &= ~OPOST;
	t->c_lflag &= ~(ECHO | ECHONL | ICANON | ISIG | IEXTEN);
	t->c_cflag &= ~(CSIZE | PARENB);
	t->c_cflag |= CS8;
	tty_set_operations(driver, &falsim_tty_ops);

	for (i = 0; i < FALSIM_TTY_LINES; i++) {
		tty_port_init(&falsim_tty_ports[i]);
		falsim_tty_ports[i].ops = &falsim_tty_port_ops;
		tty_port_link_device(&falsim_tty_ports[i], driver, i);
	}

	err = tty_register_driver(driver);
	if (err) {
		tty_driver_kref_put(driver);
		for (i = 0; i < FALSIM_TTY_LINES; i++)
			tty_port_destroy(&falsim_tty_ports[i]);
		return err;
	}
	falsim_tty_driver = driver;
	return 0;
}

static int __init falsim_events_init(void)
{
	int i, err;

	if (!falsim_running)
		return 0;

	falsim_arch_events_init();
	falsim_syscall_cov_build_index();

	for (i = 0; i < ARRAY_SIZE(falsim_devices); i++) {
		err = misc_register(&falsim_devices[i]);
		if (err)
			return err;
	}

	err = falsim_tty_init();
	if (err)
		return err;

	WARN_ON(register_trace_sched_process_exec(falsim_probe_exec, NULL));
	WARN_ON(register_trace_sched_process_fork(falsim_probe_fork, NULL));
	WARN_ON(register_trace_sched_process_exit(falsim_probe_exit, NULL));
	WARN_ON(register_trace_sched_waking(falsim_probe_waking, NULL));
	WARN_ON(register_trace_signal_deliver(falsim_probe_signal, NULL));
	WARN_ON(register_trace_sys_enter(falsim_probe_sys_enter, NULL));
	WARN_ON(register_trace_sys_exit(falsim_probe_sys_exit, NULL));
	WARN_ON(register_reboot_notifier(&falsim_reboot_nb));
	return 0;
}
device_initcall(falsim_events_init);
