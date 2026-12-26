/* SPDX-License-Identifier: GPL-2.0 */
/*
 * The SDK inside an inner VM: what a guest (L2) of a Falsim node's KVM asks
 * that KVM for, so that its programs' probes, BUGGIFY sites, assertions and
 * marks reach the node's run as those of the node's own programs do.
 *
 * Two hypercalls, made from the guest kernel in 64-bit mode. A KVM that is
 * not a Falsim node's answers -KVM_ENOSYS to both.
 *
 * FALSIM_L2_HC_COVERAGE() returns the guest physical address of the node's
 * coverage region (/dev/falsim-cov), FALSIM_L2_COVERAGE_SIZE bytes of
 * write-back memory which the first call puts at the top of the guest's
 * physical address space. Stores to it make no exit. Its address stays the
 * same for as long as the VM lives, a reset included.
 *
 * FALSIM_L2_HC_WRITE(stream, gpa, len) writes the `len` bytes at `gpa` to
 * /dev/falsim, /dev/falsim-stdout or /dev/falsim-stderr of the node, at most
 * FALSIM_L2_WRITE_MAX of them, as one write. With no bytes it is a schedule
 * point, as a write of no bytes to /dev/falsim is. Returns 0.
 */
#ifndef _LINUX_FALSIM_L2_H
#define _LINUX_FALSIM_L2_H

#define FALSIM_L2_HC_COVERAGE	0x46534c00	/* "FSL" */
#define FALSIM_L2_HC_WRITE	0x46534c01

#define FALSIM_L2_COVERAGE_SIZE	(4UL << 20)
#define FALSIM_L2_WRITE_MAX	4096UL

#define FALSIM_L2_MARK		0	/* /dev/falsim */
#define FALSIM_L2_STDOUT	1	/* /dev/falsim-stdout */
#define FALSIM_L2_STDERR	2	/* /dev/falsim-stderr */

#ifdef CONFIG_FALSIM_GUEST
#include <linux/types.h>

struct file;

/* The node's side of the hypercalls, for its KVM (falsim_common.c). */
struct file *falsim_l2_coverage_file(void);
int falsim_l2_write(unsigned long stream, const void *buf, size_t len);
#endif

#endif /* _LINUX_FALSIM_L2_H */
