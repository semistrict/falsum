// SPDX-License-Identifier: GPL-2.0
/*
 * The Falsim SDK's devices, in a VM that runs inside a Falsim node with
 * nested KVM: /dev/falsim, /dev/falsim-stdout, /dev/falsim-stderr and
 * /dev/falsim-cov, the same as the node's own. Programs that use any of
 * Falsim's SDKs work here as they do on the node: a probe counts in the
 * node's coverage region, and a mark or a line of output is the node's.
 *
 * It needs no help from the VMM, only from the node's KVM, by the hypercalls
 * of falsim_l2.h. Anywhere else, the module does not load.
 */
#include <linux/err.h>
#include "falsim_l2.h"
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/io.h>
#include <linux/kvm_para.h>
#include <linux/miscdevice.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/slab.h>
#include <linux/uaccess.h>

static phys_addr_t falsim_coverage;

/* What a write is copied to for the hypercall, which takes one address. */
static DEFINE_MUTEX(falsim_write_lock);
static void *falsim_bounce;

static ssize_t falsim_write(const char __user *ubuf, size_t len,
			    unsigned long stream)
{
	size_t done = 0;
	ssize_t ret = 0;

	mutex_lock(&falsim_write_lock);
	/* A write of no bytes is a schedule point, and so is one hypercall. */
	do {
		size_t n = min(len - done, FALSIM_L2_WRITE_MAX);

		if (copy_from_user(falsim_bounce, ubuf + done, n)) {
			ret = -EFAULT;
			break;
		}
		if (kvm_hypercall3(FALSIM_L2_HC_WRITE, stream,
				   virt_to_phys(falsim_bounce), n)) {
			ret = -EIO;
			break;
		}
		done += n;
	} while (done < len);
	mutex_unlock(&falsim_write_lock);
	return done ? done : ret;
}

static ssize_t falsim_mark_write(struct file *file, const char __user *buf,
				 size_t len, loff_t *off)
{
	return falsim_write(buf, len, FALSIM_L2_MARK);
}

static ssize_t falsim_stdout_write(struct file *file, const char __user *buf,
				   size_t len, loff_t *off)
{
	return falsim_write(buf, len, FALSIM_L2_STDOUT);
}

static ssize_t falsim_stderr_write(struct file *file, const char __user *buf,
				   size_t len, loff_t *off)
{
	return falsim_write(buf, len, FALSIM_L2_STDERR);
}

static int falsim_cov_mmap(struct file *file, struct vm_area_struct *vma)
{
	/* The SDKs' processes share the region; a private copy counts nowhere. */
	if (!(vma->vm_flags & VM_SHARED))
		return -EINVAL;
	/* Ordinary memory, so mapped as such: vm_page_prot is write-back. */
	return vm_iomap_memory(vma, falsim_coverage, FALSIM_L2_COVERAGE_SIZE);
}

static const struct file_operations falsim_mark_fops = {
	.owner	= THIS_MODULE,
	.write	= falsim_mark_write,
};

static const struct file_operations falsim_stdout_fops = {
	.owner	= THIS_MODULE,
	.write	= falsim_stdout_write,
};

static const struct file_operations falsim_stderr_fops = {
	.owner	= THIS_MODULE,
	.write	= falsim_stderr_write,
};

static const struct file_operations falsim_cov_fops = {
	.owner	= THIS_MODULE,
	.mmap	= falsim_cov_mmap,
	.llseek	= noop_llseek,
};

static struct miscdevice falsim_devices[] = {
	{ MISC_DYNAMIC_MINOR, "falsim", &falsim_mark_fops, .mode = 0666 },
	{ MISC_DYNAMIC_MINOR, "falsim-stdout", &falsim_stdout_fops,
	  .mode = 0666 },
	{ MISC_DYNAMIC_MINOR, "falsim-stderr", &falsim_stderr_fops,
	  .mode = 0666 },
	{ MISC_DYNAMIC_MINOR, "falsim-cov", &falsim_cov_fops, .mode = 0666 },
};

static void falsim_l2_remove(int registered)
{
	while (registered-- > 0)
		misc_deregister(&falsim_devices[registered]);
	kfree(falsim_bounce);
}

static int __init falsim_l2_init(void)
{
	long gpa;
	int i, err;

	if (!kvm_para_available())
		return -ENODEV;
	gpa = kvm_hypercall0(FALSIM_L2_HC_COVERAGE);
	if (gpa <= 0)
		return -ENODEV;
	falsim_coverage = gpa;

	falsim_bounce = kmalloc(FALSIM_L2_WRITE_MAX, GFP_KERNEL);
	if (!falsim_bounce)
		return -ENOMEM;
	for (i = 0; i < ARRAY_SIZE(falsim_devices); i++) {
		err = misc_register(&falsim_devices[i]);
		if (err) {
			falsim_l2_remove(i);
			return err;
		}
	}
	return 0;
}

static void __exit falsim_l2_exit(void)
{
	falsim_l2_remove(ARRAY_SIZE(falsim_devices));
}

module_init(falsim_l2_init);
module_exit(falsim_l2_exit);
MODULE_DESCRIPTION("The Falsim SDK's devices inside an inner VM");
MODULE_LICENSE("GPL");
