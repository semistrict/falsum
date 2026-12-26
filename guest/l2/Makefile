# SPDX-License-Identifier: GPL-2.0
# falsim_l2.ko, for the kernel of a VM that runs inside a Falsim node:
#
#   make -C <that kernel's build tree> M=<this directory> modules
#
# or, to build it into that kernel, copy this directory and ../linux/falsim_l2.h
# into its source and add `obj-y += <directory>/` to a Makefile there.
ccflags-y += -I$(src)/../linux
ifdef KBUILD_EXTMOD
obj-m := falsim_l2.o
else
obj-y := falsim_l2.o
endif
