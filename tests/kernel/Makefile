# SPDX-License-Identifier: GPL-2.0-only
# Test-only oracle module build. KDIR defaults to the running
# kernel's build tree; the VM harness overrides it for the guest
# kernel. This makefile never installs or loads the module.

obj-m += memveil_dma_oracle.o
obj-m += memveil_region_oracle.o
obj-m += memveil_exposure_oracle.o
obj-m += memveil_dmabuf_oracle.o
obj-m += memveil_shared_witness.o
obj-m += memveil_sg_oracle.o

# Ask the kernel tree, not the version: enterprise kernels backport.
ifdef KERNELRELEASE
ifneq ($(shell grep -sw cc_mkdec $(objtree)/Module.symvers),)
CFLAGS_memveil_shared_witness.o += -DWITNESS_HAVE_CC_MKDEC
endif
ifneq ($(shell grep -sw defpool $(srctree)/include/linux/swiotlb.h),)
CFLAGS_memveil_shared_witness.o += -DWITNESS_HAVE_DEFPOOL
endif
endif

KDIR ?= /lib/modules/$(shell uname -r)/build

all:
	$(MAKE) -C $(KDIR) M=$(CURDIR) modules

clean:
	$(MAKE) -C $(KDIR) M=$(CURDIR) clean
