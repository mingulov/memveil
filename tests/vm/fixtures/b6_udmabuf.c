// SPDX-License-Identifier: GPL-2.0-only
/* Committed B6 generic-negative fixture: udmabuf alloc/mmap/close
 * cycle printing B6_* witness tuples. The udmabuf exporter is
 * generic (tag 0), so the campaign judge asserts zero positives.
 *
 * Build in guest: cc -O2 -o b6_udmabuf b6_udmabuf.c
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/udmabuf.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

int main(void)
{
	int mem, dev, dmabuf;
	void *p;
	struct udmabuf_create create;
	struct stat st;

	setvbuf(stdout, NULL, _IONBF, 0);
	mem = memfd_create("b6udmabuf", MFD_ALLOW_SEALING);
	if (mem < 0) {
		printf("B6_ALLOC heap=udmabuf len=4096 fd_ok=0 errno=%d\n",
		       errno);
		return 2;
	}
	if (ftruncate(mem, 4096) < 0) {
		printf("B6_ALLOC heap=udmabuf len=4096 fd_ok=0 errno=%d\n",
		       errno);
		return 2;
	}
	if (fcntl(mem, F_ADD_SEALS, F_SEAL_SHRINK) < 0) {
		printf("B6_ALLOC heap=udmabuf len=4096 fd_ok=0 errno=%d\n",
		       errno);
		return 2;
	}
	dev = open("/dev/udmabuf", O_RDWR | O_CLOEXEC);
	if (dev < 0) {
		printf("B6_ALLOC heap=udmabuf len=4096 fd_ok=0 errno=%d\n",
		       errno);
		return 2;
	}
	memset(&create, 0, sizeof(create));
	create.memfd = (unsigned int)mem;
	create.offset = 0;
	create.size = 4096;
	dmabuf = ioctl(dev, UDMABUF_CREATE, &create);
	if (dmabuf < 0) {
		printf("B6_ALLOC heap=udmabuf len=4096 fd_ok=0 errno=%d\n",
		       errno);
		return 2;
	}
	printf("B6_ALLOC heap=udmabuf len=4096 fd_ok=1\n");
	if (fstat(dmabuf, &st) == 0)
		printf("B6_FSTAT ino=%lu\n", (unsigned long)st.st_ino);
	p = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED,
		 dmabuf, 0);
	if (p == MAP_FAILED) {
		printf("B6_MMAP pid=%d result=%d\n", getpid(), -errno);
		return 2;
	}
	printf("B6_MMAP pid=%d result=0\n", getpid());
	memset(p, 0x5A, 4096);
	munmap(p, 4096);
	close(dmabuf);
	close(dev);
	close(mem);
	printf("B6_DONE exit=0\n");
	return 0;
}
