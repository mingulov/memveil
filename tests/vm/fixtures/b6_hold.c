// SPDX-License-Identifier: GPL-2.0-only
/* Committed B6 holder fixture: drives dmabuf workloads W1, W2, W4-W6
 * against /dev/dma_heap/system and prints machine-checkable B6_*
 * witness tuples (never addresses). Modes:
 *
 *   b6_hold w1            two-holder retention to last-ref
 *   b6_hold w2 <trigger>  alloc, then fire the oracle attach cycle
 *   b6_hold w4 <seconds>  hold two buffers across mid-window scans
 *   b6_hold w5 <seconds>  over-size-offset mmap (must fail), hold live
 *   b6_hold w6            alloc, release, realloc (ino-reuse probe)
 *   b6_hold wpre <secs>   alloc, sleep, then mmap+close (pre-existing leg:
 *                         the row starts the holder before record attaches,
 *                         so the birth predates the window and only the
 *                         use and release land inside it)
 *
 * B6_CLOSE rows carry t=<CLOCK_MONOTONIC ns> beside the close
 * order: the stamp reads BEFORE the close call, so the last
 * close's t is a lower bound the release fact must land
 * after, on the same clock the probe stamps.
 *
 * Build in guest: cc -O2 -o b6_hold b6_hold.c
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/dma-heap.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int heap_fd = -1;

static int heap_alloc(unsigned int len)
{
	struct dma_heap_allocation_data alloc;

	memset(&alloc, 0, sizeof(alloc));
	alloc.len = len;
	alloc.fd_flags = O_RDWR | O_CLOEXEC;
	if (ioctl(heap_fd, DMA_HEAP_IOCTL_ALLOC, &alloc) < 0)
		return -errno;
	return (int)alloc.fd;
}

static void print_fstat(int fd)
{
	struct stat st;

	if (fstat(fd, &st) < 0) {
		printf("B6_FSTAT_FAIL errno=%d\n", errno);
		return;
	}
	printf("B6_FSTAT ino=%lu\n", (unsigned long)st.st_ino);
}

static void print_close(int order)
{
	struct timespec ts;

	if (clock_gettime(CLOCK_MONOTONIC, &ts) < 0) {
		printf("B6_CLOSE pid=%d order=%d t=0\n", getpid(),
		       order);
		return;
	}
	printf("B6_CLOSE pid=%d order=%d t=%llu\n", getpid(), order,
	       (unsigned long long)ts.tv_sec * 1000000000ull +
		       (unsigned long long)ts.tv_nsec);
}

static int open_heap(void)
{
	heap_fd = open("/dev/dma_heap/system", O_RDWR | O_CLOEXEC);
	if (heap_fd < 0) {
		printf("B6_ALLOC heap=system len=4096 fd_ok=0 errno=%d\n",
		       errno);
		return -1;
	}
	return 0;
}

static int send_fd(int sock, int fd)
{
	char c = 'x';
	struct iovec iov = { .iov_base = &c, .iov_len = 1 };
	char buf[CMSG_SPACE(sizeof(int))];
	struct msghdr msg = { 0 };

	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	msg.msg_control = buf;
	msg.msg_controllen = sizeof(buf);
	{
		struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);

		cmsg->cmsg_level = SOL_SOCKET;
		cmsg->cmsg_type = SCM_RIGHTS;
		cmsg->cmsg_len = CMSG_LEN(sizeof(int));
		memcpy(CMSG_DATA(cmsg), &fd, sizeof(int));
	}
	return sendmsg(sock, &msg, 0) < 0 ? -errno : 0;
}

static int recv_fd(int sock)
{
	char c;
	struct iovec iov = { .iov_base = &c, .iov_len = 1 };
	char buf[CMSG_SPACE(sizeof(int))];
	struct msghdr msg = { 0 };
	struct cmsghdr *cmsg;
	int fd;

	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	msg.msg_control = buf;
	msg.msg_controllen = sizeof(buf);
	if (recvmsg(sock, &msg, 0) < 0)
		return -errno;
	cmsg = CMSG_FIRSTHDR(&msg);
	if (!cmsg || cmsg->cmsg_type != SCM_RIGHTS)
		return -EPROTO;
	memcpy(&fd, CMSG_DATA(cmsg), sizeof(int));
	return fd;
}

/* W1: parent mmaps, passes the fd to a child, closes first (put,
 * not destruction); the child proves the mapping survived, then
 * performs the last close (release).
 */
static int run_w1(void)
{
	int dmabuf, sv[2];
	void *p;
	pid_t pid;

	dmabuf = heap_alloc(4096);
	if (dmabuf < 0) {
		printf("B6_ALLOC heap=system len=4096 fd_ok=0 errno=%d\n",
		       -dmabuf);
		return 2;
	}
	printf("B6_ALLOC heap=system len=4096 fd_ok=1\n");
	print_fstat(dmabuf);
	p = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED,
		 dmabuf, 0);
	if (p == MAP_FAILED) {
		printf("B6_MMAP pid=%d result=%d\n", getpid(), -errno);
		return 2;
	}
	printf("B6_MMAP pid=%d result=0\n", getpid());
	memset(p, 0xA5, 4096);
	if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) < 0)
		return 2;
	pid = fork();
	if (pid == 0) {
		unsigned char v;
		void *q;
		char go;
		int cfd;

		close(sv[0]);
		close(heap_fd);
		close(dmabuf);
		munmap(p, 4096);
		cfd = recv_fd(sv[1]);
		if (cfd < 0)
			_exit(3);
		if (read(sv[1], &go, 1) != 1)
			_exit(3); /* wait: parent closed first */
		q = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
			 MAP_SHARED, cfd, 0);
		if (q == MAP_FAILED) {
			printf("B6_MMAP pid=%d result=%d\n", getpid(),
			       -errno);
			_exit(3);
		}
		printf("B6_MMAP pid=%d result=0\n", getpid());
		v = ((unsigned char *)q)[0];
		printf("B6_AFTER_CLOSE pid=%d value=%02x retained=%d\n",
		       getpid(), v, v == 0xA5 ? 1 : 0);
		munmap(q, 4096);
		print_close(2);
		close(cfd);
		_exit(v == 0xA5 ? 0 : 4);
	}
	close(sv[1]);
	if (send_fd(sv[0], dmabuf) < 0)
		return 2;
	munmap(p, 4096);
	print_close(1);
	close(dmabuf);
	if (write(sv[0], "g", 1) != 1)
		return 2;
	{
		int st;

		waitpid(pid, &st, 0);
		close(sv[0]);
		printf("B6_DONE exit=%d\n", WEXITSTATUS(st));
		return WEXITSTATUS(st) == 0 ? 0 : 5;
	}
}

/* W2: alloc, then fire one oracle attach cycle through the /proc
 * trigger. The oracle dmesg carries the per-step witness.
 */
static int run_w2(const char *trigger)
{
	int dmabuf, tfd, rc = 0;
	char num[32];
	int len;

	/* Two pages: the attach-cycle witness freezes nents=2. */
	dmabuf = heap_alloc(8192);
	if (dmabuf < 0) {
		printf("B6_ALLOC heap=system len=8192 fd_ok=0 errno=%d\n",
		       -dmabuf);
		return 2;
	}
	printf("B6_ALLOC heap=system len=8192 fd_ok=1\n");
	print_fstat(dmabuf);
	tfd = open(trigger, O_WRONLY | O_CLOEXEC);
	if (tfd < 0) {
		printf("B6_ATTACH_CYCLE trigger=fail errno=%d\n", errno);
		rc = 2;
		goto out;
	}
	len = snprintf(num, sizeof(num), "%d\n", dmabuf);
	if (write(tfd, num, (size_t)len) != len) {
		printf("B6_ATTACH_CYCLE trigger=fail errno=%d\n", errno);
		rc = 2;
		close(tfd);
		goto out;
	}
	close(tfd);
	printf("B6_ATTACH_CYCLE trigger=ok\n");
out:
	close(dmabuf);
	printf("B6_DONE exit=%d\n", rc);
	return rc;
}

/* W4: hold two buffers across the row script's mid-window scans. */
static int run_w4(unsigned int hold_secs)
{
	int a, b;

	a = heap_alloc(4096);
	if (a < 0) {
		printf("B6_ALLOC heap=system len=4096 fd_ok=0 errno=%d\n",
		       -a);
		return 2;
	}
	printf("B6_ALLOC heap=system len=4096 fd_ok=1\n");
	print_fstat(a);
	b = heap_alloc(4096);
	if (b < 0) {
		printf("B6_ALLOC heap=system len=4096 fd_ok=0 errno=%d\n",
		       -b);
		close(a);
		return 2;
	}
	printf("B6_ALLOC heap=system len=4096 fd_ok=1\n");
	print_fstat(b);
	sleep(hold_secs);
	close(a);
	close(b);
	printf("B6_DONE exit=0\n");
	return 0;
}

/* W5: an over-size-offset mmap must fail; the buffer stays live
 * (held past the record window, released only at exit).
 */
static int run_w5(unsigned int hold_secs)
{
	int dmabuf;
	void *p;

	dmabuf = heap_alloc(4096);
	if (dmabuf < 0) {
		printf("B6_ALLOC heap=system len=4096 fd_ok=0 errno=%d\n",
		       -dmabuf);
		return 2;
	}
	printf("B6_ALLOC heap=system len=4096 fd_ok=1\n");
	print_fstat(dmabuf);
	p = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED,
		 dmabuf, (off_t)1 << 40);
	if (p == MAP_FAILED) {
		printf("B6_MMAP pid=%d result=%d\n", getpid(), -errno);
	} else {
		printf("B6_MMAP pid=%d result=0 UNEXPECTED_SUCCESS\n",
		       getpid());
		munmap(p, 4096);
		close(dmabuf);
		printf("B6_DONE exit=3\n");
		return 3;
	}
	sleep(hold_secs);
	close(dmabuf);
	printf("B6_DONE exit=0\n");
	return 0;
}

/* WPRE: alloc, sleep past the record attach, then mmap and
 * close. The birth (export+fd) predates the window, so the
 * in-window mmap lands on an unknown ino and mints the
 * pre-existing line; the close then releases it.
 */
static int run_wpre(unsigned int wait_secs)
{
	int dmabuf;
	void *p;

	dmabuf = heap_alloc(4096);
	if (dmabuf < 0) {
		printf("B6_ALLOC heap=system len=4096 fd_ok=0 errno=%d\n",
		       -dmabuf);
		return 2;
	}
	printf("B6_ALLOC heap=system len=4096 fd_ok=1\n");
	print_fstat(dmabuf);
	sleep(wait_secs);
	p = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED,
		 dmabuf, 0);
	if (p == MAP_FAILED) {
		printf("B6_MMAP pid=%d result=%d\n", getpid(), -errno);
		close(dmabuf);
		printf("B6_DONE exit=2\n");
		return 2;
	}
	printf("B6_MMAP pid=%d result=0\n", getpid());
	memset(p, 0xA5, 4096);
	munmap(p, 4096);
	print_close(1);
	close(dmabuf);
	printf("B6_DONE exit=0\n");
	return 0;
}

/* W6: alloc, release, realloc; the witness records both inos so
 * the judge sees a recycle (same ino) or two fresh lineages.
 */
static int run_w6(void)
{
	int first, second;

	first = heap_alloc(4096);
	if (first < 0) {
		printf("B6_ALLOC heap=system len=4096 fd_ok=0 errno=%d\n",
		       -first);
		return 2;
	}
	printf("B6_ALLOC heap=system len=4096 fd_ok=1\n");
	print_fstat(first);
	close(first);
	second = heap_alloc(4096);
	if (second < 0) {
		printf("B6_ALLOC heap=system len=4096 fd_ok=0 errno=%d\n",
		       -second);
		return 2;
	}
	printf("B6_ALLOC heap=system len=4096 fd_ok=1\n");
	print_fstat(second);
	close(second);
	printf("B6_DONE exit=0\n");
	return 0;
}

int main(int argc, char **argv)
{
	int rc;

	setvbuf(stdout, NULL, _IONBF, 0);
	if (argc < 2) {
		fprintf(stderr,
			"usage: b6_hold <w1|w2|w4|w5|w6|wpre> [...]\n");
		return 2;
	}
	if (open_heap() < 0)
		return 2;
	if (!strcmp(argv[1], "w1")) {
		rc = run_w1();
	} else if (!strcmp(argv[1], "w2") && argc >= 3) {
		rc = run_w2(argv[2]);
	} else if (!strcmp(argv[1], "w4") && argc >= 3) {
		rc = run_w4((unsigned int)atoi(argv[2]));
	} else if (!strcmp(argv[1], "w5") && argc >= 3) {
		rc = run_w5((unsigned int)atoi(argv[2]));
	} else if (!strcmp(argv[1], "w6")) {
		rc = run_w6();
	} else if (!strcmp(argv[1], "wpre") && argc >= 3) {
		rc = run_wpre((unsigned int)atoi(argv[2]));
	} else {
		fprintf(stderr,
			"usage: b6_hold <w1|w2|w4|w5|w6|wpre> [...]\n");
		rc = 2;
	}
	close(heap_fd);
	return rc;
}
