/* SPDX-License-Identifier: GPL-2.0-only */

/* MemVeil dmabuf oracle: test-only kernel module.
 *
 * Scenario-driven ground truth for the shared-buffers surface.
 * A misc device whose /proc triggers import a dmabuf fd from the
 * WRITER's process (dma_buf_get), attach it to the misc device,
 * map/unmap it, then detach/put. The plain trigger attaches
 * statically (dma_buf_attach); the _dyn trigger attaches
 * dynamically (dma_buf_dynamic_attach with importer ops).
 * Every step is dmesg-logged with a "memveil_dmabuf_oracle:"
 * prefix carrying op/outcome/count (plus nents on map), never
 * addresses; a scenario line reports the attach mode plus the
 * balanced-at-unload verdict the campaign judge asserts.
 *
 * The module never imports MemVeil code and never applies
 * reducer math: it is ground truth, not a second
 * implementation. It refuses to load without the explicit
 * mv_dmabuf_arm=1 parameter, binds no real hardware, and
 * performs no DMA to real devices.
 */

#include <linux/atomic.h>
#include <linux/dma-buf.h>
#include <linux/dma-map-ops.h>
#include <linux/fs.h>
#include <linux/miscdevice.h>
#include <linux/module.h>
#include <linux/proc_fs.h>
#include <linux/slab.h>
#include <linux/uaccess.h>

#define MV_DMABUF_PROC_NAME "memveil_dmabuf_trigger"
#define MV_DMABUF_PROC_DYN_NAME "memveil_dmabuf_trigger_dyn"
#define MV_DMABUF_TAG "memveil_dmabuf_oracle"

static bool mv_dmabuf_arm;
module_param(mv_dmabuf_arm, bool, 0444);
MODULE_PARM_DESC(mv_dmabuf_arm,
		 "Arm the dmabuf cycle script (test-only, default off)");

static struct miscdevice mv_dmabuf_misc;
static atomic_t mv_dmabuf_cycles = ATOMIC_INIT(0);
static atomic_t mv_dmabuf_attached = ATOMIC_INIT(0);
static atomic_t mv_dmabuf_mapped = ATOMIC_INIT(0);

#define mv_ledger(op, outcome, count) \
	pr_info(MV_DMABUF_TAG ": op=" op " outcome=" outcome \
		" count=%d\n", (count))
#define mv_ledger_nents(op, outcome, count, nents) \
	pr_info(MV_DMABUF_TAG ": op=" op " outcome=" outcome \
		" count=%d nents=%u\n", (count), (nents))

/* Dynamic-attach importer ops: a non-NULL ops table is
 * what makes the attachment dynamic (the tracepoint's
 * is_dynamic reads !!importer_ops); the move callback is
 * optional and stays NULL.
 */
static const struct dma_buf_attach_ops mv_dmabuf_attach_ops = {
	.allow_peer2peer = false,
};

static ssize_t mv_dmabuf_cycle(int fd, bool dynamic)
{
	struct dma_buf *db;
	struct dma_buf_attachment *att;
	struct sg_table *sgt;
	struct device *dev = mv_dmabuf_misc.this_device;

	db = dma_buf_get(fd);
	if (IS_ERR(db)) {
		mv_ledger("get", "fail", 0);
		return PTR_ERR(db);
	}
	mv_ledger("get", "ok", 1);

	if (dynamic)
		att = dma_buf_dynamic_attach(db, dev,
					     &mv_dmabuf_attach_ops, NULL);
	else
		att = dma_buf_attach(db, dev);
	if (IS_ERR(att)) {
		mv_ledger("attach", "fail", 0);
		dma_buf_put(db);
		mv_ledger("put", "ok", 1);
		return PTR_ERR(att);
	}
	atomic_inc(&mv_dmabuf_attached);
	mv_ledger("attach", "ok", atomic_read(&mv_dmabuf_attached));

	sgt = dma_buf_map_attachment(att, DMA_BIDIRECTIONAL);
	if (IS_ERR(sgt)) {
		mv_ledger("map", "fail", 0);
		dma_buf_detach(db, att);
		atomic_dec(&mv_dmabuf_attached);
		dma_buf_put(db);
		mv_ledger("put", "ok", 1);
		return PTR_ERR(sgt);
	}
	atomic_inc(&mv_dmabuf_mapped);
	mv_ledger_nents("map", "ok", atomic_read(&mv_dmabuf_mapped),
			sgt->nents);

	dma_buf_unmap_attachment(att, sgt, DMA_BIDIRECTIONAL);
	atomic_dec(&mv_dmabuf_mapped);
	mv_ledger("unmap", "ok", 1);

	dma_buf_detach(db, att);
	atomic_dec(&mv_dmabuf_attached);
	mv_ledger("detach", "ok", 1);

	dma_buf_put(db);
	mv_ledger("put", "ok", 1);
	atomic_inc(&mv_dmabuf_cycles);
	pr_info(MV_DMABUF_TAG ": scenario=%s mode=%s balanced=%d\n",
		dynamic ? "w2" : "w2-static",
		dynamic ? "dynamic" : "static",
		atomic_read(&mv_dmabuf_attached) == 0 &&
		atomic_read(&mv_dmabuf_mapped) == 0 ? 1 : 0);
	return 0;
}

static ssize_t mv_dmabuf_trigger_write(struct file *f,
				       const char __user *ubuf,
				       size_t len, loff_t *off)
{
	char kbuf[32];
	int fd, rc;
	long v;
	ssize_t done;

	if (len >= sizeof(kbuf))
		return -EINVAL;
	if (copy_from_user(kbuf, ubuf, len))
		return -EFAULT;
	kbuf[len] = '\0';
	rc = kstrtol(kbuf, 10, &v);
	if (rc)
		return rc;
	fd = (int)v;

	done = mv_dmabuf_cycle(fd, false);
	if (done)
		return done;
	return len;
}

static ssize_t mv_dmabuf_trigger_dyn_write(struct file *f,
					   const char __user *ubuf,
					   size_t len, loff_t *off)
{
	char kbuf[32];
	int fd, rc;
	long v;
	ssize_t done;

	if (len >= sizeof(kbuf))
		return -EINVAL;
	if (copy_from_user(kbuf, ubuf, len))
		return -EFAULT;
	kbuf[len] = '\0';
	rc = kstrtol(kbuf, 10, &v);
	if (rc)
		return rc;
	fd = (int)v;

	done = mv_dmabuf_cycle(fd, true);
	if (done)
		return done;
	return len;
}

static const struct proc_ops mv_dmabuf_proc_ops = {
	.proc_write = mv_dmabuf_trigger_write,
};

static const struct proc_ops mv_dmabuf_proc_dyn_ops = {
	.proc_write = mv_dmabuf_trigger_dyn_write,
};

static int __init mv_dmabuf_init(void)
{
	int rc;

	if (!mv_dmabuf_arm) {
		pr_err(MV_DMABUF_TAG
		       ": refusing to load without mv_dmabuf_arm=1\n");
		return -EPERM;
	}
	mv_dmabuf_misc.minor = MISC_DYNAMIC_MINOR;
	mv_dmabuf_misc.name = "memveil-dmabuf-oracle";
	mv_dmabuf_misc.mode = 0666;
	rc = misc_register(&mv_dmabuf_misc);
	if (rc)
		return rc;
	rc = dma_coerce_mask_and_coherent(mv_dmabuf_misc.this_device,
					  DMA_BIT_MASK(64));
	if (rc) {
		misc_deregister(&mv_dmabuf_misc);
		return rc;
	}
	if (!proc_create(MV_DMABUF_PROC_NAME, 0222, NULL,
			 &mv_dmabuf_proc_ops)) {
		misc_deregister(&mv_dmabuf_misc);
		return -ENOMEM;
	}
	if (!proc_create(MV_DMABUF_PROC_DYN_NAME, 0222, NULL,
			 &mv_dmabuf_proc_dyn_ops)) {
		remove_proc_entry(MV_DMABUF_PROC_NAME, NULL);
		misc_deregister(&mv_dmabuf_misc);
		return -ENOMEM;
	}
	pr_info(MV_DMABUF_TAG ": loaded\n");
	return 0;
}

static void __exit mv_dmabuf_exit(void)
{
	remove_proc_entry(MV_DMABUF_PROC_DYN_NAME, NULL);
	remove_proc_entry(MV_DMABUF_PROC_NAME, NULL);
	misc_deregister(&mv_dmabuf_misc);
	pr_info(MV_DMABUF_TAG ": unloaded cycles=%d attached=%d mapped=%d\n",
		atomic_read(&mv_dmabuf_cycles),
		atomic_read(&mv_dmabuf_attached),
		atomic_read(&mv_dmabuf_mapped));
}

module_init(mv_dmabuf_init);
module_exit(mv_dmabuf_exit);
MODULE_LICENSE("GPL");
MODULE_IMPORT_NS("DMA_BUF");
MODULE_AUTHOR("MemVeil test fixtures");
MODULE_DESCRIPTION("Test-only dmabuf attach-cycle oracle");
MODULE_VERSION("0.4.1");
