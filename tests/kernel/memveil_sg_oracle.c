/* SPDX-License-Identifier: GPL-2.0-only */

/* MemVeil scatter-list oracle: test-only kernel module.
 *
 * Maps and unmaps scatter lists of known size against a synthetic
 * platform device and logs the entry count and the exact byte total
 * of each with an "mv-sg-oracle:" prefix. With mv_sg_oracle_rounds
 * set it instead measures how long one map and one unmap take.
 *
 * The module takes nothing from MemVeil: it is ground truth. It
 * refuses to load without mv_sg_oracle_arm=1, binds no real hardware
 * and performs no DMA to real devices.
 */

#include <linux/delay.h>
#include <linux/dma-mapping.h>
#include <linux/err.h>
#include <linux/init.h>
#include <linux/irqflags.h>
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/platform_device.h>
#include <linux/scatterlist.h>
#include <linux/slab.h>
#include <linux/sort.h>
#include <linux/timekeeping.h>
#include <linux/vmalloc.h>

#define MV_SG_DRVNAME "memveil-sg-oracle"
#define MV_SG_MAX_ROUNDS 100000u

static bool mv_sg_oracle_arm;
module_param(mv_sg_oracle_arm, bool, 0444);
MODULE_PARM_DESC(mv_sg_oracle_arm,
		 "Arm the scatter-list traffic (test-only, default off)");

static unsigned int mv_sg_oracle_delay_ms;
module_param(mv_sg_oracle_delay_ms, uint, 0444);
MODULE_PARM_DESC(mv_sg_oracle_delay_ms,
		 "Sleep between lists in ms, 0..60000 (default 0)");

static unsigned int mv_sg_oracle_rounds;
module_param(mv_sg_oracle_rounds, uint, 0444);
MODULE_PARM_DESC(mv_sg_oracle_rounds,
		 "Time this many map/unmap rounds per list, up to 100000 (default 0: size script)");

/* A list has up to three parts, each a separate array that ends in a
 * link to the next one. The slots after a link hold a length but are
 * no entries: a reader that does not follow the link adds them.
 * parts[0] == 0 asks the kernel allocator, which chains every 128
 * entries on its own. */
#define MV_SG_PARTS 3
#define MV_SG_STRAY 16u
#define MV_SG_STRAY_LEN 0x100000u

static const struct mv_sg_list {
	const char *name;
	unsigned int parts[MV_SG_PARTS];
	unsigned int nents;
} mv_sg_lists[] = {
	{ "flat", { 4 }, 4 },
	{ "chained", { 1, 4 }, 5 },
	{ "chained-twice", { 1, 2, 4 }, 7 },
	{ "flat", { 100 }, 100 },
	{ "allocator", { 0 }, 300 },
	{ "allocator", { 0 }, 2048 },
	{ "allocator", { 0 }, 5000 },
};

/* Point every entry at one page; returns the byte total. */
static size_t mv_sg_fill(struct scatterlist *head, unsigned int nents,
			 struct page *page)
{
	struct scatterlist *sg;
	size_t total = 0;
	unsigned int k;

	for_each_sg(head, sg, nents, k) {
		unsigned int len = 512 * (1 + k % 4);

		sg_set_page(sg, page, len, 0);
		total += len;
	}
	return total;
}

static int mv_sg_run_list(struct device *dev, unsigned int i,
			  const struct mv_sg_list *list, struct page *page)
{
	struct scatterlist *part[MV_SG_PARTS] = { NULL };
	struct sg_table sgt = { NULL };
	struct scatterlist *head;
	unsigned int k, p, mapped;
	size_t total;
	int rc = -ENOMEM;

	if (list->parts[0] == 0) {
		if (sg_alloc_table(&sgt, list->nents, GFP_KERNEL))
			return rc;
		head = sgt.sgl;
	} else {
		for (p = 0; p < MV_SG_PARTS && list->parts[p]; p++) {
			unsigned int slots = list->parts[p] + 1;

			part[p] = kcalloc(slots + MV_SG_STRAY,
					  sizeof(*head), GFP_KERNEL);
			if (!part[p])
				goto out;
			sg_init_table(part[p], list->parts[p]);
			for (k = 0; k < MV_SG_STRAY; k++)
				part[p][slots + k].length = MV_SG_STRAY_LEN;
			if (p)
				sg_chain(part[p - 1],
					 list->parts[p - 1] + 1, part[p]);
		}
		/* Only the last part keeps its end mark. */
		while (p-- > 1)
			sg_unmark_end(&part[p - 1][list->parts[p - 1] - 1]);
		head = part[0];
	}
	total = mv_sg_fill(head, list->nents, page);
	mapped = dma_map_sg(dev, head, list->nents, DMA_TO_DEVICE);
	pr_info("mv-sg-oracle: op=%u sg-list shape=%s nents=%u mapped=%u total=%zu\n",
		i, list->name, list->nents, mapped, total);
	if (mapped)
		dma_unmap_sg(dev, head, list->nents, DMA_TO_DEVICE);
	rc = mapped ? 0 : -EIO;
out:
	for (p = 0; p < MV_SG_PARTS; p++)
		kfree(part[p]);
	if (sgt.sgl)
		sg_free_table(&sgt);
	return rc;
}

static int mv_sg_cmp(const void *a, const void *b)
{
	u64 x = *(const u64 *)a, y = *(const u64 *)b;

	return x < y ? -1 : x > y;
}

/* Interrupts are off around each measured call, as in many drivers. */
static int mv_sg_time_list(struct device *dev, unsigned int nents,
			   struct page *page, u64 *map_ns, u64 *unmap_ns)
{
	unsigned int rounds = mv_sg_oracle_rounds, i;
	struct sg_table sgt;
	int rc = 0;

	if (sg_alloc_table(&sgt, nents, GFP_KERNEL))
		return -ENOMEM;
	mv_sg_fill(sgt.sgl, nents, page);
	for (i = 0; i < rounds; i++) {
		unsigned long flags;
		u64 t0, t1, t2;
		int mapped;

		local_irq_save(flags);
		t0 = ktime_get_ns();
		mapped = dma_map_sg(dev, sgt.sgl, nents, DMA_TO_DEVICE);
		t1 = ktime_get_ns();
		if (mapped)
			dma_unmap_sg(dev, sgt.sgl, nents, DMA_TO_DEVICE);
		t2 = ktime_get_ns();
		local_irq_restore(flags);
		if (!mapped) {
			rc = -EIO;
			goto out;
		}
		map_ns[i] = t1 - t0;
		unmap_ns[i] = t2 - t1;
		cond_resched();
	}
	sort(map_ns, rounds, sizeof(*map_ns), mv_sg_cmp, NULL);
	sort(unmap_ns, rounds, sizeof(*unmap_ns), mv_sg_cmp, NULL);
	pr_info("mv-sg-oracle: time nents=%u rounds=%u map_median_ns=%llu map_max_ns=%llu unmap_median_ns=%llu unmap_max_ns=%llu\n",
		nents, rounds, map_ns[rounds / 2], map_ns[rounds - 1],
		unmap_ns[rounds / 2], unmap_ns[rounds - 1]);
out:
	sg_free_table(&sgt);
	return rc;
}

static int mv_sg_time(struct device *dev, struct page *page)
{
	static const unsigned int nents[] = { 1, 128, 2048 };
	u64 *map_ns, *unmap_ns;
	unsigned int i;
	int rc = 0;

	map_ns = vmalloc(array_size(mv_sg_oracle_rounds, sizeof(*map_ns)));
	unmap_ns = vmalloc(array_size(mv_sg_oracle_rounds, sizeof(*unmap_ns)));
	if (!map_ns || !unmap_ns)
		rc = -ENOMEM;
	for (i = 0; !rc && i < ARRAY_SIZE(nents); i++)
		rc = mv_sg_time_list(dev, nents[i], page, map_ns, unmap_ns);
	vfree(map_ns);
	vfree(unmap_ns);
	return rc;
}

static int __init mv_sg_oracle_init(void)
{
	struct platform_device *pdev;
	struct page *page;
	unsigned int i;
	int rc;

	if (!mv_sg_oracle_arm) {
		pr_err("mv-sg-oracle: refusing to load without mv_sg_oracle_arm=1\n");
		return -EPERM;
	}
	if (mv_sg_oracle_delay_ms > 60000 ||
	    mv_sg_oracle_rounds > MV_SG_MAX_ROUNDS) {
		pr_err("mv-sg-oracle: parameter out of range\n");
		return -EINVAL;
	}
	page = alloc_page(GFP_KERNEL | __GFP_ZERO);
	if (!page)
		return -ENOMEM;
	pdev = platform_device_register_simple(MV_SG_DRVNAME, -1, NULL, 0);
	if (IS_ERR(pdev)) {
		rc = PTR_ERR(pdev);
		goto out_page;
	}
	rc = dma_set_mask_and_coherent(&pdev->dev, DMA_BIT_MASK(64));
	if (!rc && mv_sg_oracle_rounds)
		rc = mv_sg_time(&pdev->dev, page);
	for (i = 0; !rc && !mv_sg_oracle_rounds &&
	     i < ARRAY_SIZE(mv_sg_lists); i++) {
		if (mv_sg_oracle_delay_ms && i)
			msleep(mv_sg_oracle_delay_ms);
		rc = mv_sg_run_list(&pdev->dev, i, &mv_sg_lists[i], page);
	}
	platform_device_unregister(pdev);
	pr_info("mv-sg-oracle: complete rc=%d\n", rc);
out_page:
	__free_page(page);
	return rc;
}

static void __exit mv_sg_oracle_exit(void)
{
}

module_init(mv_sg_oracle_init);
module_exit(mv_sg_oracle_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("MemVeil test fixtures");
MODULE_DESCRIPTION("Test-only scatter-list traffic of known size");
MODULE_VERSION("0.1.0");
