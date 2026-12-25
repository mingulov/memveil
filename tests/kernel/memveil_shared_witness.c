/* SPDX-License-Identifier: GPL-2.0-only */
/* Test-only witness: counts memory mapped shared with the host and shares a
 * known number of owned pages. Never load outside a disposable guest. The
 * ledger carries counts, results and times, never an address, and page
 * contents are never read.
 */
#include <linux/bitmap.h>
#include <linux/cc_platform.h>
#include <linux/gfp.h>
#include <linux/init.h>
#include <linux/ioport.h>
#include <linux/irqflags.h>
#include <linux/kernel.h>
#include <linux/ktime.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/pgtable.h>
#include <linux/sched.h>
#include <linux/set_memory.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/swiotlb.h>
#ifdef WITNESS_HAVE_CC_MKDEC
#include <asm/coco.h>
#else
#include <linux/mem_encrypt.h>
#endif

#define WITNESS_SLOTS 16U
#define WITNESS_MAX_PAGES 1024U
#define WITNESS_RESCHED_STEPS 4096U
#define WITNESS_LARGE_PAGES 512U
#define WITNESS_LARGE_TRIES 64U
#define WITNESS_POOL_SPLITS 4U
#define WITNESS_FREE_ORDER 10U
#define WITNESS_COVER 64U

/* The longest line of each command; its size is the room it needs. */
#define WITNESS_U64 "18446744073709551615"
#define WITNESS_TIMES "start_ns=" WITNESS_U64 " end_ns=" WITNESS_U64
#define WITNESS_WALK_LINE "walk " WITNESS_TIMES " mapped=" WITNESS_U64 \
	" shared=" WITNESS_U64 " ram_mapped=" WITNESS_U64 \
	" ram_shared=" WITNESS_U64 "\n"
#define WITNESS_IMAGE_LINE "image pages=" WITNESS_U64 " shared=" WITNESS_U64 "\n"
#define WITNESS_SHARE_LINE "share id=15 pages=1024 rc=-2147483648 " \
	WITNESS_TIMES "\n"
#define WITNESS_POOL_LINE "pool pages=1073741824 large=1073741824\n"
#define WITNESS_PAGE_LINE "page pages=1\n"
#define WITNESS_KINDS_LINE "kinds slab=1 table=1 free=1024\n"
#define WITNESS_RETURN_LINE "return id=15 offset=1023 pages=1024 " \
	"rc=-2147483648 " WITNESS_TIMES "\n"

static bool arm;
static bool leave;
static unsigned int pretend;
module_param(arm, bool, 0444);
module_param(leave, bool, 0444);
module_param(pretend, uint, 0444);
MODULE_PARM_DESC(arm, "Must be true to load (disposable guests only)");
MODULE_PARM_DESC(leave, "Keep shared pages shared, and never free them, on unload");
MODULE_PARM_DESC(pretend, "Without memory encryption: 1 AMD, the no-execute bit is the mark of private pages; 2 Intel TDX, an unused bit is the mark of shared pages");

#define WITNESS_AMD 1U
#define WITNESS_TDX 2U
/* The hardware ignores this bit of an entry, and Linux does not use it. */
#define WITNESS_TDX_BIT 53

struct witness_slot {
	void *mem;
	unsigned int pages;
	/* Mapped by one 2 MiB entry: returned whole. */
	bool large;
	/* Shared by a call that succeeded and not returned since. */
	DECLARE_BITMAP(shared, WITNESS_MAX_PAGES);
	/* State unknown after a failed call: never converted or freed. */
	DECLARE_BITMAP(lost, WITNESS_MAX_PAGES);
};

/* Whole pages of one System RAM range, as page numbers. */
struct witness_range {
	unsigned long first;
	unsigned long end;
};

struct witness_ranges {
	struct witness_range *list;
	unsigned int room;
	unsigned int count;
	unsigned long span_first;
	unsigned long span_end;
};

struct witness_tally {
	unsigned long mapped;
	unsigned long shared;
	unsigned long ram_mapped;
	unsigned long ram_shared;
};

static DEFINE_MUTEX(witness_lock);
static bool witness_ready;
static struct witness_slot witness_slots[WITNESS_SLOTS];
static char witness_ledger[PAGE_SIZE];
static size_t witness_used;

/* room includes the terminating NUL. */
static bool witness_full(size_t room)
{
	return witness_used + room > PAGE_SIZE;
}

#define witness_log(...) \
	(witness_used += scnprintf(witness_ledger + witness_used, \
				   PAGE_SIZE - witness_used, __VA_ARGS__))

/* pretend: the bit that stands for the encryption mark. Its address is what
 * a reader of the page tables needs, so it is a variable. The direct map sets
 * no-execute on every page that is not code.
 */
static u64 witness_mask;
/* pretend: what the kernel of such a guest says itself. On AMD its status word,
 * here SEV, SEV-ES and SEV-SNP; on Intel TDX its count of shared pages.
 */
static u64 witness_status;
static u64 witness_nr_shared;
static void *witness_slab;
static unsigned long witness_cover[WITNESS_COVER];

static bool witness_mark_is_shared(u64 value)
{
	return !!(value & witness_mask) == (pretend == WITNESS_TDX);
}

#ifdef WITNESS_HAVE_CC_MKDEC
static bool witness_can_tell(void)
{
	if (pretend)
		return true;
	/* The mask is nonzero if clearing or setting it changes a value. */
	return cc_platform_has(CC_ATTR_MEM_ENCRYPT) &&
	       (cc_mkdec(~0ULL) != ~0ULL || cc_mkdec(0) != 0);
}

static bool witness_is_shared(u64 value)
{
	if (pretend)
		return witness_mark_is_shared(value);
	return cc_mkdec(value) == value;
}
#else
static bool witness_can_tell(void)
{
	if (pretend)
		return true;
	return cc_platform_has(CC_ATTR_MEM_ENCRYPT) && sme_me_mask;
}

static bool witness_is_shared(u64 value)
{
	if (pretend)
		return witness_mark_is_shared(value);
	return !(value & sme_me_mask);
}
#endif

/* Read the entry that maps addr; return the first address after it. */
static unsigned long witness_step(unsigned long addr, bool *mapped, bool *shared)
{
	unsigned long size;
	unsigned int level;
	unsigned long flags;
	u64 value = 0;
	pte_t *pte;

	*mapped = false;
	*shared = false;
	for (;;) {
		/* A merge frees the page-table page after a flush IPI: hold it off.
		 * With INVLPGB there is no IPI, and a stale read stays possible.
		 */
		local_irq_save(flags);
		pte = lookup_address(addr, &level);
		if (pte)
			value = native_pte_val(READ_ONCE(*pte));
		local_irq_restore(flags);
		if (!pte) {
			/* Any hole is at least this big; level can overstate it. */
			size = PMD_SIZE;
			break;
		}
		size = page_level_size(level);
		if (!(value & _PAGE_PRESENT))
			break;
		/* A large entry split since the lookup is now a table pointer. */
		if (level != PG_LEVEL_4K && !(value & _PAGE_PSE)) {
			cond_resched();
			continue;
		}
		*mapped = true;
		*shared = witness_is_shared(value);
		break;
	}
	return (addr & ~(size - 1)) + size;
}

/* Count [addr, end); ram may be NULL. Page n of the list is at base + n. */
static void witness_count(unsigned long addr, unsigned long end,
			  unsigned long base, const struct witness_ranges *ram,
			  struct witness_tally *tally)
{
	unsigned int steps = 0;
	unsigned int at = 0;

	memset(tally, 0, sizeof(*tally));
	while (addr < end) {
		unsigned long next, first, last, pages, inside = 0;
		bool mapped, shared;
		unsigned int i;

		next = witness_step(addr, &mapped, &shared);
		if (next > end || next <= addr)
			next = end;
		first = (addr - base) >> PAGE_SHIFT;
		last = (next - base) >> PAGE_SHIFT;
		pages = last - first;
		if (mapped && ram) {
			while (at < ram->count && ram->list[at].end <= first)
				at++;
			for (i = at; i < ram->count && ram->list[i].first < last; i++)
				inside += min(last, ram->list[i].end) -
					  max(first, ram->list[i].first);
		}
		if (mapped) {
			tally->mapped += pages;
			tally->ram_mapped += inside;
		}
		if (shared) {
			tally->shared += pages;
			tally->ram_shared += inside;
		}
		addr = next;
		if (++steps % WITNESS_RESCHED_STEPS == 0)
			cond_resched();
	}
}

/* Called in ascending order; only counts while there is no list. */
static int witness_add_range(struct resource *res, void *arg)
{
	struct witness_ranges *ram = arg;
	unsigned long first = PFN_UP(res->start);
	unsigned long end = PFN_DOWN(res->end + 1);

	if (ram->list) {
		if (ram->count == ram->room)
			return -EAGAIN;
		ram->list[ram->count].first = first;
		ram->list[ram->count].end = max(first, end);
		if (!ram->count)
			ram->span_first = PFN_DOWN(res->start);
		ram->span_end = PFN_UP(res->end + 1);
	}
	ram->count++;
	return 0;
}

static int witness_find_ram(struct witness_ranges *ram)
{
	const unsigned long flags = IORESOURCE_SYSTEM_RAM | IORESOURCE_BUSY;
	int rc;

	memset(ram, 0, sizeof(*ram));
	rc = walk_iomem_res_desc(IORES_DESC_NONE, flags, 0, U64_MAX, ram,
				 witness_add_range);
	if (rc)
		return rc;
	ram->room = ram->count;
	ram->count = 0;
	ram->list = kvcalloc(ram->room, sizeof(*ram->list), GFP_KERNEL);
	if (!ram->list)
		return -ENOMEM;
	rc = walk_iomem_res_desc(IORES_DESC_NONE, flags, 0, U64_MAX, ram,
				 witness_add_range);
	/* Memory was added or removed in between. */
	if (!rc && ram->count != ram->room)
		rc = -EAGAIN;
	if (rc)
		kvfree(ram->list);
	return rc;
}

static int witness_walk(void)
{
	struct witness_ranges ram;
	struct witness_tally tally;
	unsigned long base = (unsigned long)__va(0);
	u64 start_ns, end_ns;
	int rc;

	if (witness_full(sizeof(WITNESS_WALK_LINE)))
		return -ENOSPC;
	rc = witness_find_ram(&ram);
	if (rc)
		return rc;
	start_ns = ktime_get_ns();
	witness_count(base + (ram.span_first << PAGE_SHIFT),
		      base + (ram.span_end << PAGE_SHIFT), base, &ram, &tally);
	end_ns = ktime_get_ns();
	kvfree(ram.list);
	if (witness_can_tell())
		witness_log("walk start_ns=%llu end_ns=%llu mapped=%lu shared=%lu ram_mapped=%lu ram_shared=%lu\n",
			    start_ns, end_ns, tally.mapped, tally.shared,
			    tally.ram_mapped, tally.ram_shared);
	else
		witness_log("walk start_ns=%llu end_ns=%llu mapped=%lu shared=unsupported ram_mapped=%lu ram_shared=unsupported\n",
			    start_ns, end_ns, tally.mapped, tally.ram_mapped);
	return 0;
}

static int witness_image(unsigned long start, unsigned long end)
{
	struct witness_tally tally;

	if (start >= end || start < __START_KERNEL_map ||
	    end > __START_KERNEL_map + KERNEL_IMAGE_SIZE)
		return -EINVAL;
	if (witness_full(sizeof(WITNESS_IMAGE_LINE)))
		return -ENOSPC;
	start &= PAGE_MASK;
	witness_count(start, PAGE_ALIGN(end), start, NULL, &tally);
	if (witness_can_tell())
		witness_log("image pages=%lu shared=%lu\n", tally.mapped,
			    tally.shared);
	else
		witness_log("image pages=%lu shared=unsupported\n",
			    tally.mapped);
	return 0;
}

/* pretend: map each page by an entry of its own. */
static int witness_split(void *mem, unsigned int pages)
{
	unsigned long addr = (unsigned long)mem;
	unsigned int i, level;
	int rc;

	if (!pretend)
		return 0;
	/* A change of the memory type splits, and changing it back does not join. */
	rc = set_memory_uc(addr, pages);
	if (!rc)
		rc = set_memory_wb(addr, pages);
	for (i = 0; !rc && i < pages; i++)
		if (!lookup_address(addr + i * PAGE_SIZE, &level) ||
		    level != PG_LEVEL_4K)
			rc = -EIO;
	return rc;
}

/* pretend: change the mark in one entry that maps this many pages. */
static void witness_mark_entry(pte_t *pte, unsigned long pages, bool private)
{
	bool tdx = pretend == WITNESS_TDX;
	int bit = tdx ? WITNESS_TDX_BIT : _PAGE_BIT_NX;

	if (private != tdx)
		set_bit(bit, (unsigned long *)pte);
	else
		clear_bit(bit, (unsigned long *)pte);
	witness_nr_shared += private ? -pages : pages;
}

/* pretend: do to the mark what a guest with encryption does in the call. */
static void witness_mark(void *mem, unsigned int pages, bool private)
{
	unsigned int i, level;

	for (i = 0; pretend && i < pages;
	     i += page_level_size(level) / PAGE_SIZE) {
		pte_t *pte = lookup_address((unsigned long)mem + i * PAGE_SIZE,
					    &level);

		witness_mark_entry(pte, page_level_size(level) / PAGE_SIZE,
				   private);
	}
}

/* pretend=1: share these pages in the mapping of the kernel image, as the
 * start of a guest with encryption does with one of its sections.
 */
static int witness_open(unsigned long start, unsigned long end)
{
	unsigned int pages;
	int rc;

	if (pretend != WITNESS_AMD || start >= end ||
	    start < __START_KERNEL_map ||
	    end > __START_KERNEL_map + KERNEL_IMAGE_SIZE)
		return -EINVAL;
	start &= PAGE_MASK;
	pages = (PAGE_ALIGN(end) - start) >> PAGE_SHIFT;
	if (pages > WITNESS_MAX_PAGES)
		return -EINVAL;
	rc = witness_split((void *)start, pages);
	if (!rc)
		witness_mark((void *)start, pages, false);
	return rc;
}

/* pretend: share one page, whoever has it. Only a reboot takes it back. */
static int witness_page(unsigned int pfn)
{
	void *mem = __va((u64)pfn << PAGE_SHIFT);
	int rc;

	if (!pretend || !pfn_valid(pfn))
		return -EINVAL;
	if (witness_full(sizeof(WITNESS_PAGE_LINE)))
		return -ENOSPC;
	rc = witness_split(mem, 1);
	if (rc)
		return rc;
	witness_mark(mem, 1, false);
	witness_log("page pages=1\n");
	return 0;
}

/* The page table that maps the stack of the caller. */
static void *witness_table(void)
{
	unsigned long addr = current->mm->start_stack;
	pgd_t *pgd = pgd_offset(current->mm, addr);
	p4d_t *p4d;
	pud_t *pud;
	pmd_t *pmd;

	if (pgd_none(*pgd))
		return NULL;
	p4d = p4d_offset(pgd, addr);
	if (p4d_none(*p4d))
		return NULL;
	pud = pud_offset(p4d, addr);
	if (pud_none(*pud) || pud_leaf(*pud))
		return NULL;
	pmd = pmd_offset(pud, addr);
	if (pmd_none(*pmd) || pmd_leaf(*pmd))
		return NULL;
	return page_address(pmd_page(*pmd));
}

/* pretend: share a page of a slab, a page table, and a block that is free
 * from then on. A block of this order goes back to the free lists at once. The
 * kernel gives out first what came back last, so more blocks go on top.
 */
static int witness_kinds(void)
{
	unsigned long block;
	unsigned int i;
	void *table;
	int rc = -ENOMEM;

	if (!pretend || witness_slab)
		return -EINVAL;
	if (witness_full(sizeof(WITNESS_KINDS_LINE)))
		return -ENOSPC;
	table = witness_table();
	if (!table)
		return -EIO;
	block = __get_free_pages(GFP_KERNEL | __GFP_NOWARN, WITNESS_FREE_ORDER);
	witness_slab = kmalloc(PAGE_SIZE, GFP_KERNEL);
	/* Then no entry maps more than the block. */
	if (block && witness_slab)
		rc = witness_split((void *)block, 1);
	if (!rc)
		rc = witness_split(witness_slab, 1);
	if (!rc)
		rc = witness_split(table, 1);
	if (!rc) {
		witness_mark((void *)block, 1U << WITNESS_FREE_ORDER, false);
		witness_mark(witness_slab, 1, false);
		witness_mark(table, 1, false);
		witness_log("kinds slab=1 table=1 free=1024\n");
	} else {
		kfree(witness_slab);
		witness_slab = NULL;
	}
	for (i = 0; i < WITNESS_COVER; i++)
		witness_cover[i] = __get_free_pages(GFP_KERNEL | __GFP_NOWARN,
						    WITNESS_FREE_ORDER);
	free_pages(block, WITNESS_FREE_ORDER);
	for (i = 0; i < WITNESS_COVER; i++)
		free_pages(witness_cover[i], WITNESS_FREE_ORDER);
	return rc;
}

/* A block that one 2 MiB entry maps, or NULL. */
static void *witness_large_block(void)
{
	void *held = NULL, *mem = NULL, *next;
	unsigned int level, tries;

	for (tries = 0; tries < WITNESS_LARGE_TRIES; tries++) {
		mem = alloc_pages_exact(PMD_SIZE,
					GFP_KERNEL | __GFP_ZERO | __GFP_NOWARN);
		if (!mem || (lookup_address((unsigned long)mem, &level) &&
			     level == PG_LEVEL_2M))
			break;
		/* Keep it until the end, else the next try gets it again. */
		*(void **)mem = held;
		held = mem;
		mem = NULL;
	}
	for (; held; held = next) {
		next = *(void **)held;
		free_pages_exact(held, PMD_SIZE);
	}
	return mem;
}

/* Two callers with names of their own; barrier() keeps them on the stack. */
static noinline int witness_decrypt(void *mem, unsigned int pages)
{
	int rc = set_memory_decrypted((unsigned long)mem, pages);

	barrier();
	return rc;
}

static noinline int witness_decrypt_large(void *mem)
{
	int rc = set_memory_decrypted((unsigned long)mem, WITNESS_LARGE_PAGES);

	barrier();
	return rc;
}

static int witness_share(unsigned int id, unsigned int pages, bool large)
{
	struct witness_slot *slot;
	u64 start_ns, end_ns;
	int rc;

	if (id >= WITNESS_SLOTS || !pages || pages > WITNESS_MAX_PAGES)
		return -EINVAL;
	slot = &witness_slots[id];
	if (slot->mem)
		return -EBUSY;
	if (witness_full(sizeof(WITNESS_SHARE_LINE)))
		return -ENOSPC;
	slot->mem = large ? witness_large_block() :
			    alloc_pages_exact((size_t)pages * PAGE_SIZE,
					      GFP_KERNEL | __GFP_ZERO |
					      __GFP_NOWARN);
	if (!slot->mem)
		return -ENOMEM;
	slot->large = large;
	rc = large ? 0 : witness_split(slot->mem, pages);
	if (rc) {
		free_pages_exact(slot->mem, (size_t)pages * PAGE_SIZE);
		slot->mem = NULL;
		return rc;
	}
	slot->pages = pages;
	start_ns = ktime_get_ns();
	rc = large ? witness_decrypt_large(slot->mem) :
		     witness_decrypt(slot->mem, pages);
	if (!rc)
		witness_mark(slot->mem, pages, false);
	end_ns = ktime_get_ns();
	/* A failed call can have changed some pages: leak them all. */
	if (rc)
		bitmap_set(slot->lost, 0, pages);
	else
		bitmap_set(slot->shared, 0, pages);
	witness_log("share id=%u pages=%u rc=%d start_ns=%llu end_ns=%llu\n",
		    id, pages, rc, start_ns, end_ns);
	return rc;
}

/* Share all pages of an ID once more: they are shared already. */
static int witness_again(unsigned int id)
{
	struct witness_slot *slot;
	u64 start_ns, end_ns;
	int rc;

	if (id >= WITNESS_SLOTS)
		return -EINVAL;
	slot = &witness_slots[id];
	if (!slot->mem || slot->large ||
	    find_next_zero_bit(slot->shared, slot->pages, 0) < slot->pages)
		return -EINVAL;
	if (witness_full(sizeof(WITNESS_SHARE_LINE)))
		return -ENOSPC;
	start_ns = ktime_get_ns();
	rc = witness_decrypt(slot->mem, slot->pages);
	end_ns = ktime_get_ns();
	if (rc) {
		bitmap_clear(slot->shared, 0, slot->pages);
		bitmap_set(slot->lost, 0, slot->pages);
	}
	witness_log("again id=%u pages=%u rc=%d start_ns=%llu end_ns=%llu\n",
		    id, slot->pages, rc, start_ns, end_ns);
	return rc;
}

/* pretend: share the default bounce pool, whose description
 * is at that address. Large entries stay, but for those at its two ends.
 * Only a reboot takes it back.
 */
static int witness_pool(unsigned long at)
{
#ifdef WITNESS_HAVE_DEFPOOL
	const struct io_tlb_mem *mem = (const struct io_tlb_mem *)at;
	unsigned long addr, end, size, pages = 0, large = 0;
	unsigned int level, splits = 0;
	pte_t *pte;
	int rc;

	if (!pretend || at < __START_KERNEL_map ||
	    at >= __START_KERNEL_map + KERNEL_IMAGE_SIZE)
		return -EINVAL;
	if (witness_full(sizeof(WITNESS_POOL_LINE)))
		return -ENOSPC;
	addr = (unsigned long)__va(mem->defpool.start);
	end = (unsigned long)__va(mem->defpool.end);
	while (addr < end) {
		pte = lookup_address(addr, &level);
		if (!pte)
			return -EIO;
		size = page_level_size(level);
		if ((addr & (size - 1)) || size > end - addr) {
			/* As in witness_split(). */
			if (++splits > WITNESS_POOL_SPLITS)
				return -EIO;
			rc = set_memory_uc(addr, 1);
			if (!rc)
				rc = set_memory_wb(addr, 1);
			if (rc)
				return rc;
			continue;
		}
		witness_mark_entry(pte, size >> PAGE_SHIFT, false);
		pages += size >> PAGE_SHIFT;
		if (level != PG_LEVEL_4K)
			large += size >> PAGE_SHIFT;
		addr += size;
	}
	witness_log("pool pages=%lu large=%lu\n", pages, large);
	return 0;
#else
	return -EOPNOTSUPP;
#endif
}

/* Every page of the run must be shared. */
static int witness_convert_back(struct witness_slot *slot, unsigned int offset,
				unsigned int pages)
{
	int rc = set_memory_encrypted((unsigned long)slot->mem +
				      offset * PAGE_SIZE, pages);

	if (!rc)
		witness_mark(slot->mem + offset * PAGE_SIZE, pages, true);
	bitmap_clear(slot->shared, offset, pages);
	if (rc)
		bitmap_set(slot->lost, offset, pages);
	return rc;
}

/* Free the private pages and forget the slot; return how many are leaked. */
static unsigned int witness_release(struct witness_slot *slot)
{
	unsigned int i, leaked = 0;

	/* alloc_pages_exact() pages can be freed one by one. */
	for (i = 0; i < slot->pages; i++) {
		if (test_bit(i, slot->shared) || test_bit(i, slot->lost))
			leaked++;
		else
			free_page((unsigned long)slot->mem + i * PAGE_SIZE);
	}
	memset(slot, 0, sizeof(*slot));
	return leaked;
}

static int witness_return(unsigned int id, unsigned int offset,
			  unsigned int pages)
{
	struct witness_slot *slot;
	u64 start_ns, end_ns;
	int rc;

	if (id >= WITNESS_SLOTS)
		return -EINVAL;
	slot = &witness_slots[id];
	if (!slot->mem || !pages || offset >= slot->pages ||
	    pages > slot->pages - offset)
		return -EINVAL;
	if (slot->large && pages != slot->pages)
		return -EINVAL;
	if (find_next_zero_bit(slot->shared, offset + pages, offset) <
	    offset + pages)
		return -EINVAL;
	if (witness_full(sizeof(WITNESS_RETURN_LINE)))
		return -ENOSPC;
	start_ns = ktime_get_ns();
	rc = witness_convert_back(slot, offset, pages);
	end_ns = ktime_get_ns();
	witness_log("return id=%u offset=%u pages=%u rc=%d start_ns=%llu end_ns=%llu\n",
		    id, offset, pages, rc, start_ns, end_ns);
	/* The ID is free again once every page is private. */
	if (find_next_bit(slot->shared, slot->pages, 0) == slot->pages &&
	    find_next_bit(slot->lost, slot->pages, 0) == slot->pages)
		witness_release(slot);
	return rc;
}

static int witness_run(int argc, char **argv)
{
	unsigned long start, end;
	unsigned int n[3];
	int i;

	if (argc == 1 && !strcmp(argv[0], "walk"))
		return witness_walk();
	if (argc == 1 && !strcmp(argv[0], "kinds"))
		return witness_kinds();
	if (argc == 3 &&
	    (!strcmp(argv[0], "image") || !strcmp(argv[0], "open"))) {
		if (kstrtoul(argv[1], 16, &start) || kstrtoul(argv[2], 16, &end))
			return -EINVAL;
		return argv[0][0] == 'o' ? witness_open(start, end) :
					   witness_image(start, end);
	}
	/* A kernel whose count is wrong by one. */
	if (argc == 1 && !strcmp(argv[0], "miscount")) {
		witness_nr_shared++;
		return pretend == WITNESS_TDX ? 0 : -EINVAL;
	}
	if (argc == 2 && !strcmp(argv[0], "pool"))
		return kstrtoul(argv[1], 16, &start) ? -EINVAL :
						       witness_pool(start);
	if (argc < 2 || argc > 4)
		return -EINVAL;
	for (i = 1; i < argc; i++)
		if (kstrtouint(argv[i], 10, &n[i - 1]))
			return -EINVAL;
	if (argc == 2 && !strcmp(argv[0], "page"))
		return witness_page(n[0]);
	if (argc == 2 && !strcmp(argv[0], "large"))
		return witness_share(n[0], WITNESS_LARGE_PAGES, true);
	if (argc == 2 && !strcmp(argv[0], "again"))
		return witness_again(n[0]);
	if (argc == 3 && !strcmp(argv[0], "share"))
		return witness_share(n[0], n[1], false);
	if (argc == 4 && !strcmp(argv[0], "return"))
		return witness_return(n[0], n[1], n[2]);
	return -EINVAL;
}

static int witness_command_set(const char *value, const struct kernel_param *kp)
{
	char **argv;
	int argc = 0;
	int rc;

	argv = argv_split(GFP_KERNEL, value, &argc);
	if (!argv)
		return -ENOMEM;
	mutex_lock(&witness_lock);
	/* The files exist before init and until after exit. */
	rc = witness_ready ? witness_run(argc, argv) : -EAGAIN;
	mutex_unlock(&witness_lock);
	argv_free(argv);
	return rc;
}

static int witness_ledger_get(char *buffer, const struct kernel_param *kp)
{
	int used;

	mutex_lock(&witness_lock);
	used = witness_used;
	memcpy(buffer, witness_ledger, used + 1);
	mutex_unlock(&witness_lock);
	return used;
}

static const struct kernel_param_ops witness_command_ops = {
	.set = witness_command_set,
};
static const struct kernel_param_ops witness_ledger_ops = {
	.get = witness_ledger_get,
};
module_param_cb(command, &witness_command_ops, NULL, 0200);
module_param_cb(ledger, &witness_ledger_ops, NULL, 0400);

static int __init witness_init(void)
{
	if (!arm)
		return -EPERM;
	/* Never where the kernel has a mark of its own. */
	if (pretend > WITNESS_TDX ||
	    (pretend && cc_platform_has(CC_ATTR_MEM_ENCRYPT)))
		return -EINVAL;
	WRITE_ONCE(witness_mask, pretend == WITNESS_TDX ?
				 1ULL << WITNESS_TDX_BIT : _PAGE_NX);
	WRITE_ONCE(witness_status, 7);
	WRITE_ONCE(witness_nr_shared, 0);
	mutex_lock(&witness_lock);
	witness_ready = true;
	mutex_unlock(&witness_lock);
	return 0;
}

static void __exit witness_exit(void)
{
	unsigned int id, first, end, leaked = 0;

	mutex_lock(&witness_lock);
	witness_ready = false;
	for (id = 0; id < WITNESS_SLOTS; id++) {
		struct witness_slot *slot = &witness_slots[id];

		for (first = 0; !leave; first = end) {
			first = find_next_bit(slot->shared, slot->pages, first);
			if (first >= slot->pages)
				break;
			end = find_next_zero_bit(slot->shared, slot->pages, first);
			witness_convert_back(slot, first, end - first);
		}
		leaked += witness_release(slot);
	}
	if (witness_slab)
		witness_mark(witness_slab, 1, true);
	kfree(witness_slab);
	mutex_unlock(&witness_lock);
	if (leaked)
		pr_warn("memveil_shared_witness: %u pages not returned, never freed\n",
			leaked);
}

module_init(witness_init);
module_exit(witness_exit);
MODULE_LICENSE("GPL");
MODULE_AUTHOR("MemVeil test fixtures");
MODULE_DESCRIPTION("Test-only witness of memory shared with the host");
MODULE_VERSION("0.1.0");
