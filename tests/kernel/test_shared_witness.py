#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Check the shared-memory witness module without a kernel.

Source rules, then the real module compiled against a fake page table and
fake native conversions. Expected counts come from a page-by-page count
over the fake layout, so the stepping in the module is checked against
arithmetic that does not step. Real mappings need a guest.
"""
import os
import random
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SOURCE = ROOT / 'memveil_shared_witness.c'
HEADERS = ('linux/bitmap.h', 'linux/cc_platform.h', 'linux/gfp.h', 'linux/init.h',
           'linux/ioport.h', 'linux/irqflags.h', 'linux/kernel.h', 'linux/ktime.h', 'linux/mm.h',
           'linux/module.h', 'linux/mutex.h', 'linux/pgtable.h', 'linux/sched.h',
           'linux/set_memory.h', 'linux/slab.h', 'linux/string.h',
           'asm/coco.h', 'linux/mem_encrypt.h', 'linux/swiotlb.h')
STUB = r'''
#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <limits.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
typedef unsigned long long u64;
typedef u64 resource_size_t;
#define U64_MAX (~0ULL)
#define __init
#define __exit
#define GFP_KERNEL 1
#define __GFP_ZERO 2
#define __GFP_NOWARN 4
#define PAGE_SHIFT 12
#define PAGE_SIZE 4096UL
#define PMD_SIZE (1UL << 21)
#define PAGE_MASK (~(PAGE_SIZE - 1))
#define PAGE_ALIGN(x) (((x) + PAGE_SIZE - 1) & PAGE_MASK)
#define PFN_UP(x) (((x) + PAGE_SIZE - 1) >> PAGE_SHIFT)
#define PFN_DOWN(x) ((x) >> PAGE_SHIFT)
#define PAGE_OFFSET 0xffff888000000000UL
/* Page 77 is not in the direct map of the fake: it is a block. */
static void *lent_page(void);
#define __va(x) ((unsigned long)(x) == 77 * PAGE_SIZE ? lent_page() : (void *)((unsigned long)(x) + PAGE_OFFSET))
#ifndef __START_KERNEL_map
#define __START_KERNEL_map 0xffffffff80000000UL
#endif
#define KERNEL_IMAGE_SIZE (1UL << 30)
#define min(a, b) ((a) < (b) ? (a) : (b))
#define max(a, b) ((a) > (b) ? (a) : (b))
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#define READ_ONCE(x) (*(assert(irqs_off), &(x)))
#define WRITE_ONCE(x, v) ((x) = (v))
#define noinline __attribute__((noinline))
#define barrier() __asm__ volatile("" ::: "memory")
#define THIS_MODULE NULL
#define MODULE_LICENSE(x)
#define MODULE_AUTHOR(x)
#define MODULE_DESCRIPTION(x)
#define MODULE_VERSION(x)
#define MODULE_PARM_DESC(a, b)
#define module_param(a, b, c)
#define module_param_cb(a, b, c, d)
#define module_init(x)
#define module_exit(x)
#define DEFINE_MUTEX(x) int x
static int locked;
static void mutex_lock(int *m) { (void)m; assert(!locked); locked = 1; }
static void mutex_unlock(int *m) { (void)m; assert(locked); locked = 0; }
static char klog[1024];
static void klog_add(const char *f, ...) {
    va_list a; size_t n = strlen(klog);
    va_start(a, f); vsnprintf(klog + n, sizeof(klog) - n, f, a); va_end(a);
}
#define pr_info(...) klog_add(__VA_ARGS__)
#define pr_warn(...) klog_add(__VA_ARGS__)
struct kernel_param { int unused; };
struct kernel_param_ops {
    int (*set)(const char *, const struct kernel_param *);
    int (*get)(char *, const struct kernel_param *);
};
static int scnprintf(char *b, size_t n, const char *f, ...) {
    va_list a; int r;
    va_start(a, f); r = vsnprintf(b, n, f, a); va_end(a);
    assert(r >= 0 && (size_t)r < n && "line cut");
    return r;
}
/* Bitmaps, one bit per long: only the interface matters. */
#define DECLARE_BITMAP(n, b) unsigned long n[b]
static void bitmap_set(unsigned long *m, unsigned s, unsigned n) { while (n--) m[s++] = 1; }
static void bitmap_clear(unsigned long *m, unsigned s, unsigned n) { while (n--) m[s++] = 0; }
static bool test_bit(unsigned long i, const unsigned long *m) { return m[i]; }
static unsigned long find_next_bit(const unsigned long *m, unsigned long n, unsigned long s) {
    while (s < n && !m[s]) ++s;
    return s < n ? s : n;
}
static unsigned long find_next_zero_bit(const unsigned long *m, unsigned long n, unsigned long s) {
    while (s < n && m[s]) ++s;
    return s < n ? s : n;
}
/* Strings */
static char **argv_split(int g, const char *s, int *argc) {
    char **v = calloc(64, sizeof(*v)), *copy = strdup(s), *save = NULL, *t; int n = 0;
    (void)g; v[63] = copy;
    for (t = strtok_r(copy, " \t\n", &save); t && n < 60; t = strtok_r(NULL, " \t\n", &save)) v[n++] = t;
    if (argc) *argc = n;
    return v;
}
static void argv_free(char **v) { free(v[63]); free(v); }
static int kstrtoul(const char *s, unsigned base, unsigned long *r) {
    char *end;
    if (!((*s >= '0' && *s <= '9') || (base == 16 && strchr("abcdefABCDEF", *s)))) return -EINVAL;
    errno = 0; *r = strtoul(s, &end, base);
    return errno ? -ERANGE : *end ? -EINVAL : 0;
}
static int kstrtouint(const char *s, unsigned base, unsigned *r) {
    unsigned long v; int rc = kstrtoul(s, base, &v);
    if (rc) return rc;
    if (v > UINT_MAX) return -ERANGE;
    *r = v; return 0;
}
static int range_allocs, fail_ranges;
static void *kvcalloc(size_t n, size_t s, int g) {
    (void)g; if (fail_ranges) return NULL;
    ++range_allocs; return calloc(n, s);
}
static void kvfree(void *p) { if (p) --range_allocs; free(p); }
static int resched, irqs_off;
#define local_irq_save(f) do { assert(!irqs_off); (f) = 1; irqs_off = 1; } while (0)
#define local_irq_restore(f) do { assert(irqs_off && (f) == 1); irqs_off = 0; } while (0)
static void cond_resched(void) { assert(!irqs_off); ++resched; }
static u64 now_ns, now_step = 1;
static u64 ktime_get_ns(void) { now_ns += now_step; return now_ns; }
/* Memory encryption: mask set means private (mode 1) or shared (mode 2). */
#define ENC (1ULL << 51)
enum { CC_ATTR_MEM_ENCRYPT };
static int cc_mode = 1;
static bool cc_platform_has(int a) { (void)a; return cc_mode != 0; }
#ifdef WITNESS_HAVE_CC_MKDEC
static u64 cc_mkdec(u64 v) { return cc_mode == 1 ? v & ~ENC : cc_mode == 2 ? v | ENC : v; }
#else
#define sme_me_mask (cc_mode == 1 ? ENC : 0ULL)
#endif
/* Page tables: segments of equal entries, numbers are virtual pages. */
typedef struct { unsigned long pte; } pte_t;
#define _PAGE_PRESENT 1UL
#define _PAGE_PSE 0x80UL
#define _PAGE_BIT_NX 63
#define _PAGE_NX (1UL << _PAGE_BIT_NX)
static void set_bit(int n, unsigned long *p) { *p |= 1UL << n; }
static void clear_bit(int n, unsigned long *p) { *p &= ~(1UL << n); }
static unsigned long native_pte_val(pte_t p) { return p.pte; }
enum pg_level { PG_LEVEL_NONE, PG_LEVEL_4K, PG_LEVEL_2M, PG_LEVEL_1G, PG_LEVEL_512G };
static unsigned long page_level_size(int l) { return 1UL << (12 + 9 * (l - 1)); }
struct seg { unsigned long first, last; int level; unsigned long val; };
static struct seg segs[512];
static int nsegs, lookups, split_race;
static pte_t *owned_entry(unsigned long a, unsigned *level);
/* The bounce pool: pages 0 to 2047 of the direct map, in 2 MiB entries. */
struct io_tlb_mem { struct { u64 start, end; } defpool; };
static struct io_tlb_mem io_tlb;
static unsigned long pool_pte[2048];
static int pool_split[4], pool_splits;
static pte_t *pool_entry(unsigned long a, unsigned *level) {
    unsigned long at = (a - PAGE_OFFSET) >> 12; int i;
    if (!pool_pte[0]) for (i = 0; i < 2048; ++i) pool_pte[i] = _PAGE_PRESENT | _PAGE_NX;
    *level = pool_split[at / 512] ? PG_LEVEL_4K : PG_LEVEL_2M;
    return (pte_t *)&pool_pte[pool_split[at / 512] ? at : at & ~511UL];
}
static pte_t *lookup_address(unsigned long a, unsigned *level) {
    static pte_t entry; int i;
    if (a < PAGE_OFFSET) return owned_entry(a, level);
    if (io_tlb.defpool.end) return pool_entry(a, level);
    assert(!(a & (PAGE_SIZE - 1)) && locked && irqs_off);
    ++lookups;
    for (i = 0; i < nsegs; ++i)
        if (a >> 12 >= segs[i].first && a >> 12 < segs[i].last) {
            *level = segs[i].level; entry.pte = segs[i].val;
            /* The entry became a table pointer after the lookup. */
            if (split_race) { split_race = 0; *level = PG_LEVEL_2M; entry.pte = _PAGE_PRESENT | ENC; }
            return &entry;
        }
    *level = PG_LEVEL_512G; /* coarser than the hole, as some kernels report */
    return NULL;
}
struct resource { u64 start, end; };
enum { IORES_DESC_NONE, IORESOURCE_SYSTEM_RAM = 0x01000000, IORESOURCE_BUSY = (int)0x80000000 };
static struct resource ram[64];
static int nram, ram_grows;
static int walk_iomem_res_desc(unsigned long d, unsigned long f, u64 s, u64 e, void *arg,
                               int (*fn)(struct resource *, void *)) {
    int i, rc = -EINVAL;
    assert(d == IORES_DESC_NONE && f == (unsigned long)(IORESOURCE_SYSTEM_RAM | IORESOURCE_BUSY));
    assert(s == 0 && e == U64_MAX);
    for (i = 0; i < nram; ++i) if ((rc = fn(&ram[i], arg))) break;
    nram += ram_grows; ram_grows = 0;
    return rc;
}
/* Owned pages: the state is kept here, apart from the module's own. */
struct block { char *mem; unsigned pages; char exposed[1024], freed[1024]; pte_t pte[1024]; int uc, split, small; };
static struct block blocks[512];
static int small_blocks; /* the first blocks that small entries map */
static int nblocks, fail_alloc, dec_rc, enc_rc, fail_enc_at = -1, decs, encs, frees;
static void *alloc_pages_exact(size_t n, int g) {
    struct block *b = &blocks[nblocks];
    assert((g & __GFP_ZERO) && (g & __GFP_NOWARN) && !irqs_off);
    if (fail_alloc) return NULL;
    assert(nblocks < 512); ++nblocks;
    b->small = nblocks <= small_blocks;
    b->pages = n / PAGE_SIZE; b->mem = aligned_alloc(PAGE_SIZE, n); memset(b->mem, 0, n);
    for (unsigned i = 0; i < b->pages; ++i) b->pte[i].pte = _PAGE_PRESENT | _PAGE_NX;
    return b->mem;
}
static struct block *find(unsigned long a, unsigned *at) {
    int i;
    for (i = 0; i < nblocks; ++i)
        if (a >= (unsigned long)blocks[i].mem && a < (unsigned long)blocks[i].mem + blocks[i].pages * PAGE_SIZE) {
            *at = (a - (unsigned long)blocks[i].mem) / PAGE_SIZE; return &blocks[i];
        }
    assert(!"not an owned page"); return NULL;
}
static void free_page(unsigned long a) {
    unsigned at; struct block *b = find(a, &at);
    assert(!b->exposed[at] && "freed while shared"); assert(!b->freed[at] && "double free");
    b->freed[at] = 1; ++frees;
}
static int set_memory_decrypted(unsigned long a, int n) {
    unsigned at; struct block *b = find(a, &at); ++decs;
    assert(at + n <= b->pages);
    for (int i = 0; i < n; ++i) { assert(!b->exposed[at + i] && !b->freed[at + i]); b->exposed[at + i] = 1; }
    return dec_rc;
}
static int set_memory_encrypted(unsigned long a, int n) {
    unsigned at; struct block *b = find(a, &at); int rc = enc_rc; ++encs;
    if (encs == fail_enc_at) rc = -EIO;
    assert(at + n <= b->pages);
    for (int i = 0; i < n; ++i) {
        assert(b->exposed[at + i] == 1 && "second conversion of a page");
        b->exposed[at + i] = rc ? 2 : 0;
    }
    return rc;
}
static void free_pages_exact(void *p, size_t n) {
    for (size_t i = 0; i < n; i += PAGE_SIZE) free_page((unsigned long)p + i);
}
/* The entries of owned pages: large ones until a change of the memory type. */
static int fail_uc, stay_large;
static pte_t *owned_entry(unsigned long a, unsigned *level) {
    unsigned at; struct block *b = find(a, &at);
    *level = b->split || b->small ? PG_LEVEL_4K : PG_LEVEL_2M;
    return &b->pte[*level == PG_LEVEL_4K ? at : at & ~511U];
}
static int set_memory_uc(unsigned long a, int n) {
    if (a >= PAGE_OFFSET) {
        if (fail_uc) return -ENOMEM;
        assert(n == 1); ++pool_splits; pool_split[((a - PAGE_OFFSET) >> 12) / 512] = 1; return 0;
    }
    unsigned at; struct block *b = find(a, &at);
    assert(!at && (n == 1 || (unsigned)n == b->pages) && !decs);
    if (fail_uc) return -ENOMEM;
    b->uc = 1; b->split = !stay_large; return 0;
}
static int set_memory_wb(unsigned long a, int n) {
    if (a >= PAGE_OFFSET) return 0;
    unsigned at; struct block *b = find(a, &at);
    assert(!at && (n == 1 || (unsigned)n == b->pages) && b->uc); b->uc = 0; return 0;
}
/* Pages of all blocks whose entry lacks the no-execute bit. */
static int unmarked(void) {
    int i, n = 0; unsigned j;
    for (i = 0; i < nblocks; ++i) for (j = 0; j < blocks[i].pages; ++j) n += !(blocks[i].pte[blocks[i].split || blocks[i].small ? j : j & ~511U].pte & _PAGE_NX);
    return n;
}
static int exposed(void) {
    int i, n = 0; unsigned j;
    for (i = 0; i < nblocks; ++i) for (j = 0; j < blocks[i].pages; ++j) n += !!blocks[i].exposed[j];
    return n;
}
/* Whose pages are shared by "page" and "kinds": blocks like the others. */
static struct { char *mem; int freed; } lent[3];
static void *lend(int i, unsigned pages) {
    lent[i].mem = alloc_pages_exact(pages * PAGE_SIZE, __GFP_ZERO | __GFP_NOWARN);
    return lent[i].mem;
}
static void *lent_page(void) { return lend(0, 1); }
static bool pfn_valid(unsigned long n) { return n == 77; }
/* The first block is the shared one; it must go back before the others. */
static int covers;
static unsigned long __get_free_pages(int g, unsigned o) {
    if (lent[0].mem) return ++covers == 3 ? 0 : 1000 + covers;
    return (unsigned long)lend(0, 1U << o);
}
static void free_pages(unsigned long a, unsigned o) {
    if (a == (unsigned long)lent[0].mem) ++lent[0].freed;
    else { assert(lent[0].freed == 1); covers -= a ? a - 1000 <= 64 : 1; }
}
static void *kmalloc(size_t n, int g) { assert(n == PAGE_SIZE); return lend(1, 1); }
static void kfree(const void *p) { assert(!p || p == lent[1].mem); if (p) ++lent[1].freed; }
typedef int pgd_t, p4d_t, pud_t, pmd_t;
static struct mm { unsigned long start_stack; } stack_mm = { 5 };
static struct { struct mm *mm; } me = { &stack_mm }, *current = &me;
static int no_table, some = 1;
#define pgd_offset(m, a) (assert((a) == 5), &some)
#define p4d_offset(p, a) (p)
#define pud_offset(p, a) (p)
#define pmd_offset(p, a) (p)
#define pgd_none(x) (!(x))
#define p4d_none(x) (!(x))
#define pud_none(x) (!(x))
#define pmd_none(x) (no_table)
#define pud_leaf(x) 0
#define pmd_leaf(x) 0
#define pmd_page(x) (x)
#define page_address(x) ((void)(x), lent[2].mem ? lent[2].mem : lend(2, 1))
static int cmd(const char *s);
static void show(void);
'''
TAIL = r'''
static int cmd(const char *s) { int rc = witness_command_set(s, NULL); assert(!locked); return rc; }
static void show(void) {
    char page[4096]; int n = witness_ledger_get(page, NULL);
    assert(n >= 0 && n < 4096 && !page[n] && strlen(page) == (size_t)n); fputs(page, stdout);
}
'''


def sanitizers():
    """The flags, or none with a note where the compiler has no runtime for them."""
    flags = ['-fsanitize=address,undefined', '-fno-sanitize-recover=all']
    with tempfile.TemporaryDirectory() as tmp:
        probe = subprocess.run([os.environ.get('CC', 'cc'), *flags, '-x', 'c', '-', '-o', f'{tmp}/probe'],
                               input='int main(void) { return 0; }', text=True, capture_output=True)
    if probe.returncode:
        print('note: no sanitizer runtime, harness runs without it', file=sys.stderr)
        return []
    return flags


SANITIZE = sanitizers()


def build_run(body, source=None, defines=('WITNESS_HAVE_CC_MKDEC',)):
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        for name in HEADERS:
            (base / name).parent.mkdir(exist_ok=True)
            (base / name).write_text('')
        unit = base / 'unit.c'
        unit.write_text(STUB + f'\n#include "{source or SOURCE}"\n' + TAIL + body)
        subprocess.run([os.environ.get('CC', 'cc'), '-std=gnu11', '-Wall', '-Wextra', '-Werror',
                        '-Wno-unused-function', '-Wno-unused-variable', '-Wno-unused-parameter',
                        *SANITIZE,
                        *('-D' + name for name in defines),
                        '-I', str(base), str(unit), '-o', str(base / 'unit')], check=True)
        return subprocess.run([str(base / 'unit')], capture_output=True, text=True,
                              env={**os.environ, 'ASAN_OPTIONS': 'detect_leaks=0'})


def strip_comments(text):
    return re.sub(r'/\*.*?\*/|//[^\n]*', '', text, flags=re.S)


def print_calls(code):
    """(name, argument text) of every printing call, the ledger macro's own body aside."""
    code = re.sub(r'#define witness_log\(.*?[^\\]\n', '', code, flags=re.S)
    found = []
    for match in re.finditer(r'\b(witness_log|pr_\w+|\w*print[fk]\w*)\s*\(', code):
        depth, at = 1, match.end()
        while depth:
            depth += {'(': 1, ')': -1}.get(code[at], 0)
            at += 1
        found.append((match[1], code[match.end():at - 1]))
    return found


def print_problems(code):
    """Printing calls with a conversion or an argument that is not a known plain number."""
    numbers = {'start_ns', 'end_ns', 'id', 'offset', 'pages', 'rc', 'leaked', 'tally.mapped',
               'tally.shared', 'tally.ram_mapped', 'tally.ram_shared', 'slot->pages', 'large'}
    problems = []
    for name, text in print_calls(code):
        match = re.fullmatch(r'\s*"((?:[^"\\]|\\.)*)"\s*(?:,(.*))?', text, re.S)
        specs = re.findall(r'%[^a-zA-Z%]*(?:ll|l)?[a-zA-Z%]\w?', match[1]) if match else ['?']
        args = [arg.strip() for arg in (match[2] or '').split(',') if arg.strip()] if match else []
        if any(not re.match(r'%(llu|lu|u|d)$', spec) for spec in specs) or not set(args) <= numbers:
            problems.append((name, text))
    return problems


class SourceRules(unittest.TestCase):
    def setUp(self):
        self.code = strip_comments(SOURCE.read_text())

    def test_listed_in_the_makefile(self):
        lines = (ROOT / 'Makefile').read_text().splitlines()
        self.assertIn('obj-m += memveil_shared_witness.o', lines)

    def test_formats_carry_no_pointer(self):
        self.assertEqual([], print_problems(self.code))
        # Every use of the ledger macro was looked at, not only some.
        self.assertEqual(len(re.findall(r'\bwitness_log\b', self.code)) - 1,
                         sum(name == 'witness_log' for name, _ in print_calls(self.code)))
        self.assertEqual(10, sum(name == 'witness_log' for name, _ in print_calls(self.code)))
        self.assertNotRegex(self.code, r'\b(dump_stack|print_hex_dump|trace_printk)\b')

    def test_a_printed_pointer_is_noticed(self):
        old = 'witness_log("image pages=%lu shared=%lu\\n", tally.mapped,'
        self.assertEqual(self.code.count(old), 1)
        for spec, arg in (('%px', '(void *)start'), ('%p', '(void *)start'), ('%lx', 'start'),
                          ('%lu', 'start'), ('%016llx', 'start_ns')):
            new = f'witness_log("image at={spec} pages=%lu shared=%lu\\n", {arg}, tally.mapped,'
            with self.subTest(spec=spec, arg=arg):
                self.assertTrue(print_problems(self.code.replace(old, new)))

    def test_no_kernel_version_decides(self):
        self.assertNotRegex(self.code, r'LINUX_VERSION_CODE|KERNEL_VERSION')

    def test_shares_nothing_with_the_product(self):
        self.assertEqual([], [name for name in re.findall(r'#include\s+[<"]([^>"]+)', self.code)
                              if not name.startswith(('linux/', 'asm/'))])
        own = set(re.findall(r'\b(?:witness|WITNESS)_\w+', self.code))
        self.assertTrue(own)
        product = set()
        for path in (ROOT.parents[1] / 'crates').rglob('*'):
            if path.suffix in ('.rs', '.c', '.h'):
                product.update(re.findall(r'\w+', path.read_text()))
        self.assertTrue(product)
        self.assertEqual(set(), own & product)


class Harness(unittest.TestCase):
    def run_ok(self, body, **kw):
        result = build_run('int main(void) {' + body + ' return 0; }', **kw)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout


class Loading(Harness):
    def test_refuses_without_arm(self):
        self.run_ok('''assert(witness_init() == -EPERM);
            assert(cmd("share 0 1") == -EAGAIN); assert(!decs && !nblocks);''')

    def test_commands_only_while_loaded(self):
        self.run_ok('''arm = true; assert(cmd("share 0 1") == -EAGAIN);
            assert(!witness_init()); assert(!cmd("share 0 1")); witness_exit();
            assert(cmd("share 1 1") == -EAGAIN); assert(decs == 1);''')


class SharesAndReturns(Harness):
    def test_share_and_partial_returns(self):
        out = self.run_ok('''arm = true; now_step = 10; assert(!witness_init());
            assert(!cmd("share 0 4\\n")); assert(exposed() == 4);
            assert(!cmd("return 0 0 2")); assert(exposed() == 2 && !frees);
            assert(cmd("return 0 0 2") == -EINVAL); assert(cmd("return 0 1 2") == -EINVAL);
            assert(!cmd("return 0 2 2")); assert(!exposed() && frees == 4);
            assert(cmd("return 0 0 1") == -EINVAL);
            assert(!cmd("share 0 1")); show(); witness_exit();
            assert(!exposed() && frees == 5 && decs == 2 && encs == 3 && !klog[0]);''')
        self.assertEqual(out, 'share id=0 pages=4 rc=0 start_ns=10 end_ns=20\n'
                              'return id=0 offset=0 pages=2 rc=0 start_ns=30 end_ns=40\n'
                              'return id=0 offset=2 pages=2 rc=0 start_ns=50 end_ns=60\n'
                              'share id=0 pages=1 rc=0 start_ns=70 end_ns=80\n')

    def test_shared_pages_can_be_shared_again(self):
        out = self.run_ok('''arm = true; assert(!witness_init()); assert(!cmd("share 0 4"));
            memset(blocks[0].exposed, 0, 4); assert(!cmd("again 0")); assert(decs == 2);
            assert(!cmd("return 0 0 1")); assert(cmd("again 0") == -EINVAL);
            assert(!cmd("return 0 1 3")); assert(!exposed()); show();''')
        self.assertIn('again id=0 pages=4 rc=0 start_ns=3 end_ns=4\n', out)

    def test_bad_commands_touch_nothing(self):
        bad = ['', 'bogus', 'walk 1', 'share', 'share 0', 'share 16 1', 'share 0 0', 'share 0 1025',
               'share 0 1 1', 'share -1 1', 'share 0 4294967297', 'share 0 0x1', 'return 0 0 1',
               'return 16 0 1', 'return 1 0 0', 'return 1 4 1', 'return 1 3 2', 'return 1 4294967295 2',
               'return 1 0 1025', 'return 1 0', 'large', 'large 16', 'large 0 1', 'again', 'again 2',
               'again 16', 'pool', 'pool zz', 'image', 'image 0 1000',
               'image ffffffff81000000 ffffffff81000000', 'image ffffffff82000000 ffffffff81000000',
               'image ffffffff81000000 ffffffffffffffff', 'image ffffffff7ffff000 ffffffff81000000',
               'image zz ffffffff81000000']
        body = 'arm = true; assert(!witness_init()); assert(!cmd("share 1 4"));'
        body += ''.join(f'if (cmd("{text}") >= 0) {{ puts("{text}"); return 1; }}' for text in bad)
        body += '''assert(cmd("share 1 1") == -EBUSY); assert(decs == 1 && !encs && !lookups);
            fail_alloc = 1; assert(cmd("share 2 1") == -ENOMEM); show();'''
        self.assertEqual(self.run_ok(body).count('\n'), 1)

    def test_limits(self):
        self.run_ok('''arm = true; assert(!witness_init());
            assert(!cmd("share 15 1024")); assert(!cmd("return 15 1023 1"));
            assert(exposed() == 1023); witness_exit(); assert(!exposed() && frees == 1024);''')

    def test_failed_share_is_never_touched_again(self):
        out = self.run_ok('''arm = true; dec_rc = -EIO; assert(!witness_init());
            assert(cmd("share 0 4") == -EIO); assert(cmd("return 0 0 4") == -EINVAL);
            assert(cmd("share 0 4") == -EBUSY); show(); witness_exit();
            assert(decs == 1 && !encs && !frees && strstr(klog, "4 pages"));''')
        self.assertEqual(out, 'share id=0 pages=4 rc=-5 start_ns=1 end_ns=2\n')

    def test_failed_return_leaks_only_its_pages(self):
        out = self.run_ok('''arm = true; fail_enc_at = 1; assert(!witness_init());
            assert(!cmd("share 3 4")); assert(cmd("return 3 1 1") == -EIO);
            assert(cmd("return 3 1 1") == -EINVAL); show(); witness_exit();
            assert(encs == 3 && frees == 3 && exposed() == 1 && strstr(klog, "1 pages"));''')
        self.assertIn('return id=3 offset=1 pages=1 rc=-5 start_ns=3 end_ns=4\n', out)

    def test_failed_return_at_unload_leaks(self):
        self.run_ok('''arm = true; assert(!witness_init()); assert(!cmd("share 0 2"));
            assert(!cmd("share 1 3")); enc_rc = -EIO; witness_exit();
            assert(encs == 2 && !frees && exposed() == 5 && strstr(klog, "5 pages"));''')

    def test_leave_keeps_shared_pages(self):
        self.run_ok('''arm = true; leave = true; assert(!witness_init());
            assert(!cmd("share 0 4")); assert(!cmd("return 0 1 2")); witness_exit();
            assert(encs == 1 && frees == 2 && exposed() == 2 && strstr(klog, "2 pages"));''')

    def test_full_ledger_refuses_before_acting(self):
        # The clock at its widest, then at its shortest: no line is cut and none is missing.
        for clock in ('now_ns = U64_MAX - 5; now_step = 0;', ''):
            out = self.run_ok('''int i, calls, held, rc = 0; arm = true; assert(!witness_init()); %s
                for (i = 0; !rc; ++i)
                    rc = cmd(i %% 3 == 0 ? "share 15 1024" : i %% 3 == 1 ? "return 15 0 1" : "return 15 1 1023");
                assert(rc == -ENOSPC); calls = decs + encs; held = exposed();
                assert(calls == i - 1 && nblocks == decs);
                assert(cmd("walk") == -ENOSPC && !lookups);
                assert(decs + encs == calls && exposed() == held); show();
                printf("calls=%%d\\n", calls); witness_exit(); assert(!exposed());''' % clock)
            *lines, last = out.splitlines()
            self.assertEqual(last, f'calls={len(lines)}')
            self.assertGreater(len(lines), 30)
            for line in lines:
                self.assertRegex(line, r'^(share id=15 pages=1024|return id=15 offset=\d+ pages=\d+)'
                                       r' rc=0 start_ns=\d+ end_ns=\d+$')


def segments(rng, base, pages):
    """Random mappings as (first, last, level, value); gaps are 2 MiB holes."""
    found, at = [], base
    while at < base + pages:
        kind = rng.choice(['hole', '4k', '2m', '2m', '1g'] if at % 512 == 0 else ['4k'])
        if kind == '1g' and at % (512 * 512):
            kind = '4k'
        if kind == 'hole':
            at += 512
            continue
        size, level = {'4k': (512 - at % 512, 1), '2m': (512, 2), '1g': (512 * 512, 3)}[kind]
        end = at + size
        while at < end:
            run = rng.randint(1, 200) if level == 1 else size
            last = min(at + run, end)
            value = (rng.random() < .9) | (0 if level == 1 else 0x80) | (rng.random() < .6) << 51
            value |= (rng.random() < .3) << 7 if level == 1 else 0
            found.append((at, last, level, value))
            at = last
    return found


def expected(found, lo, hi, base, ram):
    """Count page by page."""
    counts = [0, 0, 0, 0]
    for first, last, _, value in found:
        if not value & 1:
            continue
        for page in range(max(first, lo), min(last, hi)):
            inside = any(a <= page - base < b for a, b in ram)
            shared = not value >> 51 & 1
            counts[0] += 1
            counts[1] += shared
            counts[2] += inside
            counts[3] += inside and shared
    return counts


class Walks(Harness):
    BASE = 0xffff888000000000 >> 12

    def layout(self, found):
        return f'nsegs = {len(found)};' + ''.join(
            f'segs[{i}] = (struct seg){{{a:#x}UL, {b:#x}UL, {level}, {value:#x}UL}};'
            for i, (a, b, level, value) in enumerate(found))

    def test_random_layouts_match_a_page_by_page_count(self):
        rng = random.Random(6)
        for case in range(12):
            found = segments(rng, self.BASE, 6000)
            cuts = sorted(rng.sample(range(1, 6000 * 4096), 6))
            ranges = [(cuts[i], cuts[i + 1] - 1) for i in (0, 2, 4)]
            whole = [(-(-a // 4096), (b + 1) // 4096) for a, b in ranges]
            lo, hi = self.BASE + ranges[0][0] // 4096, self.BASE - (-(ranges[-1][1] + 1) // 4096)
            want = expected(found, lo, hi, self.BASE, whole)
            body = self.layout(found) + 'nram = 3;' + ''.join(
                f'ram[{i}] = (struct resource){{{a}, {b}}};' for i, (a, b) in enumerate(ranges))
            for mode, defines in ((1, ('WITNESS_HAVE_CC_MKDEC',)), (1, ()), (2, ('WITNESS_HAVE_CC_MKDEC',))):
                with self.subTest(case=case, mode=mode, defines=defines):
                    out = self.run_ok(body + f'cc_mode = {mode};' + '''arm = true; assert(!witness_init());
                        assert(!cmd("walk")); assert(!range_allocs); show();''', defines=defines)
                    got = want
                    if mode == 2:
                        got = [want[0], want[0] - want[1], want[2], want[2] - want[3]]
                    self.assertEqual(out, 'walk start_ns=1 end_ns=2 mapped=%d shared=%d '
                                          'ram_mapped=%d ram_shared=%d\n' % tuple(got))

    def test_span_covers_the_gap_between_ranges(self):
        out = self.run_ok(self.layout([(self.BASE, self.BASE + 512, 2, 0x81)]) + '''
            nram = 2; ram[0] = (struct resource){0x1800, 0x47ff}; ram[1] = (struct resource){0x8000, 0x8fff};
            arm = true; assert(!witness_init()); assert(!cmd("walk")); show();''')
        self.assertIn('mapped=8 shared=8 ram_mapped=3 ram_shared=3\n', out)

    def test_entry_split_under_the_walk_is_read_again(self):
        out = self.run_ok(self.layout([(self.BASE, self.BASE + 512, 1, 1)]) + '''
            nram = 1; ram[0] = (struct resource){0, 0x1fffff}; split_race = 1;
            arm = true; assert(!witness_init()); assert(!cmd("walk")); show();''')
        self.assertIn('mapped=512 shared=512 ram_mapped=512 ram_shared=512\n', out)

    def test_long_walk_gives_up_the_cpu(self):
        self.run_ok(self.layout([(self.BASE, self.BASE + 16384, 1, 1)]) + '''
            nram = 1; ram[0] = (struct resource){0, 0x3ffffff};
            arm = true; assert(!witness_init()); assert(!cmd("walk")); assert(resched >= 3);''')

    def test_without_memory_encryption(self):
        for defines in (('WITNESS_HAVE_CC_MKDEC',), ()):
            out = self.run_ok(self.layout([(self.BASE, self.BASE + 512, 2, 0x81),
                                           (0xffffffff81000, 0xffffffff81200, 2, 0x81)]) + '''
                cc_mode = 0; nram = 1; ram[0] = (struct resource){0, 0x1fffff};
                arm = true; assert(!witness_init()); assert(!cmd("walk"));
                assert(!cmd("image ffffffff81000000 ffffffff81003000"));
                assert(!cmd("share 0 1")); assert(!cmd("return 0 0 1")); assert(decs == 1 && encs == 1);
                show();''', defines=defines)
            self.assertEqual(out.splitlines()[:2],
                ['walk start_ns=1 end_ns=2 mapped=512 shared=unsupported ram_mapped=512 ram_shared=unsupported',
                 'image pages=3 shared=unsupported'])

    def test_image_counts_mapped_pages(self):
        first = 0xffffffff81000
        out = self.run_ok(self.layout([(first, first + 512, 2, 0x81 | 1 << 51), (first + 1024, first + 1027, 1, 1),
                                       (first + 1027, first + 1030, 1, 0)]) + '''
            arm = true; assert(!witness_init());
            assert(!cmd("image 0xffffffff811ff800 ffffffff81401001")); show();''')
        self.assertEqual(out, 'image pages=3 shared=2\n')

    def test_a_walk_that_cannot_be_right_has_no_line(self):
        self.assertEqual('', self.run_ok('''arm = true; assert(!witness_init());
            assert(cmd("walk") < 0); nram = 1; ram[0] = (struct resource){0, 0xfff};
            fail_ranges = 1; assert(cmd("walk") == -ENOMEM); fail_ranges = 0;
            ram[1] = (struct resource){0x2000, 0x2fff}; ram_grows = 1;
            assert(cmd("walk") == -EAGAIN); assert(!range_allocs && !lookups); show();'''))


class Pretends(Harness):
    """pretend: a bit of the page tables stands for the mark of encryption."""

    def test_never_on_a_guest_with_encryption(self):
        for mode, code in ((0, '0'), (1, '-EINVAL'), (2, '-EINVAL')):
            self.run_ok(f'arm = true; pretend = 1; cc_mode = {mode}; assert(witness_init() == {code});')

    def test_the_mark_follows_the_calls(self):
        for defines in ((), ('WITNESS_HAVE_CC_MKDEC',)):
            self.run_ok('''arm = true; pretend = 1; cc_mode = 0; assert(!witness_init());
                assert(!cmd("share 0 4")); assert(unmarked() == 4 && !blocks[0].uc);
                assert(!cmd("return 0 1 2")); assert(unmarked() == 2 && exposed() == 2);
                assert(!(blocks[0].pte[0].pte & _PAGE_NX) && (blocks[0].pte[1].pte & _PAGE_NX));
                witness_exit(); assert(!unmarked() && !exposed());''', defines=defines)

    def test_as_intel_tdx_the_mark_says_shared_and_is_counted(self):
        for defines in ((), ('WITNESS_HAVE_CC_MKDEC',)):
            out = self.run_ok('''arm = true; pretend = 2; cc_mode = 0; assert(!witness_init());
                unsigned long base = PAGE_OFFSET >> 12, mark = 1UL << 53;
                assert(!cmd("share 0 4")); assert(witness_nr_shared == 4);
                assert((blocks[0].pte[3].pte & mark) && (blocks[0].pte[3].pte & _PAGE_NX));
                assert(!cmd("return 0 1 2")); assert(witness_nr_shared == 2);
                assert((blocks[0].pte[0].pte & mark) && !(blocks[0].pte[1].pte & mark));
                assert(!cmd("miscount")); assert(witness_nr_shared == 3);
                segs[0] = (struct seg){base, base + 3, 1, 1 | mark}; nsegs = 2;
                segs[1] = (struct seg){base + 3, base + 8, 1, 1};
                nram = 1; ram[0] = (struct resource){0, 0x7fff};
                assert(!cmd("walk")); show();''', defines=defines)
            self.assertIn(' mapped=8 shared=3 ', out)
        self.run_ok('arm = true; pretend = 3; cc_mode = 0; assert(witness_init() == -EINVAL);')
        self.run_ok('arm = true; pretend = 1; cc_mode = 0; assert(!witness_init()); assert(cmd("miscount") == -EINVAL);')

    def test_a_page_of_anybody(self):
        out = self.run_ok('''arm = true; pretend = 1; cc_mode = 0; assert(!witness_init());
            assert(!cmd("page 77")); assert(unmarked() == 1 && !decs);
            assert(cmd("page 78") == -EINVAL); pretend = 0; assert(cmd("page 77") == -EINVAL); show();''')
        self.assertEqual(out, 'page pages=1\n')

    def test_a_page_of_each_kind(self):
        out = self.run_ok('''arm = true; pretend = 1; cc_mode = 0; assert(!witness_init());
            assert(!cmd("kinds")); assert(unmarked() == 1026 && !decs);
            assert(lent[0].freed == 1 && !lent[1].freed && !covers); assert(cmd("kinds") == -EINVAL);
            witness_exit(); assert(unmarked() == 1025 && lent[1].freed == 1); show();''')
        self.assertEqual(out, 'kinds slab=1 table=1 free=1024\n')
        for fault, code in (('no_table', '-EIO'), ('fail_uc', '-ENOMEM'), ('stay_large', '-EIO')):
            self.run_ok(f'''arm = true; pretend = 1; cc_mode = 0; {fault} = 1; assert(!witness_init());
                assert(cmd("kinds") == {code}); assert(!unmarked() && lent[0].freed == lent[1].freed);
                assert(!witness_slab);''')
        self.run_ok('arm = true; cc_mode = 0; assert(!witness_init()); assert(cmd("kinds") == -EINVAL);')

    def test_a_failed_call_leaves_the_mark(self):
        self.run_ok('''arm = true; pretend = 1; cc_mode = 0; dec_rc = -EIO; assert(!witness_init());
            assert(cmd("share 0 4") == -EIO); assert(!unmarked());''')

    def test_large_entries_share_nothing(self):
        for fault, code in (('fail_uc', '-ENOMEM'), ('stay_large', '-EIO')):
            self.run_ok(f'''arm = true; pretend = 1; cc_mode = 0; {fault} = 1; assert(!witness_init());
                assert(cmd("share 0 4") == {code}); assert(!decs && frees == 4);
                {fault} = 0; assert(!cmd("share 0 4")); assert(unmarked() == 4);''')

    def test_a_large_share_is_one_entry_and_comes_back_whole(self):
        out = self.run_ok('''arm = true; pretend = 1; cc_mode = 0; small_blocks = 2; assert(!witness_init());
            assert(!cmd("large 0")); assert(nblocks == 3 && frees == 1024);
            assert(!blocks[2].split && unmarked() == 512 && exposed() == 512);
            assert(blocks[2].pte[1].pte & _PAGE_NX);
            assert(cmd("return 0 0 1") == -EINVAL); assert(cmd("return 0 1 511") == -EINVAL);
            assert(cmd("again 0") == -EINVAL);
            assert(!cmd("return 0 0 512")); assert(!unmarked() && !exposed() && frees == 1536);
            assert(!cmd("large 1")); witness_exit(); assert(!unmarked() && !exposed()); show();''')
        self.assertTrue(out.startswith('share id=0 pages=512 rc=0 '))
        self.run_ok('''arm = true; pretend = 1; cc_mode = 0; small_blocks = 500; assert(!witness_init());
            assert(cmd("large 0") == -ENOMEM); assert(!decs && frees == nblocks * 512);''')

    def test_the_pool_keeps_its_large_entries(self):
        body = '''arm = true; pretend = 1; cc_mode = 0; assert(!witness_init());
            unsigned long i, n = 0; char text[64];
            io_tlb.defpool.start = %d * PAGE_SIZE; io_tlb.defpool.end = %d * PAGE_SIZE; %s
            snprintf(text, sizeof(text), "pool %%lx", (unsigned long)&io_tlb);
            int rc = cmd(text); if (rc) return rc == %d ? 0 : 1;
            for (i = 0; i < 2048; ++i) n += !(pool_pte[pool_split[i / 512] ? i : i & ~511UL] & _PAGE_NX);
            printf("%%lu %%d\\n", n, pool_splits); show();'''
        have = ('WITNESS_HAVE_CC_MKDEC', 'WITNESS_HAVE_DEFPOOL', '__START_KERNEL_map=((unsigned long)&io_tlb)')
        self.assertEqual(self.run_ok(body % (512, 1536, '', 0), defines=have),
                         '1024 0\npool pages=1024 large=1024\n')
        self.assertEqual(self.run_ok(body % (500, 1540, '', 0), defines=have),
                         '1040 2\npool pages=1040 large=1024\n')
        self.assertEqual('', self.run_ok(body % (500, 1540, 'fail_uc = 1;', -12), defines=have))
        self.assertEqual('', self.run_ok(body % (0, 512, 'pretend = 0;', -22), defines=have))
        self.assertEqual('', self.run_ok(body % (0, 512, '', -95)))

    def test_the_walk_counts_pages_without_the_bit(self):
        for defines in ((), ('WITNESS_HAVE_CC_MKDEC',)):
            out = self.run_ok('''unsigned long base = PAGE_OFFSET >> 12; arm = true; pretend = 1; cc_mode = 0;
                segs[0] = (struct seg){base, base + 3, 1, 1}; nsegs = 2;
                segs[1] = (struct seg){base + 3, base + 8, 1, 1 | _PAGE_NX};
                nram = 1; ram[0] = (struct resource){0, 0x7fff};
                assert(!witness_init()); assert(!cmd("walk")); show();''', defines=defines)
            self.assertIn(' mapped=8 shared=3 ', out)


class Mutations(unittest.TestCase):
    def test_broken_modules_are_noticed(self):
        source = SOURCE.read_text()
        share = '''int main(void) { arm = true; dec_rc = -EIO; assert(!witness_init());
            cmd("share 0 2"); witness_exit(); return 0; }'''
        full = '''int main(void) { int i; arm = true; now_ns = U64_MAX; now_step = 0;
            assert(!witness_init()); for (i = 0; i < 200; ++i) { cmd("share 0 1"); cmd("return 0 0 1"); }
            show(); return 0; }'''
        walk = '''int main(void) { unsigned long base = PAGE_OFFSET >> 12; arm = true;
            segs[0] = (struct seg){base + 512, base + 1024, 1, 1}; nsegs = 1; split_race = %d;
            nram = 1; ram[0] = (struct resource){0, 0x3fffff};
            assert(!witness_init()); assert(!cmd("walk"));
            assert(strstr(witness_ledger, " mapped=512 shared=512 ")); return 0; }'''
        for old, new, body in (
                ('bitmap_set(slot->lost, 0, pages);', ';', share),
                ('size = PMD_SIZE;', 'size = page_level_size(level);', walk % 0),
                ('level != PG_LEVEL_4K && !(value & _PAGE_PSE)', '0', walk.replace('base + 512, base', 'base, base')
                    .replace('=512', '=1024') % 1),
                ('witness_used + room > PAGE_SIZE', '0', full)):
            with self.subTest(old=old), tempfile.TemporaryDirectory() as tmp:
                self.assertEqual(source.count(old), 1)
                mutant = Path(tmp) / 'mutant.c'
                self.assertEqual(build_run(body).returncode, 0)
                mutant.write_text(source.replace(old, new))
                self.assertNotEqual(build_run(body, source=mutant).returncode, 0)


if __name__ == '__main__':
    unittest.main()
