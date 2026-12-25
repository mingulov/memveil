// SPDX-License-Identifier: GPL-3.0-or-later
use super::*;
use crate::capture::collector::script::ScriptClock;
use crate::capture::direct_map::{
    ClassCounts, SweepControl, SweepPlan, TRAVERSAL_BUDGET, TraversalBackend, TraversalOutcome,
    TraversalRecord, build_traversal_sample, capture_traversal,
};
use crate::platform::reader::open_evidence_reader;
use crate::platform::test_support::TestDir;
use std::collections::HashMap;

/// Type of a member: this many bytes, a struct, a pointer to one, or an array
/// without a length.
#[derive(Clone, Copy)]
enum Ty {
    Int(u32),
    Own(&'static str),
    To(&'static str),
    Flex,
}
use Ty::{Flex, Int, Own, To};

type Struct = (&'static str, u32, &'static [(&'static str, Ty, u32)]);

/// Offsets of these tests, unlike those of any kernel.
const STRUCTS: [Struct; 16] = [
    ("list_head", 16, &[]),
    ("guid", 16, &[]),
    ("io_tlb_slot", 24, &[]),
    (
        "io_tlb_mem",
        104,
        &[
            ("start", Int(8), 0),
            ("end", Int(8), 8),
            ("nslabs", Int(8), 24),
            ("pools", Own("list_head"), 64),
            ("node", Own("list_head"), 80),
            ("slots", To("io_tlb_slot"), 96),
        ],
    ),
    (
        "hv_enc_pfn_region",
        32,
        &[
            ("list", Own("list_head"), 0),
            ("pfn", Int(8), 16),
            ("count", Int(4), 28),
        ],
    ),
    (
        "vmbus_gpadl",
        24,
        &[("size", Int(4), 4), ("decrypted", Int(1), 17)],
    ),
    ("vmbus_channel_offer", 40, &[("if_type", Own("guid"), 4)]),
    (
        "vmbus_channel_offer_channel",
        48,
        &[("offer", Own("vmbus_channel_offer"), 8)],
    ),
    ("device", 64, &[("driver_data", Int(8), 40)]),
    ("hv_device", 128, &[("device", Own("device"), 48)]),
    (
        "vmbus_channel",
        192,
        &[
            ("listentry", Own("list_head"), 8),
            ("sc_list", Own("list_head"), 24),
            ("device_obj", To("hv_device"), 40),
            ("offermsg", Own("vmbus_channel_offer_channel"), 48),
            ("ringbuffer_gpadlhandle", Own("vmbus_gpadl"), 96),
            ("ringbuffer_pagecount", Int(4), 124),
            ("state", Int(4), 128),
            ("co_external_memory", Int(1), 133),
        ],
    ),
    (
        "vmbus_connection",
        64,
        &[("chn_list", Own("list_head"), 32)],
    ),
    ("netvsc_unused", 8, &[]),
    (
        "netvsc_device",
        96,
        &[
            ("recv_buf_chunks", Int(8), 0),
            ("send_buf_chunks", Int(8), 8),
            ("recv_buf_gpadl_handle", Own("vmbus_gpadl"), 16),
            ("send_buf_gpadl_handle", Own("vmbus_gpadl"), 40),
        ],
    ),
    (
        "net_device_context",
        32,
        &[
            ("device_ctx", To("hv_device"), 8),
            ("nvdev", To("netvsc_device"), 16),
        ],
    ),
    ("net_device", 256, &[("priv", Flex, 256)]),
];

/// The type data of a kernel with these structs, all but `without`.
fn btf(without: &str) -> Vec<u8> {
    let mut strings = vec![0u8];
    let mut name = |text: &str| {
        let at = strings.len() as u32;
        strings.extend(text.bytes().chain([0]));
        at
    };
    let structs = || STRUCTS.iter().filter(|(own, ..)| *own != without);
    // Three integers, the array, the enum; then each struct and a pointer to it.
    let id = |own: &str| structs().position(|(name, ..)| *name == own);
    let id = |own: &str| 6 + 2 * id(own).expect(own) as u32;
    let mut words = Vec::new();
    for bytes in [1u32, 4, 8] {
        words.extend([name("int"), 1 << 24, bytes, bytes * 8]);
    }
    words.extend([0, 3 << 24, 0, 1, 1, 0]);
    let state = [name("vmbus_channel_state"), 6 << 24 | 1, 4];
    words.extend(state);
    words.extend([name("CHANNEL_OPENED_STATE"), 3]);
    for (own, size, members) in structs() {
        words.extend([name(own), 4 << 24 | members.len() as u32, *size]);
        for (member, ty, at) in *members {
            let ty = match ty {
                Int(1) => 1,
                Int(4) => 2,
                Int(_) => 3,
                Flex => 4,
                Own(own) => id(own),
                To(own) => id(own) + 1,
            };
            words.extend([name(member), ty, at * 8]);
        }
        words.extend([0, 2 << 24, id(own)]);
    }
    let len = 4 * words.len() as u32;
    let head = [0x0001_eb9f, 24, 0, len, len, strings.len() as u32];
    let words = head.iter().chain(&words);
    let mut out: Vec<u8> = words.flat_map(|word| word.to_le_bytes()).collect();
    out.extend(strings);
    out
}

/// The offset of a member in [`STRUCTS`].
fn at(own: &str, member: &str) -> u64 {
    let (_, _, members) = STRUCTS.iter().find(|(name, ..)| *name == own).expect(own);
    let found = members.iter().find(|(name, ..)| *name == member);
    u64::from(found.expect(member).2)
}

const LIST: u64 = 0xffff_ffff_9000_0000;
const MARK: u64 = 0xffff_ffff_9000_1000;
const BUS: u64 = 0xffff_ffff_c000_0000;
const POOL: u64 = 0xffff_ffff_9000_2000;
const RAM: &str = "00100000-3fffffff : System RAM\n";
/// The same in pages.
const PAGES: [(u64, u64); 1] = [(0x100, 0x4_0000)];

/// Memory of a kernel. What was never written cannot be read.
#[derive(Clone, Default)]
struct Memory(HashMap<u64, u64>);

impl Memory {
    fn put(&mut self, at: u64, bytes: u32, value: u64) {
        let (word, shift) = (self.0.entry(at & !7).or_default(), 8 * (at & 7));
        let mask = u64::MAX >> (64 - 8 * bytes);
        *word = *word & !(mask << shift) | (value & mask) << shift;
    }

    fn word(&self, at: u64) -> Option<u64> {
        assert_eq!(at & 7, 0, "a word is aligned");
        self.0.get(&at).copied()
    }

    /// Records at `nodes` in a list from `head`.
    fn list(&mut self, head: u64, nodes: &[u64]) {
        let ring: Vec<u64> = [head].iter().chain(nodes).copied().collect();
        for (i, node) in ring.iter().enumerate() {
            let next = ring[(i + 1) % ring.len()];
            self.put(*node, 8, next);
            self.put(next + 8, 8, *node);
        }
    }

    /// All pages of a struct are there.
    fn zeroed(&mut self, own: &str, base: u64) {
        let (_, size, _) = STRUCTS.iter().find(|(name, ..)| *name == own).expect(own);
        for word in (0..u64::from(*size)).step_by(8) {
            self.0.entry(base + word).or_default();
        }
    }

    fn set(&mut self, base: u64, own: &str, member: &str, bytes: u32, value: u64) {
        self.put(base + at(own, member), bytes, value);
    }

    /// The kernel's list of these pieces.
    fn opened(&mut self, pieces: &[(u64, u64)]) {
        let nodes: Vec<u64> = (0..pieces.len() as u64).map(|i| 0x1000 + i * 64).collect();
        for (node, (from, pages)) in nodes.iter().zip(pieces) {
            self.set(*node, "hv_enc_pfn_region", "pfn", 8, *from);
            self.set(*node, "hv_enc_pfn_region", "count", 4, *pages);
        }
        self.list(LIST, &nodes);
    }

    /// Bounce pools at these pages; the first is the default one.
    fn pools(&mut self, pools: &[(u64, u64)]) {
        let mut nodes = Vec::new();
        for (i, (from, to)) in pools.iter().enumerate() {
            let base = if i == 0 {
                POOL
            } else {
                0x8000 + i as u64 * 256
            };
            self.set(base, "io_tlb_mem", "start", 8, from * PAGE);
            self.set(base, "io_tlb_mem", "end", 8, to * PAGE);
            self.set(base, "io_tlb_mem", "nslabs", 8, (to - from) * 2);
            nodes.push(base + at("io_tlb_mem", "node"));
        }
        self.list(POOL + at("io_tlb_mem", "pools"), &nodes);
    }

    /// Channels of the bus with their sub-channels.
    fn bus(&mut self, channels: &[&[Channel]]) {
        let place = |i: usize, sub: usize| 0x10_0000 + (i * 16 + sub) as u64 * 1024;
        for (i, all) in channels.iter().enumerate() {
            for (sub, channel) in all.iter().enumerate() {
                let base = place(i, sub);
                self.zeroed("vmbus_channel", base);
                let mut set =
                    |member, bytes, value| self.set(base, "vmbus_channel", member, bytes, value);
                set("ringbuffer_pagecount", 4, channel.ring);
                set("state", 4, channel.state);
                set("co_external_memory", 1, u64::from(channel.data_hidden));
                set("device_obj", 8, channel.device);
                let opened =
                    at("vmbus_channel", "ringbuffer_gpadlhandle") + at("vmbus_gpadl", "decrypted");
                self.put(base + opened, 1, u64::from(channel.open));
                let kind = at("vmbus_channel", "offermsg") + 8 + 4;
                for (part, value) in channel.kind.iter().enumerate() {
                    self.put(base + kind + part as u64 * 4, 4, *value);
                }
            }
            let subs: Vec<u64> = (1..all.len())
                .map(|sub| place(i, sub) + at("vmbus_channel", "sc_list"))
                .collect();
            self.list(place(i, 0) + at("vmbus_channel", "sc_list"), &subs);
        }
        let nodes: Vec<u64> = (0..channels.len())
            .map(|i| place(i, 0) + at("vmbus_channel", "listentry"))
            .collect();
        self.list(BUS + at("vmbus_connection", "chn_list"), &nodes);
    }

    /// A network device with these buffers: bytes, opened by the bus, and
    /// opened in pieces by the driver.
    fn network(&mut self, buffers: [(u64, bool, bool); 2]) -> u64 {
        let (device, interface, state) = (0x20_0000, 0x21_0000, 0x22_0000);
        let data = at("hv_device", "device") + at("device", "driver_data");
        self.put(device + data, 8, interface);
        let context = interface + 256;
        self.set(context, "net_device_context", "device_ctx", 8, device);
        self.set(context, "net_device_context", "nvdev", 8, state);
        self.zeroed("netvsc_device", state);
        let names = [
            ("recv_buf_gpadl_handle", "recv_buf_chunks"),
            ("send_buf_gpadl_handle", "send_buf_chunks"),
        ];
        for ((handle, pieces), (size, open, own)) in names.into_iter().zip(buffers) {
            let handle = state + at("netvsc_device", handle);
            self.set(handle, "vmbus_gpadl", "size", 4, size);
            self.set(handle, "vmbus_gpadl", "decrypted", 1, u64::from(open));
            let own = if own { 0x9_0000 } else { 0 };
            self.set(state, "netvsc_device", pieces, 8, own);
        }
        device
    }
}

#[derive(Clone, Copy)]
struct Channel {
    ring: u64,
    state: u64,
    open: bool,
    data_hidden: bool,
    device: u64,
    kind: [u64; 4],
}

const DISK: Channel = Channel {
    ring: 128,
    state: 3,
    open: true,
    data_hidden: false,
    device: 0,
    kind: [0xba61_63d9, 0x4d29_04a1, 0xe272_05b6, 0x7fdc_b1ff],
};

fn guest(symbols: &str) -> (TestDir, EvidenceReader) {
    let dir = TestDir::create("memveil-opened").expect("a directory");
    let root = dir.as_str().to_string();
    let write = |name: &str, data: &[u8]| {
        let path = std::path::Path::new(&root).join(name);
        std::fs::create_dir_all(path.parent().expect("a parent")).expect("a directory");
        std::fs::write(path, data).expect(name);
    };
    write("meta.txt", b"arch=x86_64\nrelease=7.3.4\neuid=0\n");
    write("proc/iomem", RAM.as_bytes());
    let cpu = b"processor\t: 0\nflags\t\t: fpu pse hypervisor\n\n";
    write("proc/cpuinfo", cpu);
    write("proc/kallsyms", symbols.as_bytes());
    write("sys/kernel/btf/vmlinux", &btf(""));
    let mut reader = open_evidence_reader(&root).expect("a reader");
    reader.cpuid = isolation(1);
    (dir, reader)
}

/// What Hyper-V says of a guest: 0 for none.
fn isolation(kind: u32) -> Vec<(u32, [u32; 4])> {
    vec![
        (
            0x4000_0000,
            [0x4000_000c, 0x7263_694d, 0x666f_736f, 0x7648_2074],
        ),
        (0x4000_0003, [0, u32::from(kind != 0) << 22, 0, 0]),
        (0x4000_000c, [0, kind, 0, 0]),
    ]
}

const SYMBOLS: &str = "ffffffff90003000 D init_top_pgt\n\
    ffffffff90003008 D page_offset_base\n\
    ffffffff90003010 D sme_me_mask\n\
    ffffffff90001000 D cc_mask\n\
    ffffffff90003020 D phys_base\n\
    ffffffff90002000 d io_tlb_default_mem\n\
    ffffffff90000000 d hv_list_enc\n\
    ffffffffc0000000 d vmbus_connection\t[hv_vmbus]\n";

/// A guest with 300 shared pages: a pool, the two rings of a disk, the buffers
/// of a network device, and two pages of nobody.
fn memory() -> Memory {
    let mut memory = Memory::default();
    memory.put(MARK, 8, 0);
    memory.opened(&[(0x900, 40), (0x400, 128), (0x800, 130), (0x5000, 2)]);
    memory.pools(&[(0x400, 0x480)]);
    let device = memory.network([(32 * PAGE, false, true), (7 * PAGE + 1, true, false)]);
    let network = Channel {
        ring: 2,
        device,
        kind: NETWORK,
        ..DISK
    };
    memory.bus(&[&[DISK], &[network]]);
    memory
}

fn records(reader: &EvidenceReader) -> Records {
    let found = Records::find(reader, "/proc/kallsyms", 1 << 20);
    found.and_then(Result::ok).expect("records")
}

fn look(memory: &Memory) -> Option<Look> {
    let (_dir, reader) = guest(SYMBOLS);
    let pool = PoolAddresses {
        start: POOL,
        end: POOL + 8,
        slabs: POOL + 24,
        list: POOL + 64,
        node: POOL + 80,
    };
    records(&reader).look(&PAGES, Some(pool), &mut |at| memory.word(at))
}

/// Channels, hidden rings and hidden data of these classes.
fn by_class(all: &[(&str, (u64, u64, u64))]) -> [ClassChannels; DEVICE_CLASSES] {
    let mut out = [ClassChannels::default(); DEVICE_CLASSES];
    for (word, (channels, hidden_rings, hidden_data)) in all {
        let class = (0..DEVICE_CLASSES).find(|class| class_word(*class) == *word);
        out[class.expect(word)] = ClassChannels {
            channels: *channels,
            hidden_rings: *hidden_rings,
            hidden_data: *hidden_data,
        };
    }
    out
}

#[test]
fn channels_are_counted_by_class_of_device() {
    let mut memory = memory();
    let hidden = |of: Channel| Channel {
        open: false,
        data_hidden: true,
        ..of
    };
    let network = Channel {
        device: 0,
        kind: NETWORK,
        ..DISK
    };
    let unknown = Channel {
        kind: [1, 2, 3, 4],
        ..DISK
    };
    let closed = Channel { state: 2, ..DISK };
    memory.bus(&[
        &[hidden(network), hidden(network), network],
        &[DISK, closed],
        &[unknown],
        &[hidden(unknown)],
        &[closed],
    ]);
    let bus = look(&memory).expect("a list").bus.expect("a bus");
    let want = by_class(&[
        ("network", (3, 2, 2)),
        ("scsi", (1, 0, 0)),
        ("other", (2, 1, 1)),
    ]);
    assert_eq!(bus.by_class, want);
    assert_eq!((bus.channels, bus.hidden_rings), (6, 3));
    let named: Vec<_> = bus.classes().skip(5).collect();
    let row = |name: &str, n| (name.to_string(), n);
    assert_eq!(
        named,
        [
            row("vmbus-channels-network", 3),
            row("vmbus-hidden-rings-network", 2),
            row("vmbus-hidden-buffers-network", 2),
            row("vmbus-channels-scsi", 1),
            row("vmbus-hidden-rings-scsi", 0),
            row("vmbus-hidden-buffers-scsi", 0),
            row("vmbus-channels-other", 2),
            row("vmbus-hidden-rings-other", 1),
            row("vmbus-hidden-buffers-other", 1),
        ]
    );
    // A kernel that cannot keep the data hidden says nothing about it.
    let without = BusMemory {
        hidden_data: None,
        ..bus
    };
    assert!(without.classes().all(|(name, _)| !name.contains("buffers")));
}

#[test]
fn every_page_of_the_list_is_counted_with_its_owner() {
    let look = look(&memory()).expect("a list");
    assert_eq!(look.pages(), 300);
    let pool = PoolPages {
        shared: 128,
        slots: 128,
    };
    assert_eq!(look.pool(), Some(pool));
    let bus = BusMemory {
        ring_pages: 130,
        network_pages: Some(40),
        channels: 2,
        hidden_rings: 0,
        hidden_data: Some(0),
        by_class: by_class(&[("network", (1, 0, 0)), ("scsi", (1, 0, 0))]),
    };
    assert_eq!(look.bus, Some(bus));
    let outside: Vec<_> = look.outside_pools().runs;
    let outside: Vec<_> = outside.iter().map(|run| (run.from, run.to)).collect();
    assert_eq!(
        outside,
        [(0x800, 0x882), (0x900, 0x928), (0x5000, 0x5002)],
        "in order"
    );
}

#[test]
fn a_list_in_doubt_gives_no_number() {
    let changed = |edit: fn(&mut Memory)| {
        let mut memory = memory();
        edit(&mut memory);
        look(&memory).map(|look| look.pages())
    };
    assert_eq!(changed(|_| {}), Some(300));
    // Isolation always shares something; an ordinary guest has the empty list.
    assert_eq!(changed(|m| m.opened(&[])), None);
    // A link back that does not fit, in the middle and at the end.
    assert_eq!(changed(|m| m.put(0x1040 + 8, 8, LIST)), None);
    assert_eq!(changed(|m| m.put(LIST + 8, 8, 0x1000)), None);
    // Never read past what is there.
    assert_eq!(changed(|m| m.put(0x1040, 8, 0x7000_0000)), None);
    let piece = |from, pages| {
        let mut memory = memory();
        memory.opened(&[(0x400, 128), (from, pages)]);
        look(&memory).map(|look| look.pages())
    };
    assert_eq!(piece(0x480, 1), Some(129));
    for (from, pages) in [
        (0x480, 0),
        (0x480, 0x8000_0000),
        (0x47f, 1),
        (0xff, 1),
        (0x3_ffff, 2),
        (u64::MAX, 1),
    ] {
        assert_eq!(piece(from, pages), None, "{from:x} {pages}");
    }
}

#[test]
fn pools_are_all_found_or_none() {
    let pool = |pools: &[(u64, u64)]| {
        let mut memory = memory();
        memory.pools(pools);
        look(&memory).expect("a list").pool()
    };
    let pages = |shared, slots| Some(PoolPages { shared, slots });
    assert_eq!(pool(&[(0x400, 0x480)]), pages(128, 128));
    // One half opened, and one that is not.
    assert_eq!(
        pool(&[(0x440, 0x4c0), (0x2000, 0x2080)]),
        pages(64, 128 + 128)
    );
    assert_eq!(pool(&[(0x2000, 0x2080), (0x400, 0x480)]), pages(128, 256));
    assert_eq!(pool(&[(0x400, 0x480), (0x47f, 0x500)]), None);
    assert_eq!(pool(&[]), None);
    let mut other = memory();
    other.set(POOL, "io_tlb_mem", "nslabs", 8, 7);
    assert_eq!(look(&other).expect("a list").pool(), None);
}

#[test]
fn channels_are_told_apart() {
    let bus = |channels: &[&[Channel]], edit: fn(&mut Memory)| {
        let mut memory = memory();
        memory.bus(channels);
        edit(&mut memory);
        let bus = look(&memory).expect("a list").bus;
        // Those have a test of their own.
        bus.map(|bus| BusMemory {
            by_class: Default::default(),
            ..bus
        })
    };
    let none = |_: &mut Memory| {};
    let network = Channel {
        device: 0x20_0000,
        kind: NETWORK,
        ..DISK
    };
    let hidden = Channel {
        open: false,
        data_hidden: true,
        ..DISK
    };
    let closed = Channel {
        state: 2,
        open: false,
        ..DISK
    };
    let some = |ring_pages, network_pages, channels, hidden_rings, hidden_data| {
        Some(BusMemory {
            ring_pages,
            network_pages,
            channels,
            hidden_rings,
            hidden_data: Some(hidden_data),
            by_class: Default::default(),
        })
    };
    assert_eq!(bus(&[], none), some(0, Some(0), 0, 0, 0));
    // The channels behind the first one of a device count too.
    let all: &[&[Channel]] = &[&[DISK, DISK, hidden], &[closed], &[network, network]];
    assert_eq!(bus(all, none), some(4 * 128, Some(40), 5, 1, 1));
    // No driver, no device, a device being set up, another driver.
    let data = 0x20_0000 + 48 + 40;
    let one: &[&[Channel]] = &[&[network]];
    let quiet = some(128, Some(0), 1, 0, 0);
    let idle = Channel {
        device: 0,
        ..network
    };
    assert_eq!(bus(&[&[idle]], none), quiet);
    fn no_driver(memory: &mut Memory) {
        memory.put(0x20_0000 + 48 + 40, 8, 0);
    }
    assert_eq!(data, 0x20_0000 + 88);
    assert_eq!(bus(one, no_driver), quiet);
    assert_eq!(bus(one, |m| m.put(0x21_0100 + 16, 8, 0)), quiet);
    let foreign = bus(one, |m| m.put(0x21_0100 + 8, 8, 0x30_0000));
    assert_eq!(foreign, some(128, None, 1, 0, 0));
    // A flag is 0 or 1, and a list has its links.
    assert_eq!(bus(one, |m| m.put(0x10_0000 + 96 + 17, 1, 7)), None);
    assert_eq!(bus(one, |m| m.put(0x10_0000 + 8 + 8, 8, 0)), None);
}

#[test]
fn only_an_isolated_guest_is_asked() {
    let find = |kind, symbols: &str| {
        let (_dir, mut reader) = guest(symbols);
        reader.cpuid = isolation(kind);
        let bus = |found: Option<Result<Records, _>>| {
            found.map(|found| found.map(|found| found.bus.is_some()))
        };
        let found = bus(Records::find(&reader, "/proc/kallsyms", 1 << 20));
        // `doctor` has read the list before.
        assert_eq!(bus(Records::find_in(&reader, symbols)), found);
        found
    };
    assert_eq!(find(0, SYMBOLS), None);
    for kind in [1, 2, 3] {
        assert_eq!(find(kind, SYMBOLS), Some(Ok(true)));
    }
    let without = |name: &str| {
        let lines = SYMBOLS.lines().filter(|line| !line.contains(name));
        lines.map(|line| format!("{line}\n")).collect::<String>()
    };
    let gone = Some(Err("no readable symbol"));
    assert_eq!(find(1, &without("hv_list_enc")), gone);
    assert_eq!(find(1, &without("cc_mask")), gone);
    assert_eq!(find(1, &without("vmbus_connection")), Some(Ok(false)));
    let hidden = SYMBOLS.replace("ffffffff90000000", "0000000000000000");
    assert_eq!(find(1, &hidden), gone);
    // The same name in another module is something else.
    let other = SYMBOLS.replace("[hv_vmbus]", "[other]");
    assert_eq!(find(1, &other), Some(Ok(false)));
    let (dir, reader) = guest(SYMBOLS);
    let types = format!("{}/sys/kernel/btf/vmlinux", dir.as_str());
    std::fs::write(types, btf("hv_enc_pfn_region")).expect("types");
    let found = Records::find(&reader, "/proc/kallsyms", 1 << 20);
    let why = found.map(|found| found.err());
    assert_eq!(why, Some(Some("its layout in kernel BTF is not usable")));
}

/// A guest whose memory changes after a number of sweeps.
struct Live {
    memory: Memory,
    then: Vec<Memory>,
    /// Pages with the mark that each sweep sees.
    marked: u64,
    plans: Vec<SweepPlan>,
    /// How often the list can still be read.
    looks: usize,
    /// The kernel's count of shared pages.
    counted: Option<u64>,
    /// Pieces that the page tables show as shared.
    tables: Vec<(u64, u64)>,
}

/// Pieces that one walk lists here.
const LISTED: usize = 2;

impl TraversalBackend for Live {
    fn sweep(&mut self, plan: &SweepPlan, _: &mut dyn FnMut() -> bool) -> TraversalOutcome {
        self.plans.push(plan.clone());
        if !self.then.is_empty() {
            self.memory = self.then.remove(0);
        }
        let slots = plan.end_slot - plan.start_slot;
        TraversalOutcome {
            counts: ClassCounts {
                slots_4k: slots,
                marked: self.marked,
                ..ClassCounts::default()
            },
            visited_slots: slots,
            range_slots: slots,
            complete: true,
            mark_shared: plan.at.mark_shared,
            kernel_count: self.counted,
            ..TraversalOutcome::default()
        }
    }
    fn word(&mut self, at: u64) -> Option<u64> {
        if at == LIST {
            self.looks = self.looks.checked_sub(1)?;
        }
        self.memory.word(at)
    }
    fn page_marks(&mut self, _: u64, out: &mut [u64]) -> bool {
        // No flag at all, as on pages that the kernel took for itself.
        out.fill(0);
        true
    }
    fn shared_runs(&mut self) -> Option<SharedRuns> {
        let plan = self.plans.last().filter(|plan| plan.list)?;
        let all = self.tables.iter().map(|(from, pages)| DmRun {
            from: *from.max(&plan.start_slot),
            to: from + pages,
        });
        let mut runs: Vec<_> = all.filter(|run| run.from < run.to).collect();
        let more = runs.len() > LISTED;
        runs.truncate(LISTED);
        Some(SharedRuns { runs, more })
    }
}

impl Live {
    fn new(memory: Memory) -> Self {
        Self {
            memory,
            then: Vec::new(),
            marked: 0,
            plans: Vec::new(),
            looks: usize::MAX,
            counted: None,
            tables: Vec::new(),
        }
    }

    fn close(&mut self) -> TraversalRecord {
        let (_dir, reader) = guest(SYMBOLS);
        let mut control = SweepControl {
            budget: TRAVERSAL_BUDGET,
            stopped: &mut || false,
            kinds: true,
        };
        let clock = &mut ScriptClock::new();
        let handle = "direct-map-close";
        capture_traversal(&reader, self, "hyper-v", handle, clock, &mut control).0
    }
}

fn classes(record: &TraversalRecord) -> Vec<(String, u64)> {
    let all = build_traversal_sample(&record.outcome, "x").counts;
    let own = |(name, _): &(String, u64)| !name.starts_with("direct-");
    all.into_iter().filter(own).collect()
}

/// The recorder's line about a list that it did not use.
const NOT_USED: &str = "direct-map-close: no list of shared pages: \
    it is empty, could not be read or changed each time";

const WHOLE: [(&str, u64); 15] = [
    ("shared-pool-slots", 128),
    ("pool-slots", 128),
    ("vmbus-ring-slots", 130),
    ("vmbus-network-slots", 40),
    ("vmbus-channels", 2),
    ("vmbus-hidden-rings", 0),
    ("vmbus-hidden-buffers", 0),
    ("vmbus-channels-network", 1),
    ("vmbus-hidden-rings-network", 0),
    ("vmbus-hidden-buffers-network", 0),
    ("vmbus-channels-scsi", 1),
    ("vmbus-hidden-rings-scsi", 0),
    ("vmbus-hidden-buffers-scsi", 0),
    ("shared-unmarked-slots", 172),
    ("kernel-shared-slots", 300),
];

#[test]
fn a_guest_without_a_mark_gets_its_total_from_the_list() {
    let mut live = Live::new(memory());
    let record = live.close();
    assert_eq!(record.gap_evidence, Vec::<String>::new());
    let whole = WHOLE.map(|(name, n)| (name.to_string(), n));
    assert_eq!(classes(&record), whole);
    assert_eq!(record.outcome.shared_pages(), Some(300));
    assert_eq!(live.plans.len(), 1, "the kinds need no second sweep");
    assert!(!live.plans[0].at.mark_shared);
}

#[test]
fn a_guest_with_a_mark_is_swept_by_it() {
    let mut memory = memory();
    memory.put(MARK, 8, 1 << 46);
    let mut live = Live::new(memory);
    live.marked = 300;
    let record = live.close();
    let plan = &live.plans[0].at;
    assert!(plan.mark_shared && plan.mask == MARK && plan.count == 0);
    assert_eq!(record.outcome.shared_pages(), Some(300));
    // Two answers are none, but both are stored.
    live.marked = 299;
    let record = live.close();
    assert_eq!(record.outcome.shared_pages(), None);
    assert_eq!(record.outcome.counts.marked, 299);
    assert_eq!(record.outcome.kernel_count, Some(300));
}

#[test]
fn a_list_that_changes_during_the_sweep_is_read_again() {
    let mut more = memory();
    more.opened(&[(0x400, 128)]);
    let mut live = Live::new(memory());
    live.then = vec![more.clone()];
    let record = live.close();
    assert_eq!(live.plans.len(), 2);
    assert_eq!(record.outcome.kernel_count, Some(128));
    let retried = "direct-map-close: sweep retries: 1 (sharing-changed)";
    assert_eq!(record.gap_evidence, [retried]);
    // It never settles.
    live.memory = memory();
    live.then = vec![more.clone(), memory(), more];
    let record = live.close();
    assert!(!record.outcome.complete);
    assert_eq!(record.outcome.gaps[0].reason, "sharing-changed");
    assert_eq!(classes(&record), []);
    // It is gone.
    let mut empty = memory();
    empty.opened(&[]);
    let record = Live::new(empty).close();
    assert!(record.outcome.complete);
    assert_eq!(classes(&record), []);
    assert_eq!(record.gap_evidence, [NOT_USED]);
}

#[test]
fn the_list_of_an_earlier_sweep_is_never_used() {
    // Once before and once after the first sweep, which changes it.
    let mut more = memory();
    more.opened(&[(0x400, 128)]);
    let mut live = Live::new(memory());
    (live.then, live.looks) = (vec![more], 2);
    let record = live.close();
    assert_eq!(live.plans.len(), 2);
    assert!(record.outcome.complete);
    assert_eq!(record.outcome.kernel_count, None);
    assert_eq!(classes(&record), []);
    let retried = "direct-map-close: sweep retries: 1 (sharing-changed)";
    assert_eq!(record.gap_evidence, [NOT_USED, retried]);
}

/// Intel TDX without a paravisor: the list stays empty, the kernel counts.
#[test]
fn an_empty_list_leaves_the_count_of_the_kernel() {
    let mut empty = memory();
    empty.put(LIST, 8, LIST);
    empty.put(LIST + 8, 8, LIST);
    let mut live = Live::new(empty);
    live.counted = Some(66);
    let record = live.close();
    assert_eq!(record.outcome.kernel_count, Some(66));
    assert_eq!(record.gap_evidence[0], NOT_USED);
}

#[test]
fn a_mark_that_cannot_be_read_leaves_no_total() {
    let mut memory = memory();
    memory.0.remove(&MARK);
    let record = Live::new(memory).close();
    assert_eq!(record.outcome.kernel_count, None);
    assert_eq!(record.gap_evidence, [NOT_USED]);
}

/// [`Live`] on a clock that only its reads move: a word takes 1, a sweep 1000.
struct Timed(Live, std::rc::Rc<std::cell::Cell<u64>>);

impl TraversalBackend for Timed {
    fn sweep(&mut self, plan: &SweepPlan, stop: &mut dyn FnMut() -> bool) -> TraversalOutcome {
        let mut out = self.0.sweep(plan, stop);
        // Loading the probe comes before its first read.
        out.start_ns = self.1.get() + 100;
        out.end_ns = out.start_ns + 800;
        self.1.set(self.1.get() + 1000);
        out
    }
    fn word(&mut self, at: u64) -> Option<u64> {
        self.1.set(self.1.get() + 1);
        self.0.word(at)
    }
}

struct SameClock(std::rc::Rc<std::cell::Cell<u64>>);

impl crate::capture::collector::ClockSource for SameClock {
    fn now(&mut self) -> u64 {
        self.0.get()
    }
    fn utc_seconds(&mut self) -> u64 {
        0
    }
    fn sleep_ms(&mut self, _: i64) {}
}

#[test]
fn the_time_of_a_reading_is_that_of_its_last_sweep_and_of_the_list_after_it() {
    let times = |live: Live| {
        let time = std::rc::Rc::new(std::cell::Cell::new(5));
        let mut backend = Timed(live, time.clone());
        let (_dir, reader) = guest(SYMBOLS);
        let mut control = SweepControl {
            budget: TRAVERSAL_BUDGET,
            stopped: &mut || false,
            kinds: false,
        };
        let clock = &mut SameClock(time.clone());
        let record = capture_traversal(&reader, &mut backend, "hyper-v", "x", clock, &mut control);
        let sweeps = backend.0.plans.len() as u64;
        (record.0.outcome, sweeps, time.get())
    };
    // The first reading of the list is outside, the second one inside.
    let (got, sweeps, end) = times(Live::new(memory()));
    assert!(got.complete && got.kernel_count.is_some() && sweeps == 1);
    let words = end - 1005;
    assert!(got.start_ns > 105 && got.start_ns < 105 + words, "{got:?}");
    assert_eq!(got.end_ns, end);
    // Without a list there is only the sweep.
    let mut empty = memory();
    empty.opened(&[]);
    let (got, ..) = times(Live::new(empty));
    assert!(got.complete && got.kernel_count.is_none());
    assert_eq!(got.end_ns - got.start_ns, 800);
    // The sweep that was repeated is not in it.
    let mut more = memory();
    more.opened(&[(0x400, 128)]);
    let mut live = Live::new(memory());
    live.then = vec![more];
    let (got, sweeps, end) = times(live);
    assert!(got.complete && sweeps == 2);
    assert!(got.start_ns > 1105, "{got:?}");
    assert_eq!(got.end_ns, end);
}

/// [`Live`], whose page tables put these shared pages into the pool.
struct MarksInPool(Live, u64);

impl TraversalBackend for MarksInPool {
    fn sweep(&mut self, plan: &SweepPlan, stop: &mut dyn FnMut() -> bool) -> TraversalOutcome {
        let mut out = self.0.sweep(plan, stop);
        out.places.pool = Ok(PoolPages {
            shared: self.1,
            slots: 128,
        });
        out
    }
    fn word(&mut self, at: u64) -> Option<u64> {
        self.0.word(at)
    }
    fn page_marks(&mut self, first: u64, out: &mut [u64]) -> bool {
        self.0.page_marks(first, out)
    }
}

/// 300 shared pages by the list and by the marks: the parts can still differ.
#[test]
fn a_pool_that_the_marks_and_the_list_give_other_pages_is_no_split() {
    for (by_mark, marked, same) in [(128, 300, false), (0, 300, true), (128, 0, true)] {
        let mut memory = memory();
        // Without a mark, as with VBS, the page tables say nothing.
        memory.put(MARK, 8, if marked > 0 { 1 << 46 } else { 0 });
        memory.opened(&[(0x900, 40), (0x2400, 128), (0x800, 130), (0x5000, 2)]);
        let mut live = MarksInPool(Live::new(memory), by_mark);
        live.0.marked = marked;
        let (_dir, reader) = guest(SYMBOLS);
        let mut control = SweepControl {
            budget: TRAVERSAL_BUDGET,
            stopped: &mut || false,
            kinds: true,
        };
        let clock = &mut ScriptClock::new();
        let record = capture_traversal(&reader, &mut live, "hyper-v", "x", clock, &mut control).0;
        assert_eq!(record.outcome.shared_pages(), Some(300));
        let pool = record.outcome.places.pool.map(|pool| pool.shared);
        if same {
            assert_eq!(pool, Ok(0));
            assert!(record.gap_evidence.is_empty(), "{:?}", record.gap_evidence);
        } else {
            assert_eq!(pool, Err("pool-differs"));
            assert_eq!(record.gap_evidence, ["x: no split: pool-differs"]);
        }
    }
}

/// The list of [`memory`] in order: 300 pages in four pieces.
const LISTED_PAGES: [(u64, u64); 4] = [(0x400, 128), (0x800, 130), (0x900, 40), (0x5000, 2)];

#[test]
fn the_list_and_the_marks_are_compared_page_by_page() {
    let against = |tables: &[(u64, u64)], marked: Option<u64>| {
        let mut memory = memory();
        memory.put(MARK, 8, 1 << 46);
        let mut live = Live::new(memory);
        live.tables = tables.to_vec();
        live.marked = marked.unwrap_or(tables.iter().map(|(_, pages)| pages).sum());
        let record = live.close();
        // Those of the marks without the first sweep over all.
        let walks = live.plans.iter().skip(1).filter(|plan| plan.list).count();
        let found = record.outcome.places.against;
        let sizes = found.map(|a| (a.both, a.only_list, a.only_tables));
        (sizes, walks, classes(&record))
    };
    let (same, walks, counts) = against(&LISTED_PAGES, None);
    assert_eq!((same, walks), (Some((300, 0, 0)), 2));
    for row in [
        ("listed-and-marked-slots", 300),
        ("only-listed-slots", 0),
        ("only-marked-slots", 0),
    ] {
        assert!(counts.contains(&(row.0.to_string(), row.1)), "{row:?}");
    }
    // As many pages, and others.
    let moved = [(0x400, 128), (0x800, 130), (0x900, 40), (0x6000, 2)];
    assert_eq!(against(&moved, None).0, Some((298, 2, 2)));
    // One piece of the marks over several of the list, and the reverse.
    let wide = [(0x3ff, 0x600)];
    assert_eq!(against(&wide, None).0, Some((298, 2, 0x600 - 298)));
    let narrow: Vec<_> = (0..9).map(|i| (0x400 + i * 8, 4)).collect();
    assert_eq!(
        against(&narrow, None),
        (Some((36, 264, 0)), 5, against(&narrow, None).2)
    );
    // Another number than the sweep over all found.
    assert_eq!(against(&LISTED_PAGES, Some(299)).0, None);
}

#[test]
fn without_a_mark_there_is_nothing_to_compare() {
    let mut live = Live::new(memory());
    live.tables = LISTED_PAGES.to_vec();
    let record = live.close();
    assert_eq!(record.outcome.places.against, None);
    assert_eq!(live.plans.len(), 1);
    // The list is gone when it is read once more.
    let mut changed = memory();
    changed.put(MARK, 8, 1 << 46);
    let mut live = Live::new(changed);
    (live.tables, live.marked, live.looks) = (LISTED_PAGES.to_vec(), 300, 2);
    let record = live.close();
    assert_eq!(record.outcome.kernel_count, Some(300));
    assert_eq!(record.outcome.places.against, None);
}
