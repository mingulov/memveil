// SPDX-License-Identifier: GPL-3.0-or-later
use super::*;
use crate::platform::{reader::open_evidence_reader, test_support::TestDir};

const SYMBOLS: &str = "ffffffff9a01b000 t init_top_pgt\n\
    ffffffff9e000000 d io_tlb_default_mem\n\
    ffffffff9f200000 B __start_bss_decrypted\n\
    ffffffff9f400000 B __end_bss_decrypted\n";

struct Guest(TestDir);

impl Guest {
    fn new(kallsyms: &str) -> Self {
        let guest = Self(TestDir::create("memveil-shared-places").expect("mkdtemp"));
        guest.write("meta.txt", "arch=x86_64\nrelease=7.2.13\neuid=0\n");
        guest.write("proc/kallsyms", kallsyms);
        guest
    }

    fn write(&self, name: &str, data: impl AsRef<[u8]>) {
        let path = format!("{}/{name}", self.0.as_str());
        std::fs::create_dir_all(std::path::Path::new(&path).parent().unwrap()).unwrap();
        std::fs::write(path, data).unwrap();
    }

    fn dma_pool(&self, zone: &str, text: &str) {
        self.write(
            &format!("sys/kernel/debug/dma_pools/pool_size_{zone}"),
            text,
        );
    }

    fn reader(&self) -> EvidenceReader {
        open_evidence_reader(self.0.as_str()).expect("reader opens")
    }

    fn fixed(&self) -> FixedPlaces {
        let path = format!("{}/proc/kallsyms", self.0.as_str());
        let list = std::fs::read_to_string(path).unwrap();
        let mut symbols = PlaceSymbols::default();
        let _ = list.lines().any(|line| symbols.see(line.as_bytes()));
        fixed_places(&self.reader(), &symbols)
    }
}

/// The section of [`SYMBOLS`], in pages of the image's mapping.
const IMAGE: (u64, u64) = (0x1f200, 0x1f400);

#[test]
fn the_image_section_needs_both_of_its_symbols() {
    assert_eq!(Guest::new(SYMBOLS).fixed().image, Some(IMAGE));
    for (from, to) in [
        ("B __start_bss_decrypted\n", "B other\n"),
        ("ffffffff9f200000", "0000000000000000"),
        ("ffffffff9f400000", "0000000000000000"),
        // Out of order, empty, not whole pages, or below the image.
        ("ffffffff9f400000", "ffffffff9f100000"),
        ("ffffffff9f400000", "ffffffff9f200000"),
        ("ffffffff9f400000", "ffffffff9f400800"),
        ("ffffffff9f200000", "ffff88809f200000"),
    ] {
        let guest = Guest::new(&SYMBOLS.replace(from, to));
        assert_eq!(guest.fixed().image, None, "{from} {to}");
    }
    // A module's symbol is not the kernel's.
    let module = SYMBOLS.replace("__start_bss_decrypted\n", "__start_bss_decrypted\t[mod]\n");
    assert_eq!(Guest::new(&module).fixed().image, None);
    // Neither is one that was not read.
    let nothing = FixedPlaces {
        pool: Err(NO_POOL_SYMBOL),
        image: None,
    };
    assert_eq!(Guest::new("").fixed(), nothing);
}

#[test]
fn the_pool_is_found_only_with_symbol_and_layout() {
    let guest = Guest::new(SYMBOLS);
    // No BTF, no pool; the image does not need it.
    assert_eq!(guest.fixed().pool, Err(NO_POOL_LAYOUT));
    assert_eq!(guest.fixed().image, Some(IMAGE));
    guest.write(
        "sys/kernel/btf/vmlinux",
        crate::bpf::offsets::tests::listed_pool_image(),
    );
    let at = 0xffff_ffff_9e00_0000;
    let want = PoolAddresses {
        start: at + 8,
        end: at + 16,
        slabs: at + 32,
        list: at + 144,
        node: at + 72,
    };
    assert!(guest.fixed().pool == Ok(want));
    for (from, to) in [
        ("ffffffff9e000000", "0000000000000000"),
        ("io_tlb_default_mem", "io_tlb_other_mem"),
    ] {
        guest.write("proc/kallsyms", SYMBOLS.replace(from, to));
        assert_eq!(guest.fixed().pool, Err(NO_POOL_SYMBOL), "{from}");
    }
}

#[test]
fn dma_pools_are_counted_only_all_together() {
    let guest = Guest::new(SYMBOLS);
    guest.dma_pool("dma", "524288\n");
    guest.dma_pool("dma32", "524288\n");
    assert_eq!(dma_pool_slots(&guest.reader()), None, "one is missing");
    guest.dma_pool("kernel", "524288\n");
    assert_eq!(dma_pool_slots(&guest.reader()), Some(384));
    guest.dma_pool("kernel", "0\n");
    assert_eq!(dma_pool_slots(&guest.reader()), Some(256));
    for bad in [
        "",
        "\n",
        "-1\n",
        "4095\n",
        "0x1000\n",
        "18446744073709551616\n",
    ] {
        guest.dma_pool("kernel", bad);
        assert_eq!(dma_pool_slots(&guest.reader()), None, "{bad:?}");
    }
}

#[test]
fn only_measured_places_become_classes() {
    assert!(SharedPlaces::default().classes().is_empty());
    let all = SharedPlaces {
        pool: Ok(PoolPages {
            shared: 32_768,
            slots: 65_536,
        }),
        dma_pool_slots: Some(384),
        image_slots: Some(5),
        bus: Some(BusMemory {
            ring_pages: 344,
            hidden_data: Some(0),
            ..BusMemory::default()
        }),
        against: None,
        kinds: Ok([1, 0, 0, 0, 0, 0, 9, 0, 2]),
    };
    let named = |classes: Vec<(String, u64)>| {
        classes
            .iter()
            .map(|(name, n)| format!("{name}={n}"))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        named(all.classes()),
        [
            "shared-pool-slots=32768",
            "pool-slots=65536",
            "dma-pool-slots=384",
            "image-shared-slots=5",
            "vmbus-ring-slots=344",
            "vmbus-channels=0",
            "vmbus-hidden-rings=0",
            "vmbus-hidden-buffers=0",
            "shared-free-slots=1",
            "shared-unmarked-slots=9",
            "shared-unread-slots=2"
        ]
    );
    let no_pool = SharedPlaces {
        pool: Err(MORE_THAN_ONE_POOL),
        bus: None,
        kinds: Err(KINDS_NOT_RECORDED),
        ..all
    };
    assert_eq!(
        named(no_pool.classes()),
        ["dma-pool-slots=384", "image-shared-slots=5"]
    );
}
