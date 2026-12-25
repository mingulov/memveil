// SPDX-License-Identifier: GPL-3.0-or-later
use super::*;
use crate::platform::evidence::detect_environment;
use crate::platform::{reader::open_evidence_reader, test_support::TestDir};

const CPUINFO: &str = "processor\t: 0\nvendor_id\t: AuthenticAMD\ncpu family\t: 25\nmodel\t\t: 1\nflags\t\t: fpu hypervisor sev_snp\n";
/// 3999 + 780000 + 200000 pages are 3.75 GiB; `Device` is not RAM.
const ZONEINFO: &str = "Node 0, zone      DMA\n  per-node stats\n      nr_inactive_anon 0\n  pages free     3840\n        spanned  4095\n        present  3999\n        managed  3840\n        protection: (0, 2939, 3843)\n      nr_free_pages 3840\n  pagesets\n    cpu: 0\n              count:    0\nNode 0, zone    DMA32\n        present  780000\nNode 1, zone   Normal\n        present  200000\nNode 1, zone  Movable\n        present  0\nNode 1, zone   Device\n        present  9000000\n";
const MODULES: &str = "sev_guest 24576 0 - Live 0x0000000000000000\nena 135168 0 - Live 0xffffffffc0a00000 (OE)\nold 1 0 - Unloading 0x0\n";
/// As the kernel prints them; `E` in the brackets is enabled.
const CONSOLES: &str = "ttyS0                -W- (EC   p a)    4:64\nhvc0                 -W- (E    p  )  229:0\ntty0                 -WU (E    p  )    4:7\nttyS1                -W- (C    p  )    4:65\n";

struct Guest(TestDir);

impl Guest {
    fn new() -> Self {
        let guest = Self(TestDir::create("memveil-guest-facts").unwrap());
        guest.put("meta.txt", "arch=x86_64\nrelease=7.0.0-test\neuid=1000\n");
        // KVM: "KVMK", "VMKV", "M".
        guest.put(
            "cpuid.txt",
            "40000000=40000001,4b4d564b,564b4d56,0000004d\n",
        );
        guest.put("proc/cpuinfo", CPUINFO);
        guest.put("proc/zoneinfo", ZONEINFO);
        guest.put("proc/modules", MODULES);
        guest.put(
            "proc/cmdline",
            "root=UUID=secret-1 iommu=pt password=hunter2 swiotlb=65536 swiotlb=force -- mem_encrypt=on\n",
        );
        guest.put("proc/sys/kernel/kexec_load_disabled", "1\n");
        guest.put("proc/consoles", CONSOLES);
        guest.put("sys/kernel/kexec_crash_loaded", "1\n");
        guest.put("sys/bus/pci/devices/0000:00:01.0/class", "0x020000\n");
        guest.put("sys/bus/pci/devices/0000:00:02.0/class", "0x020000\n");
        guest.put("sys/bus/virtio/devices/virtio0/device", "0x0002\n");
        guest.put("sys/bus/virtio/devices/virtio1/device", "0x0029\n");
        guest
    }

    fn put(&self, path: &str, text: &str) {
        let path = self.0.path().join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    fn read(&self) -> GuestFacts {
        let facts = {
            let reader = open_evidence_reader(self.0.as_str()).unwrap();
            read(&reader, &detect_environment(&reader).guest)
        };
        facts.validate().expect("only allowed values");
        facts
    }

    fn option(&self, name: &str) -> String {
        let options = self.read().options;
        options.into_iter().find(|(k, _)| k == name).unwrap().1
    }
}

#[test]
fn facts_come_from_their_files_and_nothing_else_is_kept() {
    let facts = Guest::new().read();
    assert_eq!(facts.cpu_family, "AuthenticAMD-25");
    assert_eq!(facts.hypervisor, "kvm");
    assert_eq!(facts.ram_class_gib, 4);
    assert_eq!(facts.modules, ["ena", "sev_guest"]);
    assert_eq!(
        facts.device_types,
        ["pci-network-0200", "virtio-block", "virtio-type-41"]
    );
    let options: Vec<_> = facts.options.iter().map(|(_, v)| v.as_str()).collect();
    // The word after `--` belongs to the first process.
    assert_eq!(options, ["65536,force", "not-set", "pt", "1"]);
    let all = format!("{facts:?}");
    for text in ["secret", "hunter2", "root", "ffff", "0000:00"] {
        assert!(!all.contains(text), "{text}");
    }
}

#[test]
fn a_guest_with_only_hyperv_devices_has_a_list() {
    let guest = Guest(TestDir::create("memveil-guest-facts").unwrap());
    guest.put("meta.txt", "arch=x86_64\nrelease=7.0.0-test\neuid=1000\n");
    let bus = "sys/bus/vmbus/devices";
    for (name, class) in [
        (
            "1ebb7283-4da6-45e0-9fb9-8edc038785c9",
            "635161f83edfc546913ff2d2f965ed0e",
        ),
        (
            "2ebb7283-4da6-45e0-9fb9-8edc038785c9",
            "d96361baa104294db60572e2ffb1dc7f",
        ),
        (
            "3ebb7283-4da6-45e0-9fb9-8edc038785c9",
            "00000000000000000000000000000001",
        ),
    ] {
        guest.put(
            &format!("{bus}/{name}/modalias"),
            &format!("vmbus:{class}\n"),
        );
    }
    let list = ["vmbus-network", "vmbus-other", "vmbus-scsi"];
    assert_eq!(guest.read().device_types, list);
    guest.put(&format!("{bus}/4ebb7283/modalias"), "text\n");
    assert!(guest.read().device_types.is_empty());
}

#[test]
fn option_text_that_is_not_documented_becomes_unknown() {
    let guest = Guest::new();
    for (line, want) in [
        ("iommu=my-secret", "unknown"),
        ("iommu=pt,my-secret", "unknown"),
        ("iommu=", "unknown"),
        ("iommu", "not-set"),
        ("note=\"a iommu=pt b\"", "not-set"),
        ("note=\"a b\" iommu=soft", "soft"),
        ("amd_iommu=off", "not-set"),
        ("iommu=pt iommu-x=soft", "pt"),
    ] {
        guest.put("proc/cmdline", line);
        assert_eq!(guest.option("iommu"), want, "{line}");
    }
    guest.put("proc/sys/kernel/kexec_load_disabled", "text\n");
    assert_eq!(guest.option("kexec_load_disabled"), "unknown");
}

#[test]
fn only_consoles_in_use_that_a_host_serves_are_kept() {
    let guest = Guest::new();
    let list = |text: &str| {
        guest.put("proc/consoles", text);
        guest.read().consoles
    };
    let names = |names: &[&str]| Some(names.iter().map(|n| n.to_string()).collect());
    assert_eq!(list(CONSOLES), names(&["hvc0", "ttyS0"]));
    assert_eq!(list("tty0 -WU (EC p  ) 4:1\n"), names(&[]));
    assert_eq!(list(""), names(&[]));
    // Its name only, never where it sends.
    assert_eq!(list("netcon_ext0 -W- (E  p  )\n"), names(&["netcon_ext0"]));
    let away = guest.0.path().join("proc/consoles");
    std::fs::remove_file(away).unwrap();
    assert_eq!(guest.read().consoles, None);
}

#[test]
fn a_crash_dump_is_armed_only_when_the_kernel_says_so() {
    let guest = Guest::new();
    let state = |text: &str| {
        guest.put("sys/kernel/kexec_crash_loaded", text);
        guest.read().crash_dump
    };
    assert_eq!(state("1\n"), ARMED);
    assert_eq!(state("0\n"), NOT_ARMED);
    assert_eq!(state("x\n"), "");
    // The kernel cannot do it.
    let away = guest.0.path().join("sys/kernel/kexec_crash_loaded");
    std::fs::remove_file(away).unwrap();
    assert_eq!(guest.read().crash_dump, NOT_ARMED);
}

#[test]
fn an_option_is_found_with_either_dash() {
    let guest = Guest::new();
    guest.put("proc/cmdline", "mem-encrypt=on mem_encrypt=off\n");
    assert_eq!(guest.option("mem_encrypt"), "on,off");
}

#[test]
fn only_ram_counts_for_its_size() {
    let guest = Guest::new();
    let size = |text: &str| {
        guest.put("proc/zoneinfo", text);
        guest.read().ram_class_gib
    };
    assert_eq!(size(ZONEINFO), 4);
    assert_eq!(size(&ZONEINFO.replace("9000000", "0")), 4);
    assert_eq!(size(&ZONEINFO.replace("200000", "270000")), 5);
    let exact = "Node 0, zone Normal\n present 262144\n";
    assert_eq!(size(exact), 1);
    // A list that is not understood in full gives no size.
    for (from, to) in [
        ("262144", "x"),
        ("262144", "-1"),
        ("262144", "0"),
        (
            "262144",
            "18446744073709551615\nNode 1, zone DMA\n present 1",
        ),
        ("262144", "1\n present 1"),
        (" present 262144\n", ""),
        ("Normal", "Other"),
        ("Node 0, zone Normal\n", ""),
    ] {
        let text = exact.replace(from, to);
        assert_ne!(text, exact);
        assert_eq!(size(&text), 0, "{text}");
    }
}

#[test]
fn only_known_cpu_vendors_are_kept() {
    let guest = Guest::new();
    for (vendor, want) in [
        ("GenuineIntel", "GenuineIntel-25"),
        ("HygonGenuine", "HygonGenuine-25"),
        ("SomebodyElse", ""),
        ("", ""),
    ] {
        guest.put("proc/cpuinfo", &CPUINFO.replace("AuthenticAMD", vendor));
        assert_eq!(guest.read().cpu_family, want);
    }
    guest.put("proc/cpuinfo", &CPUINFO.replace(": 25", ": 4000000000"));
    assert_eq!(guest.read().cpu_family, "");
}

#[test]
fn what_cannot_be_read_stays_empty() {
    let guest = Guest::new();
    guest.put(
        "meta.txt",
        "arch=x86_64\nrelease=7.0.0-test\neuid=1000\ndenied=/proc/cpuinfo,/proc/zoneinfo,/proc/modules,/proc/cmdline,/proc/consoles,/sys/kernel/kexec_crash_loaded,/sys/bus/pci/devices\n",
    );
    assert_eq!(guest.read(), GuestFacts::default());
    // One device that does not say what it is.
    let guest = Guest::new();
    guest.put("sys/bus/virtio/devices/virtio1/device", "?\n");
    assert!(guest.read().device_types.is_empty());
    // A kernel that cannot load another one.
    let guest = Guest::new();
    let path = guest.0.path().join("proc/sys/kernel/kexec_load_disabled");
    std::fs::remove_file(path).unwrap();
    assert_eq!(guest.option("kexec_load_disabled"), "not-present");
}

#[test]
fn hypervisor_is_named_only_by_its_signature() {
    let guest = Guest::new();
    guest.put(
        "cpuid.txt",
        "40000000=4000000c,7263694d,666f736f,76482074\n",
    );
    assert_eq!(guest.read().hypervisor, "hyper-v");
    guest.put(
        "cpuid.txt",
        "40000000=00000001,00000002,00000003,00000004\n",
    );
    assert_eq!(guest.read().hypervisor, "");
    guest.put("proc/cpuinfo", &CPUINFO.replace(" hypervisor", ""));
    assert_eq!(guest.read().hypervisor, "none");
}

#[test]
fn a_module_name_that_is_not_plain_is_not_kept() {
    let guest = Guest::new();
    guest.put("proc/modules", "bad+name 1 0 - Live 0x0\n");
    assert_eq!(guest.read().modules, ["unknown"]);
    guest.put("proc/modules", "short line\n");
    assert!(guest.read().modules.is_empty());
}

#[test]
fn the_vmpl_is_named_only_on_a_guest_that_is_surely_snp() {
    const LEVEL: &str = "sys/devices/system/cpu/sev/vmpl";
    let guest = Guest::new();
    guest.put("dev/sev-guest", "");
    // The CPU flags name the type, and no file the level.
    assert_eq!(guest.read().vmpl, None);
    for (text, level) in [
        ("0\n", Some(0)),
        ("2\n", Some(2)),
        ("4\n", None),
        ("", None),
    ] {
        guest.put(LEVEL, text);
        assert_eq!(guest.read().vmpl, level, "{text:?}");
    }
    guest.put(LEVEL, "0\n");
    guest.put("dev/tdx_guest", "");
    assert_eq!(guest.read().vmpl, None, "two guest types");
    let plain = Guest::new();
    plain.put(LEVEL, "0\n");
    assert_eq!(plain.read().vmpl, None, "no guest device");
}
