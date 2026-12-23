// SPDX-License-Identifier: GPL-3.0-or-later
use super::*;
use crate::platform::{reader::open_evidence_reader, test_support::TestDir};

const CPUINFO: &str = "processor\t: 0\nvendor_id\t: AuthenticAMD\ncpu family\t: 25\nmodel\t\t: 1\nflags\t\t: fpu hypervisor sev_snp\n";
const MEMINFO: &str = "MemTotal:  3000000 kB\nDirectMap4k:   86412 kB\nDirectMap2M: 3950592 kB\nDirectMap1G:       0 kB\n";
const MODULES: &str = "sev_guest 24576 0 - Live 0x0000000000000000\nena 135168 0 - Live 0xffffffffc0a00000 (OE)\nold 1 0 - Unloading 0x0\n";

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
        guest.put("proc/meminfo", MEMINFO);
        guest.put("proc/modules", MODULES);
        guest.put(
            "proc/cmdline",
            "root=UUID=secret-1 iommu=pt password=hunter2 swiotlb=65536 swiotlb=force -- mem_encrypt=on\n",
        );
        guest.put("proc/sys/kernel/kexec_load_disabled", "1\n");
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
        let facts = read(&open_evidence_reader(self.0.as_str()).unwrap());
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
    // 3.85 GiB in the direct map; the smaller total is not used.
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
    ] {
        guest.put("proc/cmdline", line);
        assert_eq!(guest.option("iommu"), want, "{line}");
    }
    guest.put("proc/sys/kernel/kexec_load_disabled", "text\n");
    assert_eq!(guest.option("kexec_load_disabled"), "unknown");
}

#[test]
fn what_cannot_be_read_stays_empty() {
    let guest = Guest::new();
    guest.put(
        "meta.txt",
        "arch=x86_64\nrelease=7.0.0-test\neuid=1000\ndenied=/proc/cpuinfo,/proc/meminfo,/proc/modules,/proc/cmdline,/sys/bus/pci/devices\n",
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
