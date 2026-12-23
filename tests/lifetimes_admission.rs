// SPDX-License-Identifier: GPL-3.0-or-later
//! Object-lifetimes admission pins through the record entry point.
//!
//! Controlled fixture evidence roots (never the live host):
//! a passing SNP runtime with a failing live binding refuses
//! case (i) before startup, with zero loader calls and zero
//! output.

use memveil::capture::lifetimes::{
    LIFETIMES_PROFILE_NOT_ADMITTED, LIFETIMES_RUNTIME_TECHNOLOGY_NOT_BOUND, lifetimes_preflight,
};
use memveil::capture::live::LiveWriter;
use memveil::capture::run::{
    HOOKLESS_CAPS, RecordOptions, SHARED_CAPS, ScanDecision, decide_record, run_collector_with,
};
use memveil::cli::doctor::{DoctorOptions, DoctorReport2, assess_doctor};
use memveil::platform::evidence::{KernelInfo, detect_environment};
use memveil::platform::hash::sha256_hex;
use memveil::platform::narrow::{read_live_bid, read_live_bytes, read_live_config};
use memveil::platform::profiles::{load_profiles, parse_profile_bytes, verify_live_receipt};
use memveil::platform::reader::open_evidence_reader;
use memveil::platform::runtime::embedded_object;

fn repo_root() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn copy_tree(src: &std::path::Path, dest: &std::path::Path) {
    for entry in std::fs::read_dir(src).expect("read fixture dir") {
        let entry = entry.expect("fixture entry");
        let target = dest.join(entry.file_name());
        if entry.file_type().expect("file type").is_dir() {
            std::fs::create_dir_all(&target).expect("fixture subdir");
            copy_tree(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), &target).expect("fixture file");
        }
    }
}

/// Fixture root with a passing SNP runtime and a failing
/// lifetimes binding: the proven scan layout (kernel gate
/// passes, fixture BTF carries no set_memory_* functions)
/// plus release, SNP cpu flags, and the SEV guest node.
/// Minimal synthetic BTF: both `set_memory_*` frozen
/// signatures plus `task_struct`, with the
/// `start_boottime` member at the given bit offset or
/// absent. Enough for the live signature leg to clear
/// while the layout leg pivots on the member knob.
fn fixture_btf_member(offset_bits: Option<i64>) -> Vec<u8> {
    fn u16(v: u16, out: &mut Vec<u8>) {
        out.extend_from_slice(&v.to_le_bytes());
    }
    fn u32(v: u32, out: &mut Vec<u8>) {
        out.extend_from_slice(&v.to_le_bytes());
    }
    // String section: NUL-prefixed, health-checked.
    let strings: &[&str] = &[
        "int",
        "unsigned long",
        "unsigned long long",
        "addr",
        "numpages",
        "set_memory_encrypted",
        "set_memory_decrypted",
        "task_struct",
        "start_boottime",
    ];
    let mut str_offs = Vec::new();
    let mut strtab = vec![0u8];
    for word in strings {
        str_offs.push(strtab.len() as u32);
        strtab.extend_from_slice(word.as_bytes());
        strtab.push(0);
    }
    // Type section: two wrapper FUNCs over one shared
    // prototype, plus the task struct with or without the
    // birth member.
    let mut types = Vec::new();
    // 1: INT int.
    u32(str_offs[0], &mut types);
    u32(0x0100_0000, &mut types);
    u32(4, &mut types);
    u32(0x0100_0020, &mut types);
    // 2: INT unsigned long.
    u32(str_offs[1], &mut types);
    u32(0x0100_0000, &mut types);
    u32(8, &mut types);
    u32(0x40, &mut types);
    // 3: INT unsigned long long.
    u32(str_offs[2], &mut types);
    u32(0x0100_0000, &mut types);
    u32(8, &mut types);
    u32(0x40, &mut types);
    // 4: PROTO int (unsigned long, int).
    u32(0, &mut types);
    u32(0x0d00_0002, &mut types);
    u32(1, &mut types);
    u32(str_offs[3], &mut types);
    u32(2, &mut types);
    u32(str_offs[4], &mut types);
    u32(1, &mut types);
    // 5: FUNC set_memory_encrypted.
    u32(str_offs[5], &mut types);
    u32(0x0c00_0000, &mut types);
    u32(4, &mut types);
    // 6: FUNC set_memory_decrypted.
    u32(str_offs[6], &mut types);
    u32(0x0c00_0000, &mut types);
    u32(4, &mut types);
    // 7: STRUCT task_struct.
    u32(str_offs[7], &mut types);
    u32(
        if offset_bits.is_some() {
            0x0400_0001
        } else {
            0x0400_0000
        },
        &mut types,
    );
    u32(512, &mut types);
    if let Some(bits) = offset_bits {
        u32(str_offs[8], &mut types);
        u32(3, &mut types);
        u32(bits as u32, &mut types);
    }
    let mut out = Vec::new();
    u16(0xeb9f, &mut out);
    out.push(1);
    out.push(0);
    u32(24, &mut out);
    u32(0, &mut out);
    u32(types.len() as u32, &mut out);
    u32(types.len() as u32, &mut out);
    u32(strtab.len() as u32, &mut out);
    out.extend_from_slice(&types);
    out.extend_from_slice(&strtab);
    out
}

/// SNP guest root whose BTF carries good wrapper
/// signatures (the lifetimes live leg clears) plus a
/// bound swiotlb tracepoint site (the implied attempt leg
/// clears), so a mixed selection reaches the legacy leg
/// under test.
fn packaged_routing_root(tag: &str) -> std::path::PathBuf {
    let root = snp_good_binding_root(tag, false);
    let site = root.join("sys/kernel/tracing/events/swiotlb/swiotlb_bounced");
    std::fs::create_dir_all(&site).expect("tracepoint site dir");
    let model = repo_root().join(
        "tests/fixtures/capabilities/kernel-38-73/sys/kernel/tracing/events/swiotlb/swiotlb_bounced",
    );
    std::fs::copy(model.join("id"), site.join("id")).expect("tracepoint id copies");
    std::fs::copy(model.join("format"), site.join("format")).expect("tracepoint format copies");
    // No symbol table: the BTF verdict on the swiotlb hooks stands alone.
    std::fs::remove_file(root.join("proc/kallsyms")).expect("kallsyms removes");
    root
}

/// SNP guest root whose BTF carries good wrapper
/// signatures (the live signature leg clears) with the
/// `start_boottime` member present or not.
fn snp_good_binding_root(tag: &str, start_boottime: bool) -> std::path::PathBuf {
    let bits = if start_boottime { Some(3200) } else { None };
    snp_btf_root(tag, fixture_btf_member(bits))
}

/// Full synthetic BTF for lifecycle/copy binding: the
/// wrapper signatures, `task_struct.start_boottime`, all
/// eight packaged lifecycle/copy hook prototypes with
/// exact frozen signatures, and every packaged layout
/// member (device, dma parameters, pool, slot, direction
/// enumerators). Enough for the live signature and layout
/// legs to clear.
fn fixture_btf_full() -> Vec<u8> {
    fn u16(v: u16, out: &mut Vec<u8>) {
        out.extend_from_slice(&v.to_le_bytes());
    }
    fn u32(v: u32, out: &mut Vec<u8>) {
        out.extend_from_slice(&v.to_le_bytes());
    }
    let strings: &[&str] = &[
        "int",
        "unsigned int",
        "unsigned long",
        "unsigned long long",
        "unsigned char",
        "phys_addr_t",
        "size_t",
        "dma_addr_t",
        "device",
        "dma_io_tlb_mem",
        "dma_parms",
        "device_dma_parameters",
        "min_align_mask",
        "io_tlb_mem",
        "cc_shared",
        "io_tlb_pool",
        "start",
        "end",
        "nslabs",
        "slots",
        "io_tlb_slot",
        "orig_addr",
        "alloc_size",
        "dma_data_direction",
        "DMA_BIDIRECTIONAL",
        "DMA_TO_DEVICE",
        "DMA_FROM_DEVICE",
        "task_struct",
        "start_boottime",
        "addr",
        "numpages",
        "dev",
        "mapping_size",
        "alloc_align_mask",
        "dir",
        "attrs",
        "paddr",
        "size",
        "tlb_addr",
        "pool",
        "mem",
        "set_memory_encrypted",
        "set_memory_decrypted",
        "swiotlb_tbl_map_single",
        "swiotlb_map",
        "__swiotlb_tbl_unmap_single",
        "swiotlb_release_slots",
        "__swiotlb_sync_single_for_device",
        "__swiotlb_sync_single_for_cpu",
        "swiotlb_bounce",
    ];
    let mut str_offs = Vec::new();
    let mut strtab = vec![0u8];
    for word in strings {
        str_offs.push(strtab.len() as u32);
        strtab.extend_from_slice(word.as_bytes());
        strtab.push(0);
    }
    let mut types = Vec::new();
    // 1: INT int.
    u32(str_offs[0], &mut types);
    u32(0x0100_0000, &mut types);
    u32(4, &mut types);
    u32(0x0100_0020, &mut types);
    // 2: INT unsigned int.
    u32(str_offs[1], &mut types);
    u32(0x0100_0000, &mut types);
    u32(4, &mut types);
    u32(0x20, &mut types);
    // 3: INT unsigned long.
    u32(str_offs[2], &mut types);
    u32(0x0100_0000, &mut types);
    u32(8, &mut types);
    u32(0x40, &mut types);
    // 4: INT unsigned long long.
    u32(str_offs[3], &mut types);
    u32(0x0100_0000, &mut types);
    u32(8, &mut types);
    u32(0x40, &mut types);
    // 5: INT unsigned char.
    u32(str_offs[4], &mut types);
    u32(0x0100_0000, &mut types);
    u32(1, &mut types);
    u32(0x08, &mut types);
    // 6: TYPEDEF phys_addr_t.
    u32(str_offs[5], &mut types);
    u32(0x0800_0000, &mut types);
    u32(4, &mut types);
    // 7: TYPEDEF size_t.
    u32(str_offs[6], &mut types);
    u32(0x0800_0000, &mut types);
    u32(4, &mut types);
    // 8: TYPEDEF dma_addr_t.
    u32(str_offs[7], &mut types);
    u32(0x0800_0000, &mut types);
    u32(4, &mut types);
    // 9: STRUCT device.
    u32(str_offs[8], &mut types);
    u32(0x0400_0002, &mut types);
    u32(16, &mut types);
    u32(str_offs[9], &mut types);
    u32(10, &mut types);
    u32(0, &mut types);
    u32(str_offs[10], &mut types);
    u32(10, &mut types);
    u32(64, &mut types);
    // 10: PTR (device member target).
    u32(0, &mut types);
    u32(0x0200_0000, &mut types);
    u32(1, &mut types);
    // 11: STRUCT device_dma_parameters.
    u32(str_offs[11], &mut types);
    u32(0x0400_0001, &mut types);
    u32(4, &mut types);
    u32(str_offs[12], &mut types);
    u32(2, &mut types);
    u32(0, &mut types);
    // 12: STRUCT io_tlb_mem.
    u32(str_offs[13], &mut types);
    u32(0x0400_0001, &mut types);
    u32(1, &mut types);
    u32(str_offs[14], &mut types);
    u32(5, &mut types);
    u32(0, &mut types);
    // 13: STRUCT io_tlb_pool.
    u32(str_offs[15], &mut types);
    u32(0x0400_0004, &mut types);
    u32(32, &mut types);
    u32(str_offs[16], &mut types);
    u32(4, &mut types);
    u32(0, &mut types);
    u32(str_offs[17], &mut types);
    u32(4, &mut types);
    u32(64, &mut types);
    u32(str_offs[18], &mut types);
    u32(4, &mut types);
    u32(128, &mut types);
    u32(str_offs[19], &mut types);
    u32(14, &mut types);
    u32(192, &mut types);
    // 14: PTR (pool member target).
    u32(0, &mut types);
    u32(0x0200_0000, &mut types);
    u32(1, &mut types);
    // 15: STRUCT io_tlb_slot.
    u32(str_offs[20], &mut types);
    u32(0x0400_0002, &mut types);
    u32(16, &mut types);
    u32(str_offs[21], &mut types);
    u32(4, &mut types);
    u32(0, &mut types);
    u32(str_offs[22], &mut types);
    u32(4, &mut types);
    u32(64, &mut types);
    // 16: ENUM dma_data_direction.
    u32(str_offs[23], &mut types);
    u32(0x0600_0003, &mut types);
    u32(4, &mut types);
    u32(str_offs[24], &mut types);
    u32(0, &mut types);
    u32(str_offs[25], &mut types);
    u32(1, &mut types);
    u32(str_offs[26], &mut types);
    u32(2, &mut types);
    // 17: STRUCT task_struct.
    u32(str_offs[27], &mut types);
    u32(0x0400_0001, &mut types);
    u32(512, &mut types);
    u32(str_offs[28], &mut types);
    u32(4, &mut types);
    u32(3200, &mut types);
    // 18: PTR to struct device.
    u32(0, &mut types);
    u32(0x0200_0000, &mut types);
    u32(9, &mut types);
    // 19: PTR to struct io_tlb_pool.
    u32(0, &mut types);
    u32(0x0200_0000, &mut types);
    u32(13, &mut types);
    // 20: PROTO int (unsigned long, int).
    u32(0, &mut types);
    u32(0x0d00_0002, &mut types);
    u32(1, &mut types);
    u32(str_offs[29], &mut types);
    u32(3, &mut types);
    u32(str_offs[30], &mut types);
    u32(1, &mut types);
    // 21: FUNC set_memory_encrypted.
    u32(str_offs[41], &mut types);
    u32(0x0c00_0000, &mut types);
    u32(20, &mut types);
    // 22: FUNC set_memory_decrypted.
    u32(str_offs[42], &mut types);
    u32(0x0c00_0000, &mut types);
    u32(20, &mut types);
    // 23: PROTO swiotlb_tbl_map_single.
    u32(0, &mut types);
    u32(0x0d00_0006, &mut types);
    u32(6, &mut types);
    u32(str_offs[31], &mut types);
    u32(18, &mut types);
    u32(str_offs[21], &mut types);
    u32(6, &mut types);
    u32(str_offs[32], &mut types);
    u32(7, &mut types);
    u32(str_offs[33], &mut types);
    u32(2, &mut types);
    u32(str_offs[34], &mut types);
    u32(16, &mut types);
    u32(str_offs[35], &mut types);
    u32(3, &mut types);
    // 24: FUNC swiotlb_tbl_map_single.
    u32(str_offs[43], &mut types);
    u32(0x0c00_0000, &mut types);
    u32(23, &mut types);
    // 25: PROTO swiotlb_map.
    u32(0, &mut types);
    u32(0x0d00_0005, &mut types);
    u32(8, &mut types);
    u32(str_offs[31], &mut types);
    u32(18, &mut types);
    u32(str_offs[36], &mut types);
    u32(6, &mut types);
    u32(str_offs[37], &mut types);
    u32(7, &mut types);
    u32(str_offs[34], &mut types);
    u32(16, &mut types);
    u32(str_offs[35], &mut types);
    u32(3, &mut types);
    // 26: FUNC swiotlb_map.
    u32(str_offs[44], &mut types);
    u32(0x0c00_0000, &mut types);
    u32(25, &mut types);
    // 27: PROTO __swiotlb_tbl_unmap_single.
    u32(0, &mut types);
    u32(0x0d00_0006, &mut types);
    u32(0, &mut types);
    u32(str_offs[31], &mut types);
    u32(18, &mut types);
    u32(str_offs[38], &mut types);
    u32(6, &mut types);
    u32(str_offs[32], &mut types);
    u32(7, &mut types);
    u32(str_offs[34], &mut types);
    u32(16, &mut types);
    u32(str_offs[35], &mut types);
    u32(3, &mut types);
    u32(str_offs[39], &mut types);
    u32(19, &mut types);
    // 28: FUNC __swiotlb_tbl_unmap_single.
    u32(str_offs[45], &mut types);
    u32(0x0c00_0000, &mut types);
    u32(27, &mut types);
    // 29: PROTO swiotlb_release_slots.
    u32(0, &mut types);
    u32(0x0d00_0003, &mut types);
    u32(0, &mut types);
    u32(str_offs[31], &mut types);
    u32(18, &mut types);
    u32(str_offs[38], &mut types);
    u32(6, &mut types);
    u32(str_offs[39], &mut types);
    u32(19, &mut types);
    // 30: FUNC swiotlb_release_slots.
    u32(str_offs[46], &mut types);
    u32(0x0c00_0000, &mut types);
    u32(29, &mut types);
    // 31: PROTO swiotlb sync pair.
    u32(0, &mut types);
    u32(0x0d00_0005, &mut types);
    u32(0, &mut types);
    u32(str_offs[31], &mut types);
    u32(18, &mut types);
    u32(str_offs[38], &mut types);
    u32(6, &mut types);
    u32(str_offs[37], &mut types);
    u32(7, &mut types);
    u32(str_offs[34], &mut types);
    u32(16, &mut types);
    u32(str_offs[39], &mut types);
    u32(19, &mut types);
    // 32: FUNC __swiotlb_sync_single_for_device.
    u32(str_offs[47], &mut types);
    u32(0x0c00_0000, &mut types);
    u32(31, &mut types);
    // 33: FUNC __swiotlb_sync_single_for_cpu.
    u32(str_offs[48], &mut types);
    u32(0x0c00_0000, &mut types);
    u32(31, &mut types);
    // 34: PROTO swiotlb_bounce.
    u32(0, &mut types);
    u32(0x0d00_0005, &mut types);
    u32(0, &mut types);
    u32(str_offs[31], &mut types);
    u32(18, &mut types);
    u32(str_offs[38], &mut types);
    u32(6, &mut types);
    u32(str_offs[37], &mut types);
    u32(7, &mut types);
    u32(str_offs[34], &mut types);
    u32(16, &mut types);
    u32(str_offs[40], &mut types);
    u32(19, &mut types);
    // 35: FUNC swiotlb_bounce.
    u32(str_offs[49], &mut types);
    u32(0x0c00_0000, &mut types);
    u32(34, &mut types);
    let mut out = Vec::new();
    u16(0xeb9f, &mut out);
    out.push(1);
    out.push(0);
    u32(24, &mut out);
    u32(0, &mut out);
    u32(types.len() as u32, &mut out);
    u32(types.len() as u32, &mut out);
    u32(strtab.len() as u32, &mut out);
    out.extend_from_slice(&types);
    out.extend_from_slice(&strtab);
    out
}

/// SNP guest root with caller-supplied BTF bytes plus the
/// wrapper filter list and an enabled ftrace flag.
fn snp_btf_root(tag: &str, btf: Vec<u8>) -> std::path::PathBuf {
    let root = snp_failing_binding_root(tag);
    std::fs::write(root.join("sys/kernel/btf/vmlinux"), btf).expect("fixture BTF writes");
    let tracing = root.join("sys/kernel/tracing");
    std::fs::create_dir_all(&tracing).expect("tracefs dir");

    std::fs::create_dir_all(root.join("proc")).expect("proc dir");

    std::fs::write(
        root.join("proc/kallsyms"),
        "ffffffff81000000 T set_memory_decrypted\nffffffff81001000 T set_memory_encrypted\n",
    )
    .expect("kallsyms");
    std::fs::write(
        tracing.join("available_filter_functions"),
        "set_memory_encrypted\nset_memory_decrypted\n",
    )
    .expect("filter functions write");
    let sys = root.join("proc/sys/kernel");
    std::fs::create_dir_all(&sys).expect("sys dir");
    std::fs::write(sys.join("ftrace_enabled"), "1").expect("ftrace flag writes");
    root
}

fn snp_failing_binding_root(tag: &str) -> std::path::PathBuf {
    let root = std::env::temp_dir().join(format!("memveil-ltadm-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("scratch");
    let guest = root.join("guest");
    std::fs::create_dir_all(&guest).expect("guest dir");
    copy_tree(&repo_root().join("tests/fixtures/scan/ok"), &guest);
    std::fs::create_dir_all(guest.join("proc/sys/kernel")).expect("proc fixture");
    std::fs::write(guest.join("proc/sys/kernel/osrelease"), "7.0.0-test\n").expect("release");
    std::fs::write(
        guest.join("proc/cpuinfo"),
        "processor\t: 0\nflags\t\t: fpu vme hypervisor sev sev_snp\n",
    )
    .expect("cpuinfo");
    std::fs::create_dir_all(guest.join("dev")).expect("dev fixture");
    std::fs::write(guest.join("dev/sev-guest"), []).expect("sev node");
    guest
}

#[test]
fn passing_runtime_failing_binding_refuses_before_startup() {
    // The guest verdict passes SNP while the live
    // BTF binding fails. Admission refuses case (i) before
    // startup: exit 3, the binding code, no output
    // directory, and zero loader calls. Loaders run only
    // inside startup after admission, so an exit-3 refusal
    // proves no loader entry; any loader attempt would fail
    // loudly unprivileged with a different exit.
    let guest = snp_failing_binding_root("binding-fails");
    let reader = open_evidence_reader(guest.to_str().expect("utf-8")).expect("reader opens");
    let env = detect_environment(&reader);
    assert_eq!(env.guest.tech, "snp", "fixture runtime passes");
    assert!(env.guest.conflict.is_empty(), "fixture runtime clean");
    let out = guest.parent().expect("scratch parent").join("cap");
    let doc = repo_root()
        .join("profiles/linux-7.0.14-x86-lifetimes-snp.json")
        .to_str()
        .expect("utf-8")
        .to_string();
    let opts = RecordOptions {
        output: out.to_str().expect("utf-8").to_string(),
        capabilities: "object-lifetimes".to_string(),
        profile: doc,
        has_profile: true,
        ..Default::default()
    };
    let mut writer = LiveWriter::new();
    let result = run_collector_with(
        guest.to_str().expect("utf-8"),
        repo_root().join("profiles").to_str().expect("utf-8"),
        opts,
        &mut writer,
    );
    assert_eq!(result.exit_code, 3, "{}", result.diagnostic);
    assert_eq!(result.code, LIFETIMES_PROFILE_NOT_ADMITTED);
    assert!(
        result.diagnostic.contains("live check failed"),
        "binding leg refuses: {}",
        result.diagnostic
    );
    assert!(!out.exists(), "zero output");
    let _ = std::fs::remove_dir_all(guest.parent().expect("scratch parent"));
}

/// Ordinary guest root whose BTF carries good wrapper
/// signatures with the `start_boottime` member: the live
/// signature leg and the layout preflight both clear, so
/// only the runtime leg stands between admission and
/// startup.
fn ordinary_good_binding_root(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("memveil-ltadm-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let guest = dir.join("guest");
    std::fs::create_dir_all(&guest).expect("guest dir");
    copy_tree(&repo_root().join("tests/fixtures/scan/ok"), &guest);
    std::fs::create_dir_all(guest.join("proc/sys/kernel")).expect("proc fixture");
    std::fs::write(guest.join("proc/sys/kernel/osrelease"), "7.0.0-test\n").expect("release");
    std::fs::write(
        guest.join("proc/cpuinfo"),
        "processor\t: 0\nflags\t\t: fpu vme hypervisor\n",
    )
    .expect("cpuinfo");
    std::fs::write(
        guest.join("sys/kernel/btf/vmlinux"),
        fixture_btf_member(Some(3200)),
    )
    .expect("fixture BTF writes");
    let tracing = guest.join("sys/kernel/tracing");
    std::fs::create_dir_all(&tracing).expect("tracefs dir");

    std::fs::create_dir_all(guest.join("proc")).expect("proc dir");

    std::fs::write(
        guest.join("proc/kallsyms"),
        "ffffffff81000000 T set_memory_decrypted\nffffffff81001000 T set_memory_encrypted\n",
    )
    .expect("kallsyms");
    std::fs::write(
        tracing.join("available_filter_functions"),
        "set_memory_encrypted\nset_memory_decrypted\n",
    )
    .expect("filter functions write");
    std::fs::write(guest.join("proc/sys/kernel/ftrace_enabled"), "1").expect("ftrace flag writes");
    guest
}

/// Scratch profiles directory: the packaged set plus a
/// validated clone of the SNP lifetimes document (same
/// declarations, validated standing, unparseable note so
/// it fails binding).
fn validated_clone_profiles_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("memveil-ltadm-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let profiles = dir.join("profiles");
    std::fs::create_dir_all(&profiles).expect("profiles dir");
    copy_tree(&repo_root().join("profiles"), &profiles);
    let snp = std::fs::read_to_string(profiles.join("linux-7.0.14-x86-lifetimes-snp.json"))
        .expect("packaged SNP doc reads");
    let clone = snp
        .replacen(
            "\"profile_id\": \"linux-7.0.14-x86-lifetimes-snp\"",
            "\"profile_id\": \"linux-7.0.14-x86-lifetimes-validated\"",
            1,
        )
        .replacen(
            "\"status\": \"reference-unvalidated\"",
            "\"status\": \"validated\"",
            1,
        );
    assert!(
        clone.contains("linux-7.0.14-x86-lifetimes-validated"),
        "clone re-identified"
    );
    assert!(
        clone.contains("\"status\": \"validated\""),
        "clone validated"
    );
    std::fs::write(
        profiles.join("linux-7.0.14-x86-lifetimes-validated.json"),
        clone,
    )
    .expect("clone writes");
    let manifest = std::fs::read_to_string(profiles.join("manifest.txt")).expect("manifest reads");
    let sep = if manifest.ends_with('\n') { "" } else { "\n" };
    std::fs::write(
        profiles.join("manifest.txt"),
        format!("{manifest}{sep}linux-7.0.14-x86-lifetimes-validated.json\n"),
    )
    .expect("manifest appends");
    profiles
}

#[test]
fn missing_task_member_refuses_binding_before_loader() {
    // Wrapper signatures clear and the
    // SNP runtime passes, but task_struct lacks
    // start_boottime. The passive layout preflight refuses
    // case (i) before runtime admission and startup: exit
    // 3, the binding code, no output, and zero loader
    // calls. Loaders run only inside startup after
    // admission, so an exit-3 refusal proves no loader
    // entry; any loader attempt would fail loudly
    // unprivileged with a different exit.
    let guest = snp_good_binding_root("missing-member", false);
    let reader = open_evidence_reader(guest.to_str().expect("utf-8")).expect("reader opens");
    let env = detect_environment(&reader);
    assert_eq!(env.guest.tech, "snp", "fixture runtime passes");
    assert!(env.guest.conflict.is_empty(), "fixture runtime clean");
    let out = guest.parent().expect("scratch parent").join("cap");
    let doc = repo_root()
        .join("profiles/linux-7.0.14-x86-lifetimes-snp.json")
        .to_str()
        .expect("utf-8")
        .to_string();
    let opts = RecordOptions {
        output: out.to_str().expect("utf-8").to_string(),
        capabilities: "object-lifetimes".to_string(),
        profile: doc,
        has_profile: true,
        ..Default::default()
    };
    let mut writer = LiveWriter::new();
    let result = run_collector_with(
        guest.to_str().expect("utf-8"),
        repo_root().join("profiles").to_str().expect("utf-8"),
        opts,
        &mut writer,
    );
    assert_eq!(result.exit_code, 3, "{}", result.diagnostic);
    assert_eq!(result.code, LIFETIMES_PROFILE_NOT_ADMITTED);
    assert!(
        result.diagnostic.contains("lifetimes offsets unavailable"),
        "layout leg refuses: {}",
        result.diagnostic
    );
    assert!(!out.exists(), "zero output");
    let _ = std::fs::remove_dir_all(guest.parent().expect("scratch parent"));
}

#[test]
fn unusable_task_member_refuses_binding_before_loader() {
    // A present but unusable `start_boottime` member
    // refuses case (i) before loading, exactly like a
    // missing member: byte offset zero, byte-misaligned,
    // and at the ceiling are all offsets the probe would
    // reject on every firing, so the passive preflight
    // refuses them. Wrapper signatures clear and the SNP
    // runtime passes in every case.
    for (bits, tag) in [(0, "zero"), (8, "misaligned"), (65536 * 8, "ceiling")] {
        let guest = snp_btf_root(&format!("unusable-{tag}"), fixture_btf_member(Some(bits)));
        let reader = open_evidence_reader(guest.to_str().expect("utf-8")).expect("reader opens");
        let env = detect_environment(&reader);
        assert_eq!(env.guest.tech, "snp", "{tag}: fixture runtime passes");
        assert!(
            env.guest.conflict.is_empty(),
            "{tag}: fixture runtime clean"
        );
        let out = guest.parent().expect("scratch parent").join("cap");
        let doc = repo_root()
            .join("profiles/linux-7.0.14-x86-lifetimes-snp.json")
            .to_str()
            .expect("utf-8")
            .to_string();
        let opts = RecordOptions {
            output: out.to_str().expect("utf-8").to_string(),
            capabilities: "object-lifetimes".to_string(),
            profile: doc,
            has_profile: true,
            ..Default::default()
        };
        let mut writer = LiveWriter::new();
        let result = run_collector_with(
            guest.to_str().expect("utf-8"),
            repo_root().join("profiles").to_str().expect("utf-8"),
            opts,
            &mut writer,
        );
        assert_eq!(result.exit_code, 3, "{tag}: {}", result.diagnostic);
        assert_eq!(
            result.code, LIFETIMES_PROFILE_NOT_ADMITTED,
            "{tag}: {}",
            result.diagnostic
        );
        assert!(
            result.diagnostic.contains("lifetimes offsets unavailable"),
            "{tag}: layout leg refuses: {}",
            result.diagnostic
        );
        assert!(!out.exists(), "{tag}: zero output");
        let _ = std::fs::remove_dir_all(guest.parent().expect("scratch parent"));
    }
}

#[test]
fn default_lifetimes_falls_back_to_packaged_snp_after_validated_fails() {
    // A validated document that declares the leg but fails binding
    // does not end a default selection: the packaged SNP document is
    // checked next, and on this ordinary guest it refuses on the guest
    // type, exactly like naming it by id or path.
    let guest = ordinary_good_binding_root("ordinary-guest");
    let profiles = validated_clone_profiles_dir("validated-profiles");
    let reader = open_evidence_reader(guest.to_str().expect("utf-8")).expect("reader opens");
    let env = detect_environment(&reader);
    assert_ne!(env.guest.tech, "snp", "fixture runtime ordinary");
    let out = guest.parent().expect("scratch parent").join("cap");
    let opts = RecordOptions {
        output: out.to_str().expect("utf-8").to_string(),
        capabilities: "object-lifetimes".to_string(),
        ..Default::default()
    };
    let mut writer = LiveWriter::new();
    let result = run_collector_with(
        guest.to_str().expect("utf-8"),
        profiles.to_str().expect("utf-8"),
        opts,
        &mut writer,
    );
    assert_eq!(result.exit_code, 3, "{}", result.diagnostic);
    assert_eq!(
        result.code, LIFETIMES_RUNTIME_TECHNOLOGY_NOT_BOUND,
        "{}",
        result.diagnostic
    );
    assert!(!out.exists(), "zero output");
    for (leg, profile) in [
        ("id", "linux-7.0.14-x86-lifetimes-snp".to_string()),
        (
            "path",
            profiles
                .join("linux-7.0.14-x86-lifetimes-snp.json")
                .to_str()
                .expect("utf-8")
                .to_string(),
        ),
    ] {
        let out = guest
            .parent()
            .expect("scratch parent")
            .join(format!("cap-{leg}"));
        let opts = RecordOptions {
            output: out.to_str().expect("utf-8").to_string(),
            capabilities: "object-lifetimes".to_string(),
            profile,
            has_profile: true,
            ..Default::default()
        };
        let mut writer = LiveWriter::new();
        let result = run_collector_with(
            guest.to_str().expect("utf-8"),
            profiles.to_str().expect("utf-8"),
            opts,
            &mut writer,
        );
        assert_eq!(result.exit_code, 3, "{leg}: {}", result.diagnostic);
        assert_eq!(
            result.code, LIFETIMES_RUNTIME_TECHNOLOGY_NOT_BOUND,
            "{leg}: {}",
            result.diagnostic
        );
        assert!(!out.exists(), "{leg}: zero output");
    }
    let _ = std::fs::remove_dir_all(guest.parent().expect("scratch parent"));
    let _ = std::fs::remove_dir_all(profiles.parent().expect("scratch parent"));
}

#[test]
fn packaged_lifecycle_selection_routes_to_live_verdict() {
    // The packaged SNP document binds
    // mapping-lifecycle, so an explicit mixed selection
    // routes past static selection into live verification
    // (which fails here: the fixture BTF carries no swiotlb
    // hooks). Pre-declaration code refuses statically with
    // the generic code instead.
    let guest = packaged_routing_root("lifecycle-route");
    let out = guest.parent().expect("scratch parent").join("cap");
    let doc = repo_root()
        .join("profiles/linux-7.0.14-x86-lifetimes-snp.json")
        .to_str()
        .expect("utf-8")
        .to_string();
    let opts = RecordOptions {
        output: out.to_str().expect("utf-8").to_string(),
        capabilities: "object-lifetimes,mapping-lifecycle".to_string(),
        profile: doc,
        has_profile: true,
        ..Default::default()
    };
    let mut writer = LiveWriter::new();
    let result = run_collector_with(
        guest.to_str().expect("utf-8"),
        repo_root().join("profiles").to_str().expect("utf-8"),
        opts,
        &mut writer,
    );
    assert_eq!(result.exit_code, 3, "{}", result.diagnostic);
    assert_eq!(result.code, "btf-hook-missing", "{}", result.diagnostic);
    assert!(
        result.diagnostic.contains("live check failed"),
        "live leg judges: {}",
        result.diagnostic
    );
    assert!(!out.exists(), "zero output");
    let _ = std::fs::remove_dir_all(guest.parent().expect("scratch parent"));
}

#[test]
fn packaged_copy_selection_routes_to_live_verdict() {
    // The packaged SNP document binds
    // copy-actual, so an explicit mixed selection routes
    // past static selection into live verification (which
    // fails here: the fixture BTF carries no swiotlb
    // hooks). Pre-declaration code refuses statically with
    // the generic code instead.
    let guest = packaged_routing_root("copy-route");
    let out = guest.parent().expect("scratch parent").join("cap");
    let doc = repo_root()
        .join("profiles/linux-7.0.14-x86-lifetimes-snp.json")
        .to_str()
        .expect("utf-8")
        .to_string();
    let opts = RecordOptions {
        output: out.to_str().expect("utf-8").to_string(),
        capabilities: "object-lifetimes,copy-actual".to_string(),
        profile: doc,
        has_profile: true,
        ..Default::default()
    };
    let mut writer = LiveWriter::new();
    let result = run_collector_with(
        guest.to_str().expect("utf-8"),
        repo_root().join("profiles").to_str().expect("utf-8"),
        opts,
        &mut writer,
    );
    assert_eq!(result.exit_code, 3, "{}", result.diagnostic);
    assert_eq!(result.code, "btf-hook-missing", "{}", result.diagnostic);
    assert!(
        result.diagnostic.contains("live check failed"),
        "live leg judges: {}",
        result.diagnostic
    );
    assert!(!out.exists(), "zero output");
    let _ = std::fs::remove_dir_all(guest.parent().expect("scratch parent"));
}

/// SNP guest root with the full lifecycle/copy BTF, every
/// packaged hook function listed exactly once, an enabled
/// ftrace flag, and a bound swiotlb tracepoint site: the
/// live signature, layout, and tracepoint legs all clear.
fn packaged_binding_root(tag: &str) -> std::path::PathBuf {
    let root = snp_btf_root(tag, fixture_btf_full());
    std::fs::write(
        root.join("sys/kernel/tracing/available_filter_functions"),
        "set_memory_encrypted\nset_memory_decrypted\nswiotlb_tbl_map_single\nswiotlb_map\n__swiotlb_tbl_unmap_single\nswiotlb_release_slots\n__swiotlb_sync_single_for_device\n__swiotlb_sync_single_for_cpu\nswiotlb_bounce\n",
    )
    .expect("filter functions write");
    let site = root.join("sys/kernel/tracing/events/swiotlb/swiotlb_bounced");
    std::fs::create_dir_all(&site).expect("tracepoint site dir");
    let model = repo_root().join(
        "tests/fixtures/capabilities/kernel-38-73/sys/kernel/tracing/events/swiotlb/swiotlb_bounced",
    );
    std::fs::copy(model.join("id"), site.join("id")).expect("tracepoint id copies");
    std::fs::copy(model.join("format"), site.join("format")).expect("tracepoint format copies");
    root
}

/// Run the passive record decision for one packaged
/// mixed selection against the packaged SNP document: no
/// load is possible on this path, so success proves the
/// static declarations plus the live interfaces bind.
fn decide_packaged(guest: &std::path::Path, caps: &str) -> memveil::capture::run::ScanDecision {
    let bytes = std::fs::read(repo_root().join("profiles/linux-7.0.14-x86-lifetimes-snp.json"))
        .expect("packaged doc reads");
    let doc = parse_profile_bytes(&bytes).expect("packaged doc parses");
    let kernel = KernelInfo {
        release: "7.0.0-test".to_string(),
        arch: "x86_64".to_string(),
    };
    let profiles = vec![doc];
    let doc_path = repo_root()
        .join("profiles/linux-7.0.14-x86-lifetimes-snp.json")
        .to_str()
        .expect("utf-8")
        .to_string();
    decide_record(
        guest.to_str().expect("utf-8"),
        &kernel,
        &profiles,
        &doc_path,
        true,
        "",
        "",
        "",
        caps,
        repo_root().join("profiles").to_str().expect("utf-8"),
        "",
    )
}

#[test]
fn packaged_lifecycle_selection_binds_passively() {
    // The packaged lifecycle selection binds through the
    // passive decision: static declarations route and the
    // live signature, layout, and tracepoint legs verify
    // against interfaces the fixture carries, with the
    // lifetimes preflight clearing beside them. Real
    // lifecycle recording stays separately gated.
    let guest = packaged_binding_root("lifecycle-bind");
    let decision = decide_packaged(&guest, "object-lifetimes,mapping-lifecycle");
    assert!(decision.ok, "passive binding binds: {}", decision.refusal);
    assert_eq!(decision.kind, "candidate");
    assert_eq!(
        decision.profile.profile_id,
        "linux-7.0.14-x86-lifetimes-snp"
    );
    assert!(
        decision.reason.contains("hooks match this kernel"),
        "live legs judge: {}",
        decision.reason
    );
    let preflight = lifetimes_preflight(guest.to_str().expect("utf-8"));
    assert!(
        preflight.ok,
        "lifetimes preflight clears: {}",
        preflight.reason
    );
    let _ = std::fs::remove_dir_all(guest.parent().expect("scratch parent"));
}

#[test]
fn packaged_copy_selection_binds_passively() {
    // The packaged copy selection binds through the
    // passive decision: static declarations route and the
    // live signature, layout, and tracepoint legs verify
    // against interfaces the fixture carries, with the
    // lifetimes preflight clearing beside them. Real copy
    // recording stays separately gated.
    let guest = packaged_binding_root("copy-bind");
    let decision = decide_packaged(&guest, "object-lifetimes,copy-actual");
    assert!(decision.ok, "passive binding binds: {}", decision.refusal);
    assert_eq!(decision.kind, "candidate");
    assert_eq!(
        decision.profile.profile_id,
        "linux-7.0.14-x86-lifetimes-snp"
    );
    assert!(
        decision.reason.contains("hooks match this kernel"),
        "live legs judge: {}",
        decision.reason
    );
    let preflight = lifetimes_preflight(guest.to_str().expect("utf-8"));
    assert!(
        preflight.ok,
        "lifetimes preflight clears: {}",
        preflight.reason
    );
    let _ = std::fs::remove_dir_all(guest.parent().expect("scratch parent"));
}

/// Decide one selection with the shipped profiles, as `record` does.
fn decide_shipped(guest: &std::path::Path, caps: &str, profile: &str) -> ScanDecision {
    let profiles_dir = repo_root().join("profiles");
    let profiles_dir = profiles_dir.to_str().expect("utf-8");
    let kernel = KernelInfo {
        release: "7.0.0-test".to_string(),
        arch: "x86_64".to_string(),
    };
    decide_record(
        guest.to_str().expect("utf-8"),
        &kernel,
        &load_profiles(profiles_dir).expect("shipped profiles load"),
        profile,
        !profile.is_empty(),
        "",
        "",
        "",
        caps,
        profiles_dir,
        "",
    )
}

/// Doctor options for one selection with the shipped profiles.
fn shipped_doctor(guest: &std::path::Path, caps: &str, profile: &str) -> DoctorOptions {
    DoctorOptions {
        root: guest.to_str().expect("utf-8").to_string(),
        profiles_dir: repo_root()
            .join("profiles")
            .to_str()
            .expect("utf-8")
            .to_string(),
        profiles_note: String::new(),
        as_json: false,
        capabilities: caps.to_string(),
        object: String::new(),
        lc_object: String::new(),
        cp_object: String::new(),
        bridge: String::new(),
        has_bridge: false,
        profile: profile.to_string(),
        has_profile: !profile.is_empty(),
        journal_object: String::new(),
        journal_callers: false,
        host_object: String::new(),
        host_profile: String::new(),
        has_host_profile: false,
        load_check: false,
    }
}

const SNP_PROFILE: &str = "linux-7.0.14-x86-lifetimes-snp";

#[test]
fn snp_lifetimes_profile_admits_census() {
    // One recording carries all four: with no profile named and with
    // the SNP profile named, that profile is the one selected.
    let guest = packaged_binding_root("shared-caps");
    for profile in ["", SNP_PROFILE] {
        let decision = decide_shipped(&guest, SHARED_CAPS, profile);
        assert!(decision.ok, "{profile:?}: {}", decision.refusal);
        assert_eq!(decision.kind, "candidate");
        assert_eq!(decision.profile.profile_id, SNP_PROFILE);
        for cap in SHARED_CAPS.split(',') {
            assert!(
                decision.selected_caps.split(',').any(|got| got == cap),
                "{cap}: {}",
                decision.selected_caps
            );
        }
    }
    let _ = std::fs::remove_dir_all(guest.parent().expect("scratch parent"));
}

/// Ordinary guest whose kernel files match the `scan-valid` bindings.
fn bound_guest_root(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("memveil-ltadm-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let guest = dir.join("guest");
    std::fs::create_dir_all(&guest).expect("guest dir");
    copy_tree(&repo_root().join("tests/fixtures/scan/ok"), &guest);
    std::fs::write(
        guest.join("proc/cpuinfo"),
        "processor\t: 0\nflags\t\t: fpu vme hypervisor\n",
    )
    .expect("cpuinfo");
    guest
}

/// Doctor's verdict, profile and rows say what record decided.
fn assert_agrees(record: &ScanDecision, doctor: &DoctorReport2, leg: &str) {
    if !record.ok {
        assert_eq!(doctor.verdict, "unavailable", "{leg}");
        assert_eq!(
            doctor.summary,
            format!("unavailable: {}", record.refusal),
            "{leg}"
        );
        return;
    }
    assert_eq!(
        doctor.verdict, "ready-load-unchecked",
        "{leg}: {}",
        doctor.summary
    );
    assert_eq!(doctor.profile_id, record.profile.profile_id, "{leg}");
    for row in &doctor.caps {
        assert_eq!(
            row.status, "available-load-unchecked",
            "{leg} {}: {}",
            row.id, row.reason
        );
        assert_eq!(row.reason, record.reason, "{leg} {}", row.id);
        if row.id == "census" {
            let want = format!(
                "admitted under profile {} ({})",
                record.profile.profile_id, record.kind
            );
            assert!(row.evidence.contains(&want), "{leg}: {:?}", row.evidence);
        }
    }
}

#[test]
fn doctor_and_record_agree_on_hookless_selections() {
    // Doctor's whole-set verdict and record's decision admit the same
    // selections, and doctor's rows name record's profile.
    let guest = packaged_binding_root("doctor-agrees");
    let mut selections = vec![
        SHARED_CAPS.to_string(),
        "object-lifetimes,dma-paths".to_string(),
        "census,dma-paths,object-lifetimes".to_string(),
    ];
    selections.extend(HOOKLESS_CAPS.iter().map(|cap| cap.to_string()));
    selections.extend(
        HOOKLESS_CAPS
            .iter()
            .map(|cap| format!("{cap},object-lifetimes")),
    );
    for caps in &selections {
        for profile in ["", SNP_PROFILE] {
            let record = decide_shipped(&guest, caps, profile);
            let doctor = assess_doctor(&shipped_doctor(&guest, caps, profile));
            assert_agrees(&record, &doctor, &format!("{caps} under {profile:?}"));
        }
    }
    // A profile with exact bindings, silent on the three: beside a
    // bound channel they take its grade, alone nothing is bound.
    let bound = bound_guest_root("doctor-agrees-bound");
    let root = bound.to_str().expect("utf-8");
    let dir = repo_root().join("tests/fixtures/scan/profiles");
    let dir = dir.to_str().expect("utf-8");
    let object = repo_root().join("tests/fixtures/elf/ok.o");
    let object = object.to_str().expect("utf-8");
    let kernel = KernelInfo {
        release: "7.0.0-test".to_string(),
        arch: "x86_64".to_string(),
    };
    let profiles = load_profiles(dir).expect("scan profiles load");
    let mut selections = vec![("attempt-trace".to_string(), "validated")];
    for cap in HOOKLESS_CAPS {
        selections.push((cap.to_string(), "partial"));
        selections.push((format!("attempt-trace,{cap}"), "validated"));
    }
    selections.push((HOOKLESS_CAPS.join(","), "partial"));
    for (caps, kind) in &selections {
        for profile in ["", "scan-valid"] {
            let record = decide_record(
                root,
                &kernel,
                &profiles,
                profile,
                !profile.is_empty(),
                object,
                "",
                "",
                caps,
                dir,
                "",
            );
            let leg = format!("{caps} under {profile:?}");
            assert!(record.ok, "{leg}: {}", record.refusal);
            assert_eq!(record.kind, *kind, "{leg}: {}", record.reason);
            let mut opts = shipped_doctor(&bound, caps, profile);
            opts.profiles_dir = dir.to_string();
            opts.object = object.to_string();
            assert_agrees(&record, &assess_doctor(&opts), &leg);
        }
    }
    let _ = std::fs::remove_dir_all(bound.parent().expect("scratch parent"));
    let _ = std::fs::remove_dir_all(guest.parent().expect("scratch parent"));
}

#[test]
fn refusal_on_snp_never_names_a_tdx_profile() {
    // A default selection no profile covers names what is missing for
    // this guest, not the last profile that was tried.
    let guest = packaged_binding_root("refusal-names");
    for (caps, want) in [
        (
            "object-lifetimes,dma-paths",
            "capability object-lifetimes unsupported: no usable profile for this guest declares it \
             together with dma-paths",
        ),
        (
            "census,object-lifetimes,shared-buffers",
            "capability object-lifetimes unsupported: no usable profile for this guest declares it \
             together with shared-buffers",
        ),
        (
            "dma-paths,shared-buffers",
            "capability dma-paths unsupported: no usable profile for this guest declares it \
             together with shared-buffers",
        ),
    ] {
        let out = guest.parent().expect("scratch parent").join("cap");
        let opts = RecordOptions {
            output: out.to_str().expect("utf-8").to_string(),
            capabilities: caps.to_string(),
            ..Default::default()
        };
        let result = run_collector_with(
            guest.to_str().expect("utf-8"),
            repo_root().join("profiles").to_str().expect("utf-8"),
            opts,
            &mut LiveWriter::new(),
        );
        assert_eq!(result.exit_code, 3, "{caps}: {}", result.diagnostic);
        assert_eq!(result.diagnostic, want, "{caps}");
        assert!(!out.exists(), "{caps}: zero output");
    }
    let _ = std::fs::remove_dir_all(guest.parent().expect("scratch parent"));
}

#[test]
fn refusal_on_an_unknown_platform_names_no_platform() {
    // The guest node is denied, as for a user who is not root: the
    // refusal claims nothing about this guest and names no profile.
    let guest = packaged_binding_root("refusal-unknown");
    let meta = guest.join("meta.txt");
    let text = std::fs::read_to_string(&meta).expect("meta reads");
    std::fs::write(&meta, format!("{text}denied=/dev/sev-guest\n")).expect("meta writes");
    let reader = open_evidence_reader(guest.to_str().expect("utf-8")).expect("reader opens");
    assert_eq!(detect_environment(&reader).guest.tech, "unknown");
    let decision = decide_shipped(&guest, "object-lifetimes,dma-paths", "");
    assert!(!decision.ok);
    assert_eq!(
        decision.refusal,
        "capability dma-paths unsupported: no usable profile declares it together with \
         object-lifetimes"
    );
    let _ = std::fs::remove_dir_all(guest.parent().expect("scratch parent"));
}

#[test]
fn refusal_names_no_other_platform_when_a_profile_says_unsupported() {
    // A TDX profile that marks a capability unsupported is still the
    // wrong profile to name on an SNP guest.
    let guest = packaged_binding_root("refusal-declared");
    let raw = std::fs::read(repo_root().join("profiles/linux-7.0.14-x86-lifetimes-tdx.json"))
        .expect("TDX doc reads");
    let mut doc = parse_profile_bytes(&raw).expect("TDX doc parses");
    for cap in &mut doc.caps {
        if cap.id == "copy-actual" {
            cap.status = "unsupported".to_string();
        }
    }
    let decision = decide_record(
        guest.to_str().expect("utf-8"),
        &KernelInfo {
            release: "7.0.0-test".to_string(),
            arch: "x86_64".to_string(),
        },
        &[doc],
        "",
        false,
        "",
        "",
        "",
        "copy-actual",
        repo_root().join("profiles").to_str().expect("utf-8"),
        "",
    );
    assert!(!decision.ok);
    assert_eq!(
        decision.refusal,
        "capability copy-actual unsupported: no usable profile for this guest declares it"
    );
    let _ = std::fs::remove_dir_all(guest.parent().expect("scratch parent"));
}

#[test]
fn doctor_row_stays_unsupported_when_no_profile_declares_it() {
    // The row's status does not depend on which wording refused it.
    let guest = packaged_binding_root("doctor-unsupported");
    let dir = guest.parent().expect("scratch parent").join("profiles");
    std::fs::create_dir_all(&dir).expect("profiles dir");
    let name = "linux-7.0.14-x86-lifetimes-snp.json";
    std::fs::copy(repo_root().join("profiles").join(name), dir.join(name)).expect("doc copies");
    std::fs::write(dir.join("manifest.txt"), format!("{name}\n")).expect("manifest writes");
    let mut opts = shipped_doctor(&guest, "dma-paths", "");
    opts.profiles_dir = dir.to_str().expect("utf-8").to_string();
    let report = assess_doctor(&opts);
    assert_eq!(report.verdict, "unavailable");
    assert_eq!(report.caps[0].status, "unsupported");
    assert_eq!(report.caps[0].reason_code, "unsupported");
    assert_eq!(
        report.caps[0].reason,
        "capability dma-paths unsupported: no usable profile for this guest declares it"
    );
    let _ = std::fs::remove_dir_all(guest.parent().expect("scratch parent"));
}

#[test]
fn census_joins_the_dma_and_buffers_selections() {
    // Selection passes with no profile named: what refuses on this
    // fixture is the live check, as for the hooked capability alone.
    let guest = packaged_binding_root("hooked-mixes");
    for hooked in ["dma-paths", "shared-buffers"] {
        let alone = decide_shipped(&guest, hooked, "");
        let mixed = decide_shipped(&guest, &format!("census,{hooked}"), "");
        assert!(
            alone.refusal.starts_with("live check failed: "),
            "{hooked}: {}",
            alone.refusal
        );
        assert_eq!(mixed.refusal, alone.refusal, "{hooked}");
        assert_eq!(mixed.refusal_code, alone.refusal_code, "{hooked}");
    }
    let _ = std::fs::remove_dir_all(guest.parent().expect("scratch parent"));
}

/// One shipped profile, parsed.
fn shipped_doc(name: &str) -> memveil::platform::profiles::Profile {
    let raw = std::fs::read(repo_root().join("profiles").join(name)).expect("doc reads");
    parse_profile_bytes(&raw).expect("doc parses")
}

#[test]
fn a_profile_that_fits_the_guest_goes_before_one_that_does_not() {
    // The TDX profile is listed first and its hooks exist here too: on an
    // SNP guest the SNP profile is taken, by the scan and by the fallback.
    let guest = packaged_binding_root("fits-first");
    let kernel = KernelInfo {
        release: "7.0.0-test".to_string(),
        arch: "x86_64".to_string(),
    };
    let decide = |docs: &[memveil::platform::profiles::Profile], caps: &str| {
        let decision = decide_record(
            guest.to_str().expect("utf-8"),
            &kernel,
            docs,
            "",
            false,
            "",
            "",
            "",
            caps,
            repo_root().join("profiles").to_str().expect("utf-8"),
            "",
        );
        assert!(decision.ok, "{caps}: {}", decision.refusal);
        decision
    };
    let mut docs = [
        shipped_doc("linux-7.0.14-x86-lifetimes-tdx.json"),
        shipped_doc("linux-7.0.14-x86-lifetimes-snp.json"),
    ];
    let scanned = decide(&docs, "copy-actual");
    assert_eq!(scanned.kind, "candidate", "{}", scanned.reason);
    assert_eq!(scanned.profile.profile_id, SNP_PROFILE);
    // A usable note takes both off the live checks: only the fallback is left.
    let noted = std::fs::read(repo_root().join("tests/fixtures/scan/profiles/valid-lc.json"))
        .expect("noted doc reads");
    let noted = parse_profile_bytes(&noted).expect("noted doc parses");
    for doc in &mut docs {
        doc.identity.source.has_note = true;
        doc.identity.source.note = noted.identity.source.note.clone();
    }
    let fallback = decide(&docs, "attempt-trace");
    assert_eq!(fallback.kind, "partial", "{}", fallback.reason);
    assert_eq!(fallback.profile.profile_id, SNP_PROFILE);
    let _ = std::fs::remove_dir_all(guest.parent().expect("scratch parent"));
}

#[test]
fn a_validated_profile_that_fails_to_bind_lends_nothing() {
    // The validated TDX document declares the leg but cannot bind. The
    // packaged SNP document is taken, so its platform is the one required.
    let guest = packaged_binding_root("validated-fails");
    let dir = guest.parent().expect("scratch parent").join("profiles");
    std::fs::create_dir_all(&dir).expect("profiles dir");
    let (snp, tdx) = (
        "linux-7.0.14-x86-lifetimes-snp.json",
        "linux-7.0.14-x86-lifetimes-tdx.json",
    );
    std::fs::copy(repo_root().join("profiles").join(snp), dir.join(snp)).expect("doc copies");
    let text = std::fs::read_to_string(repo_root().join("profiles").join(tdx)).expect("doc reads");
    let validated = text.replacen("\"reference-unvalidated\"", "\"validated\"", 1);
    assert_ne!(validated, text);
    std::fs::write(dir.join(tdx), validated).expect("doc writes");
    std::fs::write(dir.join("manifest.txt"), format!("{tdx}\n{snp}\n")).expect("manifest writes");
    let mut opts = shipped_doctor(&guest, "object-lifetimes", "");
    opts.profiles_dir = dir.to_str().expect("utf-8").to_string();
    let report = assess_doctor(&opts);
    let row = &report.caps[0];
    assert_eq!(row.status, "available-load-unchecked", "{}", row.reason);
    assert!(row.reason.contains(SNP_PROFILE), "{}", row.reason);
    assert_eq!(report.verdict, "ready-load-unchecked", "{}", report.summary);
    assert_eq!(report.profile_id, SNP_PROFILE);
    let _ = std::fs::remove_dir_all(guest.parent().expect("scratch parent"));
}

#[test]
fn a_refusal_gives_the_reason_of_the_profile_for_this_guest() {
    // Neither can record copies here: the SNP profile for lack of a usable
    // binding, the TDX profile for lack of the hook. The first one counts.
    let guest = packaged_routing_root("own-verdict");
    let mut snp = shipped_doc("linux-7.0.14-x86-lifetimes-snp.json");
    snp.status = "validated".to_string();
    let docs = [snp, shipped_doc("linux-7.0.14-x86-lifetimes-tdx.json")];
    let decision = decide_record(
        guest.to_str().expect("utf-8"),
        &KernelInfo {
            release: "7.0.0-test".to_string(),
            arch: "x86_64".to_string(),
        },
        &docs,
        "",
        false,
        "",
        "",
        "",
        "copy-actual",
        repo_root().join("profiles").to_str().expect("utf-8"),
        "",
    );
    assert!(!decision.ok);
    assert!(
        decision.refusal.starts_with("binding failed: "),
        "{}",
        decision.refusal
    );
    let _ = std::fs::remove_dir_all(guest.parent().expect("scratch parent"));
}

/// Write the receipt file that `qualify` of an earlier version left for `id`.
fn leave_receipt(profiles: &std::path::Path, id: &str, root: &str, release: &str) {
    let live = |path: &str| read_live_bytes(root, path, "file", 1 << 24).value;
    let config = read_live_config(root, release);
    let object = |kind| sha256_hex(embedded_object(kind).expect("embedded object"));
    let caps: Vec<String> = SELECTIONS
        .iter()
        .flat_map(|caps| caps.split(','))
        .filter(|cap| *cap != "all")
        .map(|cap| format!(r#""{cap}": {{"status": "qualified", "detail": "smoke"}}"#))
        .collect();
    let text = format!(
        r#"{{"schema_version": "0.1.0", "kind": "memveil-qualification-receipt",
"profile_id": "{id}", "grade": "local-auto", "created_ns": "1",
"kernel": {{"arch": "x86_64", "release": "{release}"}},
"bindings": {{"config": "sha256:{}", "config_src": "{}", "btf": "sha256:{}",
"format": "sha256:{}", "image": "sha256:{}", "image_bid": "{}"}},
"capabilities": {{{}}},
"artifacts": {{"memveil": "0.6.0", "bridge": "sha256:{RECEIPT_BRIDGE}",
"objects": {{"attempt": "sha256:{}", "lifecycle": "sha256:{}", "copy": "sha256:{}"}}}},
"workload": {{"kind": "smoke", "duration_s": "3", "traffic_required": false, "note": "n"}}}}
"#,
        config.value.value,
        config.src,
        live("/sys/kernel/btf/vmlinux"),
        live("/sys/kernel/tracing/events/swiotlb/swiotlb_bounced/format"),
        live(&format!("/boot/vmlinuz-{release}")),
        read_live_bid(root).value,
        caps.join(", "),
        object("attempt"),
        object("lifecycle"),
        object("copy"),
    );
    let dir = profiles.join("receipts");
    std::fs::create_dir_all(&dir).expect("receipts dir");
    std::fs::write(dir.join(format!("{id}.json")), text).expect("receipt writes");
}

const RECEIPT_BRIDGE: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

/// Every capability set a recording can ask for by default.
const SELECTIONS: [&str; 11] = [
    "attempt-trace",
    "mapping-lifecycle",
    "copy-actual",
    "all",
    "census",
    "mapping-inventory",
    "exposure-context",
    "object-lifetimes",
    SHARED_CAPS,
    "dma-paths",
    "shared-buffers",
];

/// The decision for one set, as `grade reason` or `refused code: reason`.
fn selection(root: &str, profiles_dir: &std::path::Path, caps: &str) -> String {
    let dir = profiles_dir.to_str().expect("utf-8");
    let env = detect_environment(&open_evidence_reader(root).expect("root opens"));
    let profiles = load_profiles(dir).expect("profiles load");
    let decision = decide_record(
        root,
        &env.kernel,
        &profiles,
        "",
        false,
        "",
        "",
        "",
        caps,
        dir,
        RECEIPT_BRIDGE,
    );
    if !decision.ok {
        return format!("refused {}: {}", decision.refusal_code, decision.refusal);
    }
    // The reason starts with the grade and names the profile.
    let head = format!("{} {}", decision.kind, decision.profile.profile_id);
    assert!(decision.reason.starts_with(&head), "{}", decision.reason);
    decision.reason
}

#[test]
fn selection_is_the_same_with_and_without_receipts() {
    const MATCH: &str =
        "candidate linux-x86_64-7.0-reference: hooks match this kernel (profile unvalidated)";
    const SNP: &str =
        "candidate linux-7.0.14-x86-lifetimes-snp: hooks match this kernel (profile unvalidated)";
    const IDLE: &str = "candidate linux-x86_64-7.0-reference: nothing attaches, no hook checked (profile unvalidated)";
    const LAYOUT: &str = "refused layout-missing: live check failed: layout: dma_data_direction.DMA_BIDIRECTIONAL absent from kernel BTF";
    const WRAPPER: &str = "refused lifetimes_profile_not_admitted: live check failed: fentry:set_memory_decrypted: function set_memory_decrypted not found";
    const FORMAT: &str = "refused profile: layout: missing field common_type";
    const NO_BTF: &str =
        "refused lifetimes_profile_not_admitted: live check failed: bad BTF header";
    let guest = packaged_binding_root("receipts");
    let fixture = |name: &str| {
        let path = repo_root().join("tests/fixtures").join(name);
        path.to_str().expect("utf-8").to_string()
    };
    // In the order of SELECTIONS.
    let kernels = [
        (
            guest.to_str().expect("utf-8").to_string(),
            [
                MATCH,
                MATCH,
                MATCH,
                MATCH,
                IDLE,
                IDLE,
                IDLE,
                SNP,
                SNP,
                "refused dma_profile_not_admitted: live check failed: fentry:vring_create_virtqueue: function vring_create_virtqueue absent from this kernel",
                "refused btf-hook-absent: live check failed: fexit:dma_heap_ioctl: function dma_heap_ioctl absent from this kernel",
            ],
        ),
        (
            fixture("gate/base"),
            [
                MATCH,
                LAYOUT,
                LAYOUT,
                LAYOUT,
                IDLE,
                IDLE,
                IDLE,
                WRAPPER,
                WRAPPER,
                "refused dma_profile_not_admitted: live check failed: fentry:vring_create_virtqueue: function vring_create_virtqueue not found",
                "refused btf-hook-missing: live check failed: fexit:dma_heap_ioctl: function dma_heap_ioctl not found",
            ],
        ),
        (
            fixture("capabilities/kernel-6.8"),
            [
                FORMAT,
                FORMAT,
                FORMAT,
                FORMAT,
                IDLE,
                IDLE,
                IDLE,
                NO_BTF,
                NO_BTF,
                "refused dma_profile_not_admitted: live check failed: bad BTF header",
                "refused btf-malformed: live check failed: bad BTF header",
            ],
        ),
    ];
    let shipped = repo_root().join("profiles");
    let scratch = guest.parent().expect("scratch parent");
    for (n, (root, want)) in kernels.iter().enumerate() {
        let left = scratch.join(format!("left-{n}"));
        std::fs::create_dir_all(&left).expect("profiles dir");
        copy_tree(&shipped, &left);
        let env = detect_environment(&open_evidence_reader(root).expect("root opens"));
        for doc in load_profiles(shipped.to_str().expect("utf-8")).expect("profiles load") {
            leave_receipt(&left, &doc.profile_id, root, &env.kernel.release);
            // The first kernel has every bound file, so its receipts verify.
            let raw = std::fs::read(left.join(format!("receipts/{}.json", doc.profile_id)))
                .expect("receipt reads");
            let verdict = verify_live_receipt(
                &raw,
                &doc,
                &env.kernel,
                RECEIPT_BRIDGE,
                root,
                &sha256_hex(embedded_object("attempt").expect("embedded")),
                "",
                "",
            );
            assert!(
                n > 0 || verdict.ok,
                "{}: {}",
                doc.profile_id,
                verdict.message
            );
        }
        for (caps, want) in SELECTIONS.iter().zip(want) {
            assert_eq!(selection(root, &shipped, caps), *want, "{root} {caps}");
            assert_eq!(
                selection(root, &left, caps),
                *want,
                "{root} {caps}, receipts"
            );
        }
    }
    // A listed profile whose note pins one kernel image is never checked
    // live, so the sets that a receipt once unlocked have no profile.
    let bound = bound_guest_root("receipts-bound");
    let root = bound.to_str().expect("utf-8");
    let noted = scratch.join("noted");
    std::fs::create_dir_all(&noted).expect("profiles dir");
    std::fs::copy(fixture("scan/profiles/ref-lc.json"), noted.join("p.json")).expect("doc copies");
    std::fs::write(noted.join("manifest.txt"), "p.json\n").expect("manifest writes");
    const NONE: &str = "refused profile: no profile satisfies requested capabilities";
    for (caps, want) in [
        ("attempt-trace", "partial scan-ref-lc: no validated profile"),
        ("mapping-lifecycle", NONE),
        ("copy-actual", NONE),
        ("all", NONE),
    ] {
        assert_eq!(selection(root, &noted, caps), want, "{caps}");
    }
    let _ = std::fs::remove_dir_all(bound.parent().expect("scratch parent"));
    let _ = std::fs::remove_dir_all(scratch);
}
