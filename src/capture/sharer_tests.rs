// SPDX-License-Identifier: GPL-3.0-or-later
use super::*;
use crate::bpf::attach::AttachKind;
use crate::capture::lifetime_resolver::{LT_DIR_RESTORE, LT_DIR_SHARE};
use crate::capture::lifetimes::FixtureLifetimes;
use memveil_ebpf_common::{
    MV_LT_STACK_FAILED, MV_LT_STACK_KEY, MV_LT_STACK_NONE, MV_LT_STACK_UNKEPT,
};

/// Function, module and reason of these frames.
fn named(frames: &[&str]) -> (String, Option<String>, String) {
    let frames: Vec<String> = frames.iter().map(|f| f.to_string()).collect();
    let sharer = name_sharer(&frames);
    sharer.validate().expect("can be stored");
    assert_eq!(sharer.module_loaded_at_end, None);
    (sharer.function, sharer.module, sharer.reason)
}

fn is(function: &str, module: Option<&str>, reason: &str) -> (String, Option<String>, String) {
    (function.into(), module.map(str::to_string), reason.into())
}

#[test]
fn raw_address_text_becomes_unknown() {
    let want = is("unknown", None, "symbol-not-found");
    assert_eq!(named(&["0xffffffff81234567"]), want);
    // The caller is not known, so nothing behind it can be named.
    let frames = ["0xffffffff81234567", "snp_guest_ioctl [sev_guest]"];
    assert_eq!(named(&frames), want);
    // A frame whose text could not be made.
    assert_eq!(named(&["", "vfs_ioctl"]), want);
    // Bare digits, as of a symbol that is an address.
    assert_eq!(
        named(&["ffffffff81234567"]),
        is("unknown", None, "name-not-plain")
    );
    assert_eq!(named(&["deadbeefcafe"]).0, "unknown");
}

#[test]
fn unread_frame_before_the_module_hides_the_module() {
    assert_eq!(
        named(&["snp_msg_alloc", "0xffffffffc0001234", "probe [sev_guest]"]),
        is("snp_msg_alloc", None, "symbol-not-found")
    );
    // Behind the first module nothing matters.
    assert_eq!(
        named(&["snp_msg_alloc", "probe [sev_guest]", "0xffffffffc0001234"]),
        is("snp_msg_alloc", Some("sev_guest"), "named")
    );
}

#[test]
fn offset_text_becomes_unknown() {
    let want = is("unknown", None, "name-not-plain");
    for text in [
        "foo+0x10/0x20",
        "foo+0x10/0x20 [bar]",
        "foo+0x10",
        "foo bar",
        "foo [bar",
        "foo [bar] [baz]",
        "foo [ba/r]",
        "foo []",
        "1foo",
        ".foo",
        "foo\u{1b}[31m",
        "f\u{f6}o",
        " foo",
        // Not to be told from a missing name.
        "unknown",
    ] {
        assert_eq!(named(&[text]), want, "{text:?}");
    }
}

#[test]
fn long_names_become_unknown() {
    let name = |n: usize| "f".to_string() + &"x".repeat(n - 1);
    assert_eq!(named(&[&name(128)]).0, name(128));
    assert_eq!(named(&[&name(129)]).0, "unknown");
    let module = |n: usize| format!("foo [{}]", "m".repeat(n));
    assert_eq!(named(&[&module(64)]).1, Some("m".repeat(64)));
    assert_eq!(named(&[&module(65)]), is("unknown", None, "name-not-plain"));
}

#[test]
fn module_symbol_is_kept_with_module_name() {
    assert_eq!(
        named(&["snp_guest_ioctl [sev_guest]"]),
        is("snp_guest_ioctl", Some("sev_guest"), "named")
    );
    assert_eq!(named(&["f [my-mod]"]).1.as_deref(), Some("my-mod"));
}

#[test]
fn a_pool_that_grew_is_named_and_not_the_worker_that_did_it() {
    let bounce = [
        "swiotlb_alloc_tlb",
        "swiotlb_alloc_pool",
        "swiotlb_dyn_alloc",
        "process_one_work",
        "worker_thread",
    ];
    assert_eq!(named(&bounce), is("swiotlb_dyn_alloc", None, "named"));
    let dma = [
        "atomic_pool_expand.constprop.0",
        "atomic_pool_work_fn",
        "process_one_work",
    ];
    assert_eq!(named(&dma), is("atomic_pool_expand", None, "named"));
    // A buffer for one request belongs to who asked for it.
    let one = [
        "swiotlb_alloc_pool",
        "swiotlb_find_slots",
        "swiotlb_tbl_map_single",
        "dma_map_page_attrs",
        "e1000_xmit_frame [e1000]",
    ];
    assert_eq!(
        named(&one),
        is("dma_map_page_attrs", Some("e1000"), "named")
    );
}

#[test]
fn a_driver_of_hyperv_is_named_and_not_its_bus() {
    // As in a real guest: the bus shares the ring of the driver.
    let real = [
        "__vmbus_establish_gpadl [hv_vmbus]",
        "__vmbus_open [hv_vmbus]",
        "vmbus_open [hv_vmbus]",
        "util_probe [hv_utils]",
        "vmbus_probe [hv_vmbus]",
        "really_probe",
    ];
    assert_eq!(named(&real), is("util_probe", Some("hv_utils"), "named"));
    // Both can be in the kernel itself.
    let own: Vec<_> = real
        .iter()
        .map(|f| f.split(' ').next().expect("a name"))
        .collect();
    assert_eq!(named(&own), is("util_probe", None, "named"));
    // Nobody behind the bus, or nobody that can be read.
    let bus = is("__vmbus_establish_gpadl", Some("hv_vmbus"), "named");
    assert_eq!(named(&real[..3]), bus);
    assert_eq!(named(&[real[0], "0xffffffff81234567"]), bus);
    // The pages that the bus shares for itself.
    let itself = ["vmbus_connect [hv_vmbus]", "vmbus_bus_init [hv_vmbus]"];
    let want = is("vmbus_connect", Some("hv_vmbus"), "named");
    assert_eq!(named(&itself), want);
    // Another module can have a function with the name.
    let other = ["vmbus_open [other]", "util_probe [hv_utils]"];
    assert_eq!(named(&other), is("vmbus_open", Some("other"), "named"));
}

#[test]
fn shared_layers_are_skipped_by_name() {
    for layer in [
        "set_memory_decrypted",
        "__set_memory_enc_pgtable",
        "dma_alloc_attrs",
        "dma_direct_alloc",
        "__dma_direct_alloc_pages",
        "dma_common_contiguous_remap",
        "dma_set_decrypted",
        "swiotlb_alloc_tlb",
        "atomic_pool_resize",
        "bpf_prog_0123456789abcdef_mv_lt_dec_name",
        "bpf_trampoline_6442536467",
        "alloc_shared_pages",
        "free_shared_pages",
        "alloc_shared_pages.constprop.0",
        "set_memory_encrypted",
        "dma_free_attrs",
        "dma_set_encrypted",
        "bpf_prog_0123456789abcdef_mv_lt_enc_name",
    ] {
        assert_eq!(
            named(&[layer, "vring_alloc_queue"]),
            is("vring_alloc_queue", None, "named"),
            "{layer}"
        );
    }
}

#[test]
fn module_of_a_shared_layer_is_the_first_module() {
    assert_eq!(
        named(&["alloc_shared_pages [a]", "probe [a]", "other [b]"]),
        is("probe", Some("a"), "named")
    );
    // Another module's function did not call from this module.
    assert_eq!(
        named(&["dma_alloc_all [a]", "do_one_initcall", "other [b]"]),
        is("dma_alloc_all", Some("a"), "named")
    );
}

#[test]
fn owner_in_core_kernel_keeps_the_first_module() {
    let frames = [
        "bpf_prog_9b8d6f02d6b5c0a1_mv_lt_dec_name",
        "bpf_trampoline_6442536467",
        "alloc_shared_pages.constprop.0",
        "snp_msg_alloc",
        "cleanup_module [sev_guest]",
        "platform_probe",
    ];
    assert_eq!(
        named(&frames),
        is("snp_msg_alloc", Some("sev_guest"), "named")
    );
}

#[test]
fn start_up_code_of_a_module_has_no_function_name() {
    // The kernel prints these for code whose own symbol is gone.
    for text in ["cleanup_module [sev_guest]", "init_module [sev_guest]"] {
        assert_eq!(
            named(&["alloc_shared_pages", text, "platform_probe"]),
            is("unknown", Some("sev_guest"), "module-function-not-known")
        );
    }
}

#[test]
fn only_shared_layers_is_unknown() {
    let frames = ["bpf_trampoline_1", "dma_direct_alloc", "dma_alloc_attrs"];
    assert_eq!(named(&frames), is("unknown", None, "only-shared-layers"));
    assert_eq!(named(&[]), is("unknown", None, "stack-not-read"));
}

#[test]
fn stack_deeper_than_read_leaves_the_module_unknown() {
    assert_eq!(
        named(&["dma_direct_alloc", "vring_alloc_queue", MORE_FRAMES]),
        is("vring_alloc_queue", None, "stack-too-deep")
    );
    assert_eq!(
        named(&["dma_direct_alloc", MORE_FRAMES]),
        is("unknown", None, "stack-too-deep")
    );
    assert_eq!(
        named(&["probe [a]", MORE_FRAMES]),
        is("probe", Some("a"), "named")
    );
}

#[test]
fn compiler_suffix_is_removed() {
    for text in [
        "foo.isra.0",
        "foo.constprop.0",
        "foo.part.0",
        "foo.cold",
        "foo.isra.0.cold",
        "foo.llvm.1234567890",
    ] {
        assert_eq!(named(&[text]), is("foo", None, "named"), "{text}");
        let module = format!("{text} [bar]");
        assert_eq!(named(&[&module]), is("foo", Some("bar"), "named"));
    }
}

#[test]
fn module_list_says_who_is_still_loaded() {
    let list = b"sev_guest 32768 0 - Live 0xffffffffc0a00000\n\
        tsm_report 16384 1 sev_guest, Live 0xffffffffc09f0000 (E)\n\
        leaving 16384 0 - Unloading 0x0000000000000000\n";
    assert_eq!(is_loaded(list, "sev_guest"), Some(true));
    assert_eq!(is_loaded(list, "tsm_report"), Some(true));
    assert_eq!(is_loaded(list, "sev"), Some(false));
    assert_eq!(is_loaded(b"", "sev_guest"), Some(false));
    // Neither loaded nor gone.
    assert_eq!(is_loaded(list, "leaving"), None);
    // A list in another form says nothing.
    assert_eq!(is_loaded(b"sev_guest\n", "other"), None);
    assert_eq!(is_loaded(b"\xff\xfe 1 0 - Live 0x0\n", "other"), None);
}

fn kept(stacks: Option<Vec<(u64, &str)>>) -> FixtureLifetimes {
    let text = |s: &str| s.split(',').map(str::to_string).collect();
    FixtureLifetimes::new(Vec::new(), Vec::new())
        .with_stacks(stacks.map(|all| all.into_iter().map(|(k, s)| (k, text(s))).collect()))
}

fn call(direction: u16, stack: u64) -> LifetimeObservation {
    LifetimeObservation {
        epoch: 1,
        direction,
        pages: 1,
        entry_ns: 1,
        exit_ns: 2,
        native_result: 0,
        token: 1,
        generation: 1,
        transition: 1,
        seq: 0,
        ordinal: 0,
        start_page: 1,
        stack,
    }
}

const A: u64 = MV_LT_STACK_KEY | 1;
const B: u64 = MV_LT_STACK_KEY | 2;
const C: u64 = MV_LT_STACK_KEY | 3;

#[test]
fn every_module_gets_its_state_from_one_list() {
    let calls = [A, B, C, A].map(|key| call(LT_DIR_SHARE, key));
    let mut kernel = kept(Some(vec![(A, "f [here]"), (B, "g [gone]"), (C, "h")]));
    let list = b"here 1 0 - Live 0x0\n".to_vec();
    let sharers = Sharers::read(&mut kernel, &calls, || Some(list));
    let state = |key| sharers.of(key).module_loaded_at_end;
    assert_eq!([A, B, C].map(state), [Some(true), Some(false), None]);
    assert_eq!(sharers.of(C).function, "h");
    // Not readable: nothing is said about any of them.
    let sharers = Sharers::read(&mut kernel, &calls, || None);
    assert_eq!(sharers.of(B).module.as_deref(), Some("gone"));
    assert_eq!(
        [A, B].map(|key| sharers.of(key).module_loaded_at_end),
        [None; 2]
    );
}

#[test]
fn module_list_is_read_only_for_a_module() {
    let calls = [call(LT_DIR_SHARE, C)];
    let mut kernel = kept(Some(vec![(C, "h")]));
    Sharers::read(&mut kernel, &calls, || panic!("not needed"));
}

#[test]
fn a_missing_stack_says_why() {
    let calls = [A, B].map(|key| call(LT_DIR_SHARE, key));
    let mut kernel = kept(Some(vec![(A, "f")]));
    let sharers = Sharers::read(&mut kernel, &calls, || None);
    let why = |key| sharers.of(key).reason;
    assert_eq!(why(A), "named");
    assert_eq!(why(B), "stack-not-kept");
    assert_eq!(why(MV_LT_STACK_UNKEPT), "stack-not-kept");
    assert_eq!(why(MV_LT_STACK_NONE), "stack-not-read");
    assert_eq!(why(MV_LT_STACK_FAILED), "stack-not-read");
    let mut kernel = kept(None);
    let sharers = Sharers::read(&mut kernel, &calls, || None);
    let sharer = sharers.of(MV_LT_STACK_NONE);
    assert_eq!(sharer.function, "unknown");
    assert_eq!(sharer.reason, "names-refused-by-the-kernel");
    sharer.validate().expect("can be stored");
}

/// Function, module and reason for listed frames and the direct caller.
fn called(listed: &[&str], caller: &str) -> (String, Option<String>, String) {
    let probe = [
        "bpf_prog_9b8d6f02d6b5c0a1_mv_lt_dec_name",
        "bpf_trampoline_6442565199",
    ];
    let all = probe.iter().chain(listed);
    let frames = from_caller(all.map(|s| s.to_string()).collect(), caller, &[]);
    let frames: Vec<&str> = frames.iter().map(String::as_str).collect();
    named(&frames)
}

#[test]
fn a_return_names_the_driver_behind_the_bus() {
    // As a guest on Hyper-V had them while its network device was set up again.
    let ring = [
        "vmbus_teardown_gpadl [hv_vmbus]",
        "vmbus_close_internal [hv_vmbus]",
        "vmbus_disconnect_ring [hv_vmbus]",
        "vmbus_close [hv_vmbus]",
        "netvsc_device_remove [hv_netvsc]",
        "rndis_filter_device_remove [hv_netvsc]",
        "netvsc_detach [hv_netvsc]",
        "netvsc_set_ringparam [hv_netvsc]",
        "ethtool_set_ringparam",
    ];
    let buffer = [
        "vmbus_free_buffer [hv_vmbus]",
        "__free_netvsc_device [hv_netvsc]",
        "process_one_work",
        "worker_thread",
        "kthread",
    ];
    for (frames, want) in [
        (&ring[..], "netvsc_device_remove"),
        (&buffer, "__free_netvsc_device"),
    ] {
        assert_eq!(named(frames), is(want, Some("hv_netvsc"), NAMED));
        // Built into the kernel.
        let plain = |frame: &&str| frame.split(' ').next().unwrap().to_string();
        let frames: Vec<String> = frames.iter().map(plain).collect();
        let frames: Vec<&str> = frames.iter().map(String::as_str).collect();
        assert_eq!(named(&frames), is(want, None, NAMED));
        let up: Vec<&str> = std::iter::once("set_memory_encrypted")
            .chain(frames.iter().copied())
            .collect();
        assert_eq!(called(&up, frames[0]), is(want, None, NAMED));
    }
}

#[test]
fn refused_names_of_returns_take_no_name_of_a_share() {
    let calls = [call(LT_DIR_SHARE, A), call(LT_DIR_RESTORE, B)];
    let stacks = || Some(vec![(A, "f"), (B, "g")]);
    let sharers = Sharers::read(&mut kept(stacks()), &calls, || None);
    assert_eq!(sharers.of_return(B).function, "g");
    assert_eq!(sharers.of_return(MV_LT_STACK_NONE).reason, "stack-not-read");
    let mut kernel = kept(stacks()).without_returners("why");
    let sharers = Sharers::read(&mut kernel, &calls, || None);
    let why = "names-refused-by-the-kernel";
    assert_eq!(sharers.of_return(MV_LT_STACK_NONE).reason, why);
    assert_eq!(sharers.of(A).function, "f");
    assert_eq!(sharers.of(MV_LT_STACK_NONE).reason, "stack-not-read");
}

#[test]
fn a_direct_caller_the_unwinder_skips_is_put_first() {
    let up = [
        "set_memory_decrypted",
        "param_attr_store",
        "module_attr_store",
    ];
    let witness = "witness_command_set [memveil_shared_witness]";
    let sharer = called(&up, witness);
    let want = is("witness_command_set", Some("memveil_shared_witness"), NAMED);
    assert_eq!(sharer, want);
    // A layer that was skipped is skipped again, and changes no name.
    let up = [
        "set_memory_decrypted",
        "snp_msg_alloc",
        "init_module [sev_guest]",
    ];
    let want = is("snp_msg_alloc", Some("sev_guest"), NAMED);
    assert_eq!(called(&up, "alloc_shared_pages.constprop.0"), want);
}

#[test]
fn a_listed_direct_caller_is_not_doubled() {
    let frames = |all: &[&str], caller: &str| {
        from_caller(all.iter().map(|s| s.to_string()).collect(), caller, &[])
    };
    let want = ["f [m]", "g", MORE_FRAMES];
    let called = [
        "bpf_prog_1",
        "bpf_trampoline_2",
        "set_memory_decrypted",
        "f [m]",
        "g",
        "...",
    ];
    assert_eq!(frames(&called, "f [m]"), want);
    // Hooked under another name.
    let mut other = called;
    other[2] = "memory_share";
    let site = AttachSpec::new("p", AttachKind::FEntry, "memory_share", "");
    let all = other.iter().map(|s| s.to_string()).collect();
    assert_eq!(from_caller(all, "f [m]", &[site]), want);
    // Entered by a jump: the function itself is not listed.
    let jumped = ["bpf_prog_1", "bpf_trampoline_2", "f [m]", "g", "..."];
    assert_eq!(frames(&jumped, "f [m]"), want);
}

#[test]
fn a_direct_caller_in_doubt_gives_no_name_from_further_up() {
    let up = ["set_memory_decrypted", "param_attr_store", "f [m]"];
    for caller in ["", "0xffffffff81234567"] {
        assert_eq!(
            called(&up, caller),
            is("unknown", None, "direct-caller-not-known")
        );
        assert_eq!(
            called(&up[1..], caller),
            is("unknown", None, "direct-caller-not-known")
        );
    }
    // A name that is not plain has its own reason.
    assert_eq!(
        called(&up, "f+0x10/0x20"),
        is("unknown", None, "name-not-plain")
    );
}
