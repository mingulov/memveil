// SPDX-License-Identifier: GPL-3.0-or-later
//! The page, the exit code and the JSON on machines that differ in one thing.

use super::*;
use crate::capture::judge::tests::{kernel_like, kernel_with_list, kernel_without};
use crate::platform::test_support::{TestDir, capabilities_fixture, gate_fixture, repo_root};

const EVENTS: &str = "sys/kernel/tracing/events";
const NO_EVENTS: &str = "/sys/kernel/tracing/events";

/// A made-up kernel with the CPU and the devices of a guest fixture, and with
/// what a walk of the page tables needs.
struct Guest(TestDir);

impl Guest {
    fn new(kernel: TestDir, model: &str) -> Self {
        let out = Self(kernel);
        let model = capabilities_fixture(model);
        for file in [
            "proc/cpuinfo",
            "etc/os-release",
            "dev/sev-guest",
            "dev/tdx_guest",
            "cpuid.txt",
            "sys/bus/vmbus/.gitkeep",
        ] {
            if let Ok(data) = std::fs::read(format!("{model}/{file}")) {
                out.put(file, data);
            }
        }
        out.put(
            "proc/iomem",
            "00001000-0009fbff : System RAM\n00100000-13fffffff : System RAM\n",
        );
        let list = std::fs::read_to_string(out.at("proc/kallsyms")).expect("list");
        out.put(
            "proc/kallsyms",
            list + "ffffffff9a01b000 t init_top_pgt\nffffffff9c234000 d page_offset_base\n\
                    ffffffff9c234008 d sme_me_mask\n",
        );
        out.user(0, "")
    }

    fn at(&self, file: &str) -> std::path::PathBuf {
        self.0.path().join(file)
    }

    fn put(&self, file: &str, data: impl AsRef<[u8]>) {
        let path = self.at(file);
        std::fs::create_dir_all(path.parent().expect("parent")).expect("directory");
        std::fs::write(path, data).expect("file");
    }

    fn symbol(self, line: &str) -> Self {
        let list = std::fs::read_to_string(self.at("proc/kallsyms")).expect("list");
        self.put("proc/kallsyms", format!("{list}{line}\n"));
        self
    }

    fn user(self, id: u32, denied: &str) -> Self {
        let meta = format!("arch=x86_64\nrelease=6.12.0\neuid={id}\n");
        let denied = if denied.is_empty() {
            String::new()
        } else {
            format!("denied={denied}\n")
        };
        self.put("meta.txt", meta + &denied);
        self
    }

    fn asked(&self, capabilities: &str) -> DoctorReport2 {
        let opts = DoctorOptions {
            root: self.0.as_str().to_string(),
            capabilities: capabilities.to_string(),
            ..DoctorOptions::default()
        };
        let mut rep = assess_doctor(&opts);
        let works = rep.verdict != "unavailable";
        assert_eq!(run_doctor_opts(&opts), if works { 0 } else { 3 });
        rep.checked_at = "2027-01-05T10:00:00Z".to_string();
        // Not what this test machine has.
        rep.next = rep
            .next
            .trim_start_matches("sudo ")
            .replace(&rep.program, "memveil");
        rep
    }

    fn report(&self) -> DoctorReport2 {
        self.asked("")
    }
}

fn snp(gate: &str) -> Guest {
    Guest::new(kernel_like(gate), "snp-7.0")
}

fn page(rep: &DoctorReport2) -> String {
    let page = render_doctor_text2(rep);
    assert!(page.is_ascii(), "{page}");
    for line in page.lines() {
        let command = ["Next: ", "mount -t ", "sysctl ", "(cat "];
        let command = command.iter().any(|word| line.contains(word));
        assert!(command || line.len() <= 78, "{line}");
    }
    for word in [
        "sev-node",
        "guest-none",
        "preflight",
        "traversal",
        "platform cell",
        "[dev:",
    ] {
        assert!(!page.contains(word), "{word}: {page}");
    }
    page
}

/// All above `Details`.
fn answers(rep: &DoctorReport2) -> String {
    let page = page(rep);
    let (above, below) = page.split_once("\nDetails\n").expect("details");
    assert!(!below.is_empty());
    above.to_string()
}

/// Where `doctor` says that `shared` works, no selection before the one that
/// records refuses.
fn agrees(guest: &Guest, rep: &DoctorReport2) {
    let reader = open_evidence_reader(guest.0.as_str()).expect("opens");
    let env = detect_environment(&reader);
    let clock = TimensOut {
        ok: true,
        offset: false,
        message: String::new(),
    };
    let evidence = Evidence::new(&reader, &env, &clock);
    let first = selections(reader.euid == 0, without_encryption(&env))[0];
    let admitted = admit(&parse_requested_caps(first), &evidence);
    let status = rep.shared.as_ref().expect("answer").status;
    if status == WORKS {
        assert_eq!(admitted.err(), None);
    }
}

fn status(rep: &DoctorReport2) -> (&str, &str) {
    let of = |answer: &Option<Answer>| answer.as_ref().expect("answer").status;
    (of(&rep.shared), of(&rep.record))
}

#[test]
fn an_snp_guest_as_root_has_everything() {
    let guest = snp("base");
    let rep = guest.report();
    agrees(&guest, &rep);
    let want = format!(
        "memveil {}, 2027-01-05T10:00:00Z, Linux 6.12.0 x86_64, AMD SEV-SNP guest\n\
         \n\
         shared   works here: the total, who shares, the disks\n\
         record   works here: attempt-trace, bounce-callers\n\
         \x20        with --capability io also: mapping-lifecycle, copy-actual\n\
         \n\
         Next: memveil shared\n",
        crate::PRODUCT_VERSION
    );
    // The version decides whether the first line is folded.
    assert_eq!(answers(&rep).replace("\n  guest", " guest"), want);
    assert_eq!(
        (status(&rep), &*rep.verdict),
        ((WORKS, WORKS), "ready-load-unchecked")
    );
    assert_eq!(rep.requested, Vec::<String>::new());
}

#[test]
fn without_root_the_page_says_what_root_adds() {
    let denied = format!("/dev/sev-guest,{NO_EVENTS}");
    let guest = snp("caps-none").user(1001, &denied);
    let rep = guest.report();
    agrees(&guest, &rep);
    assert_eq!(
        (status(&rep), &*rep.verdict),
        ((IN_PART, NOT), "ready-load-unchecked")
    );
    let shared = rep.shared.as_ref().expect("answer");
    assert_eq!(
        (&shared.reason[..], &shared.parts[..]),
        (&["needs-root".to_string()][..], &[DISKS.to_string()][..])
    );
    let text = answers(&rep);
    for want in [
        "shared   works in part: the disks\n",
        "         missing: the total, who shares: only root can read this\n",
        "         what helps: run it as root\n",
        "record   does not work: this user cannot read /sys/kernel/tracing\n",
        "\nNext: memveil shared\n",
    ] {
        assert!(text.contains(want), "{want}{text}");
    }
}

#[test]
fn lockdown_leaves_the_disks() {
    let guest = snp("lockdown-conf");
    let rep = guest.report();
    agrees(&guest, &rep);
    assert_eq!(status(&rep), (IN_PART, NOT));
    let shared = rep.shared.as_ref().expect("answer");
    assert_eq!(shared.parts, [DISKS]);
    assert_eq!(shared.missing, [TOTAL, CALLERS]);
    assert_eq!(
        shared.reason,
        ["page-tables-not-readable", "lockdown-confidentiality"]
    );
    let text = answers(&rep);
    assert!(
        text.contains("boot without lockdown=confidentiality"),
        "{text}"
    );
    assert!(text.ends_with("Next: memveil shared\n"), "{text}");
}

#[test]
fn an_ordinary_vm_and_no_hypervisor_have_one_answer() {
    for (hypervisor, name, answer) in [
        (
            "hypervisor ",
            "ordinary VM, no memory encryption",
            "all of it: without memory",
        ),
        (
            "",
            "no hypervisor is reported",
            "unknown: no hypervisor is reported",
        ),
    ] {
        for root in [true, false] {
            let gate = if root { "base" } else { "caps-none" };
            let mut guest = Guest::new(kernel_like(gate), "ordinary-7.0-notracing");
            let cpu = std::fs::read_to_string(guest.at("proc/cpuinfo")).expect("cpu");
            guest.put("proc/cpuinfo", cpu.replace("hypervisor ", hypervisor));
            // KVM names itself.
            guest.put(
                "cpuid.txt",
                "40000000=40000001,4b4d564b,564b4d56,0000004d\n",
            );
            if !root {
                guest = guest.user(1001, NO_EVENTS);
            }
            let rep = guest.report();
            agrees(&guest, &rep);
            assert_eq!(rep.platform, name);
            assert_eq!(status(&rep), (WORKS, if root { WORKS } else { NOT }));
            let text = answers(&rep);
            assert!(text.contains("shared   works here: one answer for all memory, the disks\n"));
            assert!(text.contains(&format!("the answer: {answer}")), "{text}");
            assert_eq!(text.contains("as root also: "), !root, "{text}");
            assert!(text.ends_with("Next: memveil shared\n"), "{text}");
        }
    }
}

#[test]
fn a_cpu_that_hides_plain_sev_needs_the_page_tables() {
    let amd = |guest: &Guest| {
        let cpu = std::fs::read_to_string(guest.at("proc/cpuinfo")).expect("cpu");
        guest.put("proc/cpuinfo", cpu.replace("GenuineIntel", "AuthenticAMD"));
    };
    let guest = Guest::new(kernel_like("base"), "ordinary-7.0-notracing");
    amd(&guest);
    let rep = guest.report();
    agrees(&guest, &rep);
    assert_eq!(rep.shared.as_ref().expect("answer").parts, [ANSWER, DISKS]);
    guest.put("proc/iomem", "00000000-00000000 : System RAM\n");
    let rep = guest.report();
    let shared = rep.shared.as_ref().expect("answer");
    assert_eq!(
        (shared.status, &shared.missing[..]),
        (IN_PART, &[ANSWER.to_string()][..])
    );
    let guest = Guest::new(kernel_like("caps-none"), "ordinary-7.0-notracing").user(1001, "");
    amd(&guest);
    let rep = guest.report();
    assert_eq!(rep.shared.as_ref().expect("answer").reason, ["needs-root"]);
}

#[test]
fn vbs_isolation_is_named_as_shared_names_it() {
    let guest = Guest::new(kernel_with_list("base"), "hyperv-isolated-vbs")
        .symbol("ffffffff9c234010 D cc_mask")
        .symbol("ffffffff9c234018 d hv_list_enc");
    let rep = guest.report();
    agrees(&guest, &rep);
    let name = "Hyper-V with VBS isolation, memory is not encrypted, stated by the \
                hypervisor, not attested";
    assert_eq!(rep.platform, name);
    assert_eq!(
        rep.shared.as_ref().expect("answer").parts,
        [TOTAL, CALLERS, DISKS]
    );
    assert!(page(&rep).contains("  VBS isolation is not memory encryption.\n"));
}

/// The page tables alone are not enough there, and `shared` says so too.
#[test]
fn a_kernel_without_its_own_list_or_count_leaves_out_the_total() {
    let old = |model: &str| Guest::new(kernel_like("base"), model);
    let tdx = || old("tdx-7.0").symbol("ffffffff9c234010 D cc_mask");
    for (guest, code) in [
        (old("hyperv-isolated-vbs"), "no-kernel-list"),
        // Its name is there, and its type is not known.
        (
            old("hyperv-isolated-vbs")
                .symbol("ffffffff9c234010 D cc_mask")
                .symbol("ffffffff9c234018 d hv_list_enc"),
            "no-kernel-list",
        ),
        (tdx(), "no-kernel-count"),
    ] {
        let rep = guest.report();
        agrees(&guest, &rep);
        let shared = rep.shared.as_ref().expect("answer");
        assert_eq!(shared.status, IN_PART);
        assert_eq!(shared.parts, [CALLERS, DISKS]);
        assert_eq!(
            (&shared.missing[..], &shared.reason[..]),
            (&[TOTAL.into()][..], &[code.into()][..])
        );
        let text = answers(&rep);
        assert!(text.contains("what helps: update the kernel\n"), "{text}");
    }
    let rep = tdx().symbol("ffffffff9c234020 b nr_shared").report();
    assert_eq!(rep.shared.expect("answer").parts, [TOTAL, CALLERS, DISKS]);
}

/// `record` leaves out the callers where they cannot run, and nothing else.
#[test]
fn attempts_that_do_not_load_stop_record() {
    let guest = snp("base");
    let reader = open_evidence_reader(guest.0.as_str()).expect("opens");
    let env = detect_environment(&reader);
    let clock = TimensOut {
        ok: true,
        offset: false,
        message: String::new(),
    };
    let judge = Judge {
        evidence: &Evidence::new(&reader, &env, &clock),
        seen: &guest_seen(&reader, &env),
        no_bpf: None,
        tables: None,
    };
    let mut rows = guest.report().caps;
    assert_eq!(judge.record(&rows).status, WORKS);
    let fails = |row: &mut DoctorCap, code: &str| {
        row.status = "unavailable".to_string();
        row.reason_code = code.to_string();
        row.reason = "the kernel refused it".to_string();
    };
    let at = |rows: &[DoctorCap], id| rows.iter().position(|row| row.id == id).expect("row");
    let callers = at(&rows, CAP_BOUNCE_CALLERS);
    fails(&mut rows[callers], "layout-missing");
    let out = judge.record(&rows);
    assert_eq!(
        (out.status, &out.reason[..]),
        (IN_PART, &["layout-missing".to_string()][..])
    );
    let attempts = at(&rows, CAP_ATTEMPT_TRACE);
    fails(&mut rows[attempts], "verifier-rejected");
    let out = judge.record(&rows);
    assert_eq!(
        (out.status, &out.reason[..]),
        (NOT, &["verifier-rejected".to_string()][..])
    );
}

#[test]
fn a_kernel_without_one_function_names_it_and_the_rest_works() {
    let kernel = kernel_without("base", "__swiotlb_sync_single_for_device");
    let guest = Guest::new(kernel, "snp-7.0");
    let rep = guest.report();
    agrees(&guest, &rep);
    assert_eq!(
        (status(&rep), &*rep.verdict),
        ((WORKS, WORKS), "ready-load-unchecked")
    );
    let text = answers(&rep);
    let want = "with --capability io also: mapping-lifecycle\n\
                \n\
                What cannot be recorded here:\n\
                \x20 copy-actual         this kernel has no __swiotlb_sync_single_for_device\n\
                \x20                     update the kernel\n\
                Next: memveil shared\n";
    assert!(text.ends_with(want), "{text}");
    // The question about this source has another answer.
    let named = guest.asked("copy-actual");
    assert_eq!(
        (&named.verdict, &named.shared, &named.record),
        (&"unavailable".to_string(), &None, &None)
    );
    let text = answers(&named);
    assert!(
        !text.contains("shared  ") && !text.contains("record  "),
        "{text}"
    );
    assert!(
        text.contains("What can be recorded here: attempt-trace\n"),
        "{text}"
    );
    let next = "Next: memveil record --output DIR --capability attempt-trace\n";
    assert!(text.ends_with(next), "{text}");
    // `record` goes on without it for `io`, not for a list of names.
    for list in ["io", "attempt-trace,census"] {
        assert_eq!(guest.asked(list).verdict, "ready-load-unchecked", "{list}");
    }
    let list = "attempt-trace,copy-actual";
    assert_eq!(guest.asked(list).verdict, "unavailable");
}

/// Room for each source alone is not room for all of them.
#[test]
fn the_next_command_is_one_that_record_takes() {
    let kernel = kernel_without("base", "__swiotlb_sync_single_for_device");
    let guest = Guest::new(kernel, "snp-7.0");
    let group = "sys/fs/cgroup/small";
    guest.put("proc/self/cgroup", "0::/small\n");
    guest.put(&format!("{group}/memory.current"), "0\n");
    guest.put(
        &format!("{group}/memory.stat"),
        "inactive_file 0\nactive_file 0\n",
    );
    let mut seen = std::collections::BTreeSet::new();
    for room in (10..200).step_by(5) {
        guest.put(&format!("{group}/memory.max"), format!("{}\n", room << 20));
        for asked in ["io", "attempt-trace,mapping-lifecycle,copy-actual"] {
            let rep = guest.asked(asked);
            let next = rep.next.split_once("record --output DIR --capability ");
            if let Some((_, list)) = next {
                let works = guest.asked(list);
                assert_eq!(works.verdict, "ready-load-unchecked", "{room}: {list}");
            }
            let on = rep.caps.iter().filter(|cap| cap.runs()).count();
            seen.insert((
                asked == "io",
                on,
                next.is_some(),
                rep.verdict == "unavailable",
            ));
        }
    }
    // Among them: some could run alone, and not together.
    assert!(seen.contains(&(true, 2, false, true)), "{seen:?}");
    assert!(seen.contains(&(true, 3, true, false)), "{seen:?}");
}

#[test]
fn the_next_command_keeps_the_file_with_names_of_hooks() {
    let guest = snp("base");
    let rep = guest.report();
    let next = |records, shared, file: &str| {
        let said = next_command(&rep, "io", records, shared, Some(OsStr::new(file)));
        // Not where this test runs from.
        let words = said.trim_start_matches("sudo ").split_once(' ');
        words.expect("a command").1.to_string()
    };
    assert_eq!(next("", true, "a/n.json"), "shared --hooks a/n.json");
    assert_eq!(next("", true, "a b"), "shared --hooks FILE");
    assert_eq!(
        next("io", true, "n.json"),
        "record --output DIR --hooks n.json --capability io"
    );
}

#[test]
fn tracefs_that_is_not_mounted_leaves_the_total() {
    let guest = snp("tracefs-unmounted");
    std::fs::remove_dir_all(guest.at("sys/kernel/tracing")).expect("removed");
    let mounts = std::fs::read(format!("{}/proc/mounts", gate_fixture("tracefs-unmounted")));
    guest.put("proc/mounts", mounts.expect("mounts"));
    assert!(!guest.at(EVENTS).exists());
    let rep = guest.report();
    agrees(&guest, &rep);
    assert_eq!(status(&rep), (IN_PART, NOT));
    let shared = rep.shared.as_ref().expect("answer");
    assert_eq!(
        (&shared.parts[..], &shared.missing[..]),
        (
            &[TOTAL.to_string(), DISKS.to_string()][..],
            &[CALLERS.to_string()][..]
        )
    );
    let text = answers(&rep);
    let mount = "mount tracefs: mount -t tracefs nodev /sys/kernel/tracing\n";
    assert!(text.contains(mount), "{text}");
    assert!(text.ends_with("Next: memveil shared\n"), "{text}");
}

#[test]
fn a_container_without_type_data_still_shows_the_total() {
    let guest = snp("base");
    std::fs::remove_file(guest.at("sys/kernel/btf/vmlinux")).expect("removed");
    let rep = guest.report();
    agrees(&guest, &rep);
    assert_eq!(status(&rep), (IN_PART, WORKS));
    let shared = rep.shared.as_ref().expect("answer");
    assert_eq!(shared.missing, [CALLERS]);
    // Root of a container can load nothing at all.
    guest.put("proc/self/uid_map", "0 100000 65536\n");
    let rep = guest.report();
    assert_eq!(status(&rep), (IN_PART, NOT));
    assert_eq!(rep.shared.as_ref().expect("answer").parts, [DISKS]);
    let text = answers(&rep);
    assert!(
        text.contains("root of a container cannot load programs"),
        "{text}"
    );
}

#[test]
fn signs_that_contradict_each_other_stop_shared() {
    let guest = Guest::new(kernel_like("base"), "conflicting-evidence");
    let mut rep = guest.report();
    assert_eq!((status(&rep).0, &*rep.verdict), (NOT, "unavailable"));
    let text = page(&rep);
    let why = "shared   does not work: the type of this guest is not known: sev-guest";
    assert!(text.contains(why), "{text}");
    assert!(
        text.contains("They contradict each other: sev-guest and tdx-guest"),
        "{text}"
    );
    // Then only the example is left, where there is one.
    rep.example = "/opt/memveil/examples/real-capture".to_string();
    let example = " report /opt/memveil/examples/real-capture";
    assert!(next_command(&rep, "", "", false, None).ends_with(example));
    rep.example.clear();
    assert_eq!(next_command(&rep, "", "", false, None), "");
}

#[test]
fn sources_with_one_reason_stand_together() {
    let guest = snp("base").user(1001, NO_EVENTS);
    let text = answers(&guest.report());
    let want = "What cannot be recorded here:\n\
                \x20 attempt-trace, mapping-lifecycle, copy-actual, bounce-callers,\n\
                \x20 object-lifetimes, dma-paths, writeback-delay\n\
                \x20                     this user cannot read /sys/kernel/tracing\n\
                \x20                     run as root\n";
    assert!(text.contains(want), "{text}");
    // A user is told how to find out more, and root is not sent in a circle.
    let named = guest.asked("attempt-trace");
    assert_eq!(named.next, "memveil doctor --capability attempt-trace");
    // Its four names have another rule.
    let next = guest.asked("io").next;
    assert_eq!(next, "memveil doctor --capability io");
}

#[test]
fn a_hostile_release_stays_one_plain_line() {
    let mut rep = snp("base").report();
    rep.kernel.release = "7.0\u{1b}[31m\n\u{e9}vil".to_string();
    assert!(page(&rep).contains("Linux 7.0?[31m"));
}

#[test]
fn signals_are_words_on_the_page_and_codes_in_the_json() {
    let mut rep = snp("base").report();
    rep.guest.signals = vec!["sev-node:absent".to_string(), "future:code".to_string()];
    let text = page(&rep);
    assert!(
        text.contains("Signs of the guest type: SEV-SNP guest device absent\n"),
        "{text}"
    );
    let json = render_doctor_json2(&rep);
    assert!(
        json.contains("[\"sev-node:absent\", \"future:code\"]"),
        "{json}"
    );
    assert!(!json.contains("guest device absent"), "{json}");
}

#[test]
fn an_empty_list_is_a_usage_error() {
    let empty = ["--capability".into(), OsString::new()];
    assert_eq!(run_doctor(&empty), 2);
}

/// The JSON of every machine above, against the schema that is shipped.
#[test]
fn the_json_of_each_machine_fits_the_schema() {
    let dir = TestDir::create("memveil-doctor-json").expect("scratch");
    let all = [
        snp("base"),
        snp("caps-none").user(1001, NO_EVENTS),
        snp("lockdown-conf"),
        snp("tracefs-unmounted"),
        Guest::new(kernel_like("base"), "ordinary-7.0-notracing"),
        Guest::new(kernel_like("base"), "hyperv-isolated-vbs"),
        Guest::new(kernel_like("base"), "conflicting-evidence"),
        Guest::new(kernel_without("base", "swiotlb_bounce"), "snp-7.0"),
    ];
    let mut files = Vec::new();
    for (i, guest) in all.iter().enumerate() {
        for asked in ["", "io", "census"] {
            let file = dir.path().join(format!("{i}-{asked}.json"));
            std::fs::write(&file, render_doctor_json2(&guest.asked(asked))).expect("json");
            files.push(file);
        }
    }
    let check = "import json,jsonschema,sys\n\
                 schema = json.load(open(sys.argv[1]))\n\
                 for name in sys.argv[2:]:\n\
                 \x20   doc = json.load(open(name))\n\
                 \x20   jsonschema.validate(doc, schema)\n\
                 \x20   assert ('shared' in doc) == name.endswith('-.json'), name\n";
    let done = std::process::Command::new("python3")
        .args(["-c", check])
        .arg(repo_root().join("schemas/doctor-v0.7.schema.json"))
        .args(&files)
        .output()
        .expect("python3");
    let said = String::from_utf8_lossy(&done.stderr);
    assert!(done.status.success(), "{said}");
}

#[test]
fn what_this_user_cannot_read_is_listed() {
    let rep = assess_doctor(&DoctorOptions {
        root: capabilities_fixture("denied-guest-node"),
        ..DoctorOptions::default()
    });
    let text = page(&rep);
    let below = text.split_once("\nDetails\n").expect("details").1;
    assert!(below.contains("/dev/sev-guest"), "{below}");
}
