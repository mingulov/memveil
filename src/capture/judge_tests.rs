// SPDX-License-Identifier: GPL-3.0-or-later
//! Each test takes one thing away from a kernel that has everything.

use super::*;
use crate::model::guest::GuestType;
use crate::platform::evidence::detect_environment;
use crate::platform::hooks::{ATTEMPT, COPY, DMA, Item, LIFECYCLE, LIFETIMES, SOURCES, WRITEBACK};
use crate::platform::reader::open_evidence_reader;
use crate::platform::test_support::{TestDir, capabilities_fixture, gate_fixture};

const VMLINUX: &str = "sys/kernel/btf/vmlinux";
const FILTER: &str = "sys/kernel/tracing/available_filter_functions";
const SITE: &str = "sys/kernel/tracing/events/swiotlb/swiotlb_bounced";
const WRITES: &str = "sys/kernel/tracing/events/writeback/writeback_single_inode";
/// Name, type, offset and size of the fields that Linux 6.12 has there.
const WRITE_FIELDS: [(&str, &str, u32, u32); 8] = [
    ("common_type", "unsigned short", 0, 2),
    ("name[32]", "char", 8, 32),
    ("ino", "ino_t", 40, 8),
    ("state", "unsigned long", 48, 8),
    ("dirtied_when", "unsigned long", 56, 8),
    ("writeback_index", "unsigned long", 64, 8),
    ("nr_to_write", "long", 72, 8),
    ("wrote", "unsigned long", 80, 8),
];

fn format_of(fields: &[(&str, &str, u32, u32)]) -> String {
    let line = |(name, ftype, at, size): &(&str, &str, u32, u32)| {
        format!("\tfield:{ftype} {name};\toffset:{at};\tsize:{size};\tsigned:0;\n")
    };
    let fields: String = fields.iter().map(line).collect();
    format!("name: writeback_single_inode\nID: 400\nformat:\n{fields}")
}

type Verdict = Result<Ready, Refusal>;

/// The type data of a made-up kernel.
struct Types {
    /// Name, return type, parameter types.
    functions: Vec<(String, String, Vec<String>)>,
    /// Owner, member, type, offset in bits.
    fields: Vec<(&'static str, &'static str, &'static str, u32)>,
    enumerators: Vec<&'static str>,
    size_t_bits: u32,
}

/// Splits a signature of the table into its types, without names.
fn function(name: &str, signature: &str) -> (String, String, Vec<String>) {
    let types = crate::platform::live_types::frozen_sig_types(signature, name);
    assert!(types.has, "{signature}");
    (name.to_string(), types.ret, types.params)
}

impl Types {
    /// Everything that the table names, and the members the offsets need.
    fn full() -> Self {
        let mut out = Self {
            functions: Vec::new(),
            fields: vec![
                ("virtqueue", "index", "unsigned int", 256),
                ("virtqueue", "vdev", "unsigned long", 192),
                ("virtio_device", "index", "unsigned int", 0),
                ("virtio_device", "id", "unsigned int", 32),
                ("scatterlist", "page_link", "unsigned long", 0),
                ("scatterlist", "length", "unsigned int", 96),
                ("task_struct", "start_boottime", "unsigned long", 3200),
                ("io_tlb_pool", "slots", "struct io_tlb_slot *", 0),
                ("io_tlb_slot", "orig_addr", "unsigned long", 0),
                ("io_tlb_slot", "alloc_size", "unsigned long", 64),
                ("io_tlb_slot", "pad_slots", "unsigned int", 64),
                ("device", "dma_parms", "struct device_dma_parameters *", 0),
                ("device", "dma_io_tlb_mem", "struct io_tlb_mem *", 64),
            ],
            // By value.
            enumerators: vec!["DMA_BIDIRECTIONAL", "DMA_TO_DEVICE", "DMA_FROM_DEVICE"],
            size_t_bits: 64,
        };
        for source in SOURCES {
            for hook in source.all_hooks() {
                let target = hook.first();
                let seen = out.functions.iter().any(|(name, ..)| name == target.name);
                if !seen && let Some(signature) = target.signatures.first() {
                    out.functions.push(function(target.name, signature));
                }
            }
            for row in source.layouts {
                match row.item {
                    Item::Enumerator(name) if !out.enumerators.contains(&name) => {
                        out.enumerators.push(name);
                    }
                    Item::Field(name)
                        if !out.fields.iter().any(|f| (f.0, f.1) == (row.owner, name)) =>
                    {
                        let ty = match (row.kind, row.bits) {
                            ("ptr", _) => "void *",
                            (_, 64) => "unsigned long",
                            (_, 32) => "unsigned int",
                            _ => "char",
                        };
                        let at = out.fields.iter().filter(|f| f.0 == row.owner).count();
                        out.fields.push((row.owner, name, ty, at as u32 * 64));
                    }
                    _ => {}
                }
            }
        }
        out
    }

    fn without(mut self, function: &str) -> Self {
        let before = self.functions.len();
        self.functions.retain(|(name, ..)| name != function);
        assert_eq!(self.functions.len() + 1, before, "{function}");
        self
    }

    fn with(mut self, name: &str, signature: &str) -> Self {
        self.functions.retain(|(have, ..)| have != name);
        self.functions.push(function(name, signature));
        self
    }

    fn bytes(&self) -> Vec<u8> {
        self.write(None).blob()
    }

    /// The type data of a module on top of a kernel's.
    fn split(&self, kernel: &Types) -> Vec<u8> {
        self.write(Some(kernel.write(None))).blob()
    }

    fn write(&self, kernel: Option<Writer>) -> Writer {
        let mut out = match kernel {
            Some(kernel) => Writer {
                before: kernel.strings.len(),
                strings: Vec::new(),
                words: Vec::new(),
                ids: kernel.ids,
            },
            None => Writer {
                before: 0,
                strings: vec![0],
                words: Vec::new(),
                ids: Vec::new(),
            },
        };
        for (name, ret, params) in &self.functions {
            let types: Vec<u32> = params.iter().map(|p| out.id(self, p)).collect();
            let ret = out.id(self, ret);
            let mut proto = vec![0, (13 << 24) | types.len() as u32, ret];
            for ty in types {
                proto.extend([out.name("arg"), ty]);
            }
            let proto = out.push(name, proto);
            let words = vec![out.name(name), 12 << 24, proto];
            out.push(&format!("{name}()"), words);
        }
        for (owner, ..) in &self.fields {
            out.id(self, &format!("struct {owner}"));
        }
        out
    }
}

struct Writer {
    /// Bytes of the strings that these ones follow.
    before: usize,
    strings: Vec<u8>,
    words: Vec<u32>,
    /// The text of each type, in the order of its id from 1.
    ids: Vec<String>,
}

impl Writer {
    fn blob(&self) -> Vec<u8> {
        let type_len = (self.words.len() * 4) as u32;
        let mut raw = vec![0x9F, 0xEB, 1, 0];
        for word in [24, 0, type_len, type_len, self.strings.len() as u32] {
            raw.extend(u32::to_le_bytes(word));
        }
        for word in &self.words {
            raw.extend(word.to_le_bytes());
        }
        raw.extend(&self.strings);
        raw
    }

    fn name(&mut self, text: &str) -> u32 {
        let at = (self.before + self.strings.len()) as u32;
        self.strings.extend(text.as_bytes());
        self.strings.push(0);
        at
    }

    fn push(&mut self, text: &str, words: Vec<u32>) -> u32 {
        self.words.extend(words);
        self.ids.push(text.to_string());
        self.ids.len() as u32
    }

    fn id(&mut self, types: &Types, text: &str) -> u32 {
        if text == "void" {
            return 0;
        }
        if let Some(at) = self.ids.iter().position(|have| have == text) {
            return at as u32 + 1;
        }
        let int = |bytes: u32| [1 << 24, bytes, bytes * 8];
        let words = if let Some(inner) = text.strip_suffix('*') {
            vec![0, 2 << 24, self.id(types, inner.trim_end())]
        } else if text == "fn(...)" {
            vec![0, 13 << 24, 0]
        } else if let Some(owner) = text.strip_prefix("enum ") {
            let mut words = vec![
                self.name(owner),
                (6 << 24) | types.enumerators.len() as u32,
                4,
            ];
            for (value, name) in types.enumerators.iter().enumerate() {
                words.extend([self.name(name), value as u32]);
            }
            words
        } else if let Some(owner) = text.strip_prefix("struct ") {
            let members: Vec<_> = types.fields.iter().filter(|f| f.0 == owner).collect();
            let ids: Vec<u32> = members.iter().map(|f| self.id(types, f.2)).collect();
            let size = members.iter().map(|f| f.3 / 8 + 8).max().unwrap_or(8);
            let mut words = vec![
                self.name(owner),
                (4 << 24) | members.len() as u32,
                size.next_multiple_of(8)
                    .max(32 * u32::from(owner == "scatterlist")),
            ];
            for (field, ty) in members.iter().zip(ids) {
                words.extend([self.name(field.1), ty, field.3]);
            }
            words
        } else if text.ends_with("_t") || text == "bool" {
            let wide = match text {
                "gfp_t" => "unsigned int",
                "bool" => "_Bool",
                "size_t" if types.size_t_bits == 32 => "unsigned int",
                _ => "unsigned long",
            };
            let inner = self.id(types, wide);
            vec![self.name(text), 8 << 24, inner]
        } else {
            let (name, bytes) = match text {
                "unsigned long" => ("long unsigned int", 8),
                "_Bool" => ("_Bool", 1),
                "char" => ("char", 1),
                _ => (text, 4),
            };
            let mut words = vec![self.name(name)];
            words.extend(int(bytes));
            words
        };
        self.push(text, words)
    }
}

/// A kernel that has everything, as a directory.
struct Kernel {
    dir: TestDir,
}

impl Kernel {
    fn new(types: &Types) -> Self {
        let dir = TestDir::create("memveil-judge").expect("scratch");
        let out = Self { dir };
        out.put("meta.txt", "arch=x86_64\nrelease=7.0.0\neuid=0\n");
        out.put(
            "proc/mounts",
            "tracefs /sys/kernel/tracing tracefs rw 0 0\nsecurityfs /sys/kernel/security securityfs rw 0 0\n",
        );
        out.put("proc/sys/kernel/ftrace_enabled", "1\n");
        out.put(VMLINUX, types.bytes());
        let model = capabilities_fixture("kernel-38");
        for file in ["id", "format"] {
            let from = format!("{model}/{SITE}/{file}");
            out.put(
                &format!("{SITE}/{file}"),
                std::fs::read(from).expect("model"),
            );
        }
        out.put(&format!("{WRITES}/id"), "400\n");
        out.put(&format!("{WRITES}/format"), format_of(&WRITE_FIELDS));
        let lines = |line: fn(&str) -> String| -> String {
            types
                .functions
                .iter()
                .map(|(name, ..)| line(name))
                .collect()
        };
        out.put(FILTER, lines(|name| format!("{name}\n")));
        out.put(
            "proc/kallsyms",
            lines(|name| format!("0 T {name}\n0 r __ksymtab_{name}\n")),
        );
        out
    }

    fn put(&self, path: &str, data: impl AsRef<[u8]>) {
        let path = self.dir.path().join(path);
        std::fs::create_dir_all(path.parent().expect("parent")).expect("directory");
        std::fs::write(path, data).expect("file");
    }

    fn remove(&self, path: &str) {
        std::fs::remove_file(self.dir.path().join(path)).expect("removed");
    }

    fn add(&self, path: &str, text: &str) {
        let old = std::fs::read_to_string(self.dir.path().join(path)).expect("file");
        self.put(path, old + text);
    }

    fn judge(&self, source: &Source) -> Verdict {
        self.judge_as(source, |_| {})
    }

    fn judge_as(&self, source: &Source, edit: impl Fn(&mut EnvironmentEvidence)) -> Verdict {
        judge_root(self.dir.as_str(), source, edit, &clock(true, false))
    }
}

/// A kernel that has everything, with the other files of a gate fixture.
pub(crate) fn kernel_like(name: &str) -> TestDir {
    kernel_of(name, &Types::full())
}

/// The same without one function.
pub(crate) fn kernel_without(name: &str, function: &str) -> TestDir {
    kernel_of(name, &Types::full().without(function))
}

/// The same with the types of the list of shared pages of Hyper-V.
pub(crate) fn kernel_with_list(name: &str) -> TestDir {
    let mut types = Types::full();
    types.fields.extend([
        ("list_head", "next", "void *", 0),
        ("list_head", "prev", "void *", 64),
        ("hv_enc_pfn_region", "list", "struct list_head", 0),
        ("hv_enc_pfn_region", "pfn", "unsigned long", 128),
        ("hv_enc_pfn_region", "count", "unsigned int", 192),
    ]);
    kernel_of(name, &types)
}

fn kernel_of(name: &str, types: &Types) -> TestDir {
    fn copy(kernel: &Kernel, root: &std::path::Path, dir: &std::path::Path) {
        for entry in std::fs::read_dir(dir).expect("fixture") {
            let path = entry.expect("entry").path();
            let inner = path.strip_prefix(root).expect("inside");
            let inner = inner.to_str().expect("utf-8");
            if path.is_dir() {
                copy(kernel, root, &path);
            } else if ![VMLINUX, FILTER, "proc/kallsyms"].contains(&inner)
                && !inner.starts_with(SITE)
                && let Ok(data) = std::fs::read(&path)
            {
                kernel.put(inner, data);
            }
        }
    }
    let kernel = Kernel::new(types);
    let root = gate_fixture(name);
    copy(&kernel, root.as_ref(), root.as_ref());
    kernel.dir
}

fn clock(ok: bool, offset: bool) -> TimensOut {
    TimensOut {
        ok,
        offset,
        message: String::new(),
    }
}

/// Judge in an SEV-SNP guest outside Hyper-V, unless `edit` says otherwise.
fn judge_root(
    root: &str,
    source: &Source,
    edit: impl Fn(&mut EnvironmentEvidence),
    clock: &TimensOut,
) -> Verdict {
    let reader = open_evidence_reader(root).expect("tree opens");
    let mut env = detect_environment(&reader);
    env.guest.tech = GuestType::SevSnp;
    env.guest.conflict.clear();
    env.hyperv.present = "absent".to_string();
    env.hyperv.conflict.clear();
    edit(&mut env);
    judge(source, &Evidence::new(&reader, &env, clock))
}

fn fixture(root: &str, source: &Source) -> Verdict {
    judge_root(root, source, |_| {}, &clock(true, false))
}

fn ready(verdict: Verdict) -> Ready {
    verdict.expect("ready")
}

fn cannot(verdict: Verdict) -> Refusal {
    let no = verdict.expect_err("refused");
    assert!(!no.unknown, "{no:?}");
    no
}

fn unknown(verdict: Verdict) -> Refusal {
    let no = verdict.expect_err("unknown");
    assert!(no.unknown, "{no:?}");
    no
}

/// The hooks of a source without its layouts, for the small fixtures.
fn hooks_only(source: &Source) -> Source {
    Source {
        capability: source.capability,
        hooks: source.hooks,
        parts: source.parts,
        layouts: &[],
    }
}

/// One capability's hooks replaced by hand-made ones.
fn one_hook(program: &'static str, kind: AttachKind, targets: &'static [Target]) -> Source {
    Source {
        capability: COPY.capability,
        hooks: Box::leak(Box::new([Hook {
            program,
            kind,
            targets,
        }])),
        parts: &[],
        layouts: &[],
    }
}

#[test]
fn a_kernel_with_everything_runs_every_source() {
    let kernel = Kernel::new(&Types::full());
    for source in SOURCES {
        let got = ready(kernel.judge(source));
        assert_eq!(got.hooks, crate::platform::hooks::specs(source.hooks));
        let parts = source.parts.iter();
        let parts: Vec<_> = parts
            .map(|part| (part, crate::platform::hooks::specs(part.hooks)))
            .collect();
        assert_eq!(got.parts, parts);
        assert!(got.missing.is_empty() && got.copies.is_empty(), "{got:?}");
        assert_eq!(got.layouts.len(), source.layouts.len());
        match source.capability {
            CAP_OBJECT_LIFETIMES => assert_eq!(got.offsets, Offsets::Birth(400)),
            CAP_DMA_PATHS => {
                assert_eq!(got.offsets, Offsets::Dma([32, 24, 0, 0, 12, 32]));
            }
            "attempt-trace" | "bounce-callers" => {
                assert!(matches!(got.offsets, Offsets::Attempt(_)))
            }
            CAP_WRITEBACK_DELAY => assert_eq!(got.offsets, Offsets::Writeback([8, 56, 80])),
            _ => assert_eq!(got.offsets, Offsets::None),
        }
    }
}

#[test]
fn each_hook_needs_its_function_as_the_probe_reads_it() {
    for source in [&LIFECYCLE, &COPY, &LIFETIMES, &DMA] {
        for hook in source.hooks {
            let name = hook.first().name;
            // Alone, so that a second hook on the function cannot answer.
            let alone = Source {
                capability: source.capability,
                hooks: std::slice::from_ref(hook),
                parts: &[],
                layouts: &[],
            };
            let gone = Kernel::new(&Types::full().without(name));
            let no = cannot(gone.judge(&alone));
            assert!(
                no.reason.starts_with(&label(hook.kind, hook.first().name)),
                "{no:?}"
            );
            let types = Types::full().with(name, &format!("void {name}(unsigned int other)"));
            let no = cannot(Kernel::new(&types).judge(&alone));
            assert!(no.reason.contains("takes other arguments"), "{no:?}");
            // Not one function in the list of the tracer, or two.
            let kernel = Kernel::new(&Types::full());
            kernel.add(FILTER, &format!("{name}\n"));
            let no = cannot(kernel.judge(&alone));
            assert!(no.reason.contains("ambiguous (2"), "{no:?}");
            kernel.put(FILTER, "other\n");
            let no = cannot(kernel.judge(&alone));
            assert!(no.reason.contains("not listed in"), "{no:?}");
        }
    }
}

#[test]
fn the_end_of_a_copy_is_judged_too() {
    assert!(COPY.hooks.iter().any(|h| h.program == "mv_bounce_exit"));
    let no = cannot(
        Kernel::new(&Types::full().without("swiotlb_bounce")).judge(&one_hook(
            "mv_bounce_exit",
            AttachKind::FExit,
            &[Target {
                name: "swiotlb_bounce",
                signatures: &["void swiotlb_bounce(int a)"],
            }],
        )),
    );
    assert!(no.reason.starts_with("fexit:swiotlb_bounce: "), "{no:?}");
}

const TWO_NAMES: &[Target] = &[
    Target {
        name: "new_name",
        signatures: &["void new_name(int a)"],
    },
    Target {
        name: "swiotlb_bounce",
        signatures: &["void swiotlb_bounce(int a)"],
    },
];

#[test]
fn the_first_name_that_fits_reaches_the_loader() {
    let source = one_hook("mv_bounce", AttachKind::FEntry, TWO_NAMES);
    let old = || Types::full().with("swiotlb_bounce", "void swiotlb_bounce(int a)");
    let site = |types: &Types| {
        ready(Kernel::new(types).judge(&source)).hooks[0]
            .target_a
            .clone()
    };
    assert_eq!(site(&old()), "swiotlb_bounce");
    assert_eq!(
        site(&old().with("new_name", "void new_name(int a)")),
        "new_name"
    );
    assert_eq!(
        site(&old().with("new_name", "void new_name(char a)")),
        "swiotlb_bounce"
    );
    // None fits: the message names the one that exists, else the preferred.
    let reason = |types: &Types| cannot(Kernel::new(types).judge(&source)).reason;
    assert!(reason(&Types::full()).starts_with("fentry:swiotlb_bounce: this kernel's"));
    let none = Types::full().without("swiotlb_bounce");
    assert!(reason(&none).starts_with("fentry:new_name: "));
}

/// Judge in an SEV-SNP guest with the names of a file.
fn judge_named(kernel: &Kernel, source: &'static Source, file: &str) -> Result<Admitted, Refusal> {
    let reader = open_evidence_reader(kernel.dir.as_str()).expect("tree opens");
    let mut env = detect_environment(&reader);
    env.guest.tech = GuestType::SevSnp;
    env.guest.conflict.clear();
    env.hyperv.present = "absent".to_string();
    env.hyperv.conflict.clear();
    let clock = clock(true, false);
    let names = HookNames::parse(file.as_bytes()).expect("a file");
    let evidence = Evidence::new(&reader, &env, &clock).with_names(&names);
    let ready = judge(source, &evidence)?;
    let admitted = Admitted {
        sources: vec![(source, ready)],
        ..Admitted::default()
    };
    Ok(admitted)
}

fn said(admitted: &Admitted, file: &str) -> String {
    let names = HookNames::parse(file.as_bytes()).expect("a file");
    let item = admitted.hook_names(&names).expect("a file was given");
    assert_eq!(item.source, "hooks.names");
    item.interpretation
}

const SHARE: &str = "int set_memory_decrypted(unsigned long addr, int numpages)";

#[test]
fn a_renamed_function_is_hooked_under_the_name_of_the_file() {
    let share = SHARE.replace("set_memory_decrypted", "memory_share");
    let types = || Types::full().without("set_memory_decrypted");
    let kernel = Kernel::new(&types().with("memory_share", &share));
    let without = cannot(kernel.judge(&LIFETIMES)).reason;
    assert!(
        without.ends_with("set_memory_decrypted absent from this kernel"),
        "{without}"
    );

    let file = r#"{"set_memory_decrypted": ["gone", "memory_share"]}"#;
    let got = judge_named(&kernel, &LIFETIMES, file).expect("runs");
    let ready = &got.sources[0].1;
    let sites = ready
        .hooks
        .iter()
        .chain(ready.parts.iter().flat_map(|(_, sites)| sites));
    let at: Vec<_> = sites
        .map(|s| (s.program.as_str(), s.target_a.as_str()))
        .collect();
    for program in ["mv_lt_dec_exit", "mv_lt_dec_enter", "mv_lt_dec_name"] {
        assert!(at.contains(&(program, "memory_share")), "{at:?}");
    }
    assert!(at.contains(&("mv_lt_enc_exit", "set_memory_encrypted")));
    let want = "names from a file: set_memory_decrypted is memory_share here";
    assert_eq!(said(&got, file), want);
    let more = r#"{"set_memory_decrypted": ["memory_share"], "dma_map_phys": ["x"]}"#;
    let unused = format!("{want}; not used: dma_map_phys");
    assert_eq!(said(&got, more), unused);
    assert!(got.gaps().is_empty(), "{:?}", got.gaps());
    assert_eq!(got.hook_names(&HookNames::default()), None);

    // No name that is there: the refusal says that the file did not help.
    let no = judge_named(&kernel, &LIFETIMES, r#"{"set_memory_decrypted": ["gone"]}"#);
    let no = no.expect_err("refused").reason;
    let want = "function set_memory_decrypted absent from this kernel, nor any name of --hooks";
    assert!(no.ends_with(want), "{no}");

    // Another shape is no candidate, and the refusal names it.
    let other = Kernel::new(&types().with("memory_share", "int memory_share(int a)"));
    let no = judge_named(&other, &LIFETIMES, file)
        .expect_err("refused")
        .reason;
    assert!(
        no.contains("fentry:memory_share: this kernel's")
            || no.contains("fexit:memory_share: this kernel's"),
        "{no}"
    );
    // One that cannot be traced is refused too.
    let text = std::fs::read_to_string(kernel.dir.path().join(FILTER)).expect("list");
    kernel.put(FILTER, text.replace("memory_share\n", ""));
    let no = judge_named(&kernel, &LIFETIMES, file)
        .expect_err("refused")
        .reason;
    assert!(no.contains("memory_share not listed"), "{no}");
}

#[test]
fn a_file_cannot_hide_a_function_that_this_kernel_has() {
    // The same arguments, and no conversion at all.
    let other = SHARE.replace("set_memory_decrypted", "set_memory_ro");
    let kernel = Kernel::new(&Types::full().with("set_memory_ro", &other));
    let file = r#"{"set_memory_decrypted": ["set_memory_ro"]}"#;
    let no = judge_named(&kernel, &LIFETIMES, file)
        .expect_err("refused")
        .reason;
    assert!(
        no.contains("this kernel has set_memory_decrypted too"),
        "{no}"
    );
    // A name that does not fit leaves the usual one.
    let file = r#"{"set_memory_decrypted": ["gone"]}"#;
    let got = judge_named(&kernel, &LIFETIMES, file).expect("runs");
    let want = "names from a file: none is used here; not used: set_memory_decrypted";
    assert_eq!(said(&got, file), want);

    // Also when it cannot be traced, or only a copy of it is left.
    let share = SHARE.replace("set_memory_decrypted", "memory_share");
    let types = Types::full()
        .without("set_memory_decrypted")
        .with("memory_share", &share);
    let named = r#"{"set_memory_decrypted": ["memory_share"]}"#;
    for form in ["set_memory_decrypted", "set_memory_decrypted.constprop.0"] {
        let kernel = Kernel::new(&types);
        assert!(judge_named(&kernel, &LIFETIMES, named).is_ok());
        kernel.add("proc/kallsyms", &format!("0 t {form}\n"));
        let no = judge_named(&kernel, &LIFETIMES, named).expect_err("refused");
        let want = format!("this kernel has {form} too");
        assert!(no.reason.contains(&want), "{}", no.reason);
    }
    let kernel = Kernel::new(&types);
    kernel.remove("proc/kallsyms");
    let no = judge_named(&kernel, &LIFETIMES, named).expect_err("refused");
    assert!(no.unknown && no.reason.contains("/proc/kallsyms"), "{no:?}");

    let unmap = DMA_UNMAP.replace("dma_unmap_page_attrs", "dma_map_other");
    let kernel = Kernel::new(&Types::full().with("dma_map_other", &unmap));
    let file = r#"{"dma_unmap_page_attrs": ["dma_map_other"]}"#;
    let no = judge_named(&kernel, &DMA, file).expect_err("refused");
    let want = "this kernel has dma_unmap_page_attrs too";
    assert!(no.reason.contains(want), "{}", no.reason);

    // A copy of the new one is named with the function of the table.
    let types = Types::full().without("dma_unmap_page_attrs");
    let kernel = Kernel::new(&types.with("dma_map_other", &unmap));
    kernel.add("proc/kallsyms", "0 t dma_map_other.part.0\n");
    let gaps = judge_named(&kernel, &DMA, file).expect("runs").gaps();
    assert_eq!((gaps.len(), gaps[0].source.as_str()), (1, SECOND_COPY));
    let copy = "a copy of dma_map_other, in place of dma_unmap_page_attrs, (dma_map_other.part.0)";
    assert!(gaps[0].interpretation.contains(copy), "{gaps:?}");
}

const DMA_UNMAP: &str = "void dma_unmap_page_attrs(struct device *dev, dma_addr_t addr, size_t size, enum dma_data_direction dir, unsigned long attrs)";

#[test]
fn a_name_of_the_file_makes_a_part_missing_and_not_pointless() {
    let types = Types::full()
        .without("dma_map_phys")
        .without("dma_unmap_phys")
        .with("dma_map_new", "int dma_map_new(int a)");
    let kernel = Kernel::new(&types);
    let missing = |file: &str| {
        let got = judge_named(&kernel, &DMA, file).expect("runs");
        got.sources[0].1.missing.len()
    };
    assert_eq!(missing(r#"{"dma_map_phys": ["gone"]}"#), 0);
    assert_eq!(missing(r#"{"dma_map_phys": ["dma_map_new"]}"#), 1);
}

#[test]
fn a_module_can_have_the_name_of_the_file() {
    let source = &DMA;
    let queue = "bool virtqueue_kick(struct virtqueue *vq)";
    let kick = queue.replace("virtqueue_kick", "virtqueue_ring_bell");
    let types = Types::full()
        .without("virtqueue_kick")
        .with("virtqueue_ring_bell", &kick);
    let file = r#"{"virtqueue_kick": ["virtqueue_ring_bell"]}"#;
    let kernel = Kernel::new(&types);
    let text = std::fs::read_to_string(kernel.dir.path().join(FILTER)).expect("list");
    kernel.put(
        FILTER,
        text.replace(
            "virtqueue_ring_bell\n",
            "virtqueue_ring_bell [virtio_ring]\n",
        ),
    );
    let names = HookNames::parse(file.as_bytes()).expect("a file");
    let text = std::fs::read_to_string(kernel.dir.path().join(FILTER)).expect("list");
    let part = source.parts[0].hooks.iter();
    let hook = part
        .clone()
        .find(|hook| hook.first().name == "virtqueue_kick");
    let found = module_of(&text, hook.expect("a hook"), &names).expect("one");
    assert_eq!(found, Some("virtio_ring"));
}

#[test]
fn each_layout_is_checked_in_presence_kind_and_size() {
    for source in SOURCES {
        for row in source.layouts {
            let without = |other: Option<&'static str>| {
                let mut types = Types::full();
                match row.item {
                    Item::Field(name) => {
                        let at = types
                            .fields
                            .iter()
                            .position(|f| (f.0, f.1) == (row.owner, name));
                        let field = types.fields.remove(at.expect("field"));
                        if let Some(ty) = other {
                            types.fields.push((field.0, field.1, ty, field.3));
                        }
                    }
                    Item::Enumerator(name) => types.enumerators.retain(|have| *have != name),
                    Item::Type => types.fields.retain(|f| f.0 != row.owner),
                }
                Kernel::new(&types).judge(source)
            };
            let missing = without(None);
            if row.optional {
                ready(missing);
            } else {
                assert_eq!(cannot(missing).code, "layout-missing", "{row:?}");
            }
            if matches!(row.item, Item::Field(_)) {
                let kind = if row.kind == "ptr" {
                    "unsigned long"
                } else {
                    "void *"
                };
                assert_eq!(cannot(without(Some(kind))).code, "layout-kind", "{row:?}");
                if row.kind == "int" {
                    let size = if row.bits == 32 {
                        "unsigned long"
                    } else {
                        "unsigned int"
                    };
                    assert_eq!(cannot(without(Some(size))).code, "layout-size", "{row:?}");
                }
            }
        }
    }
}

#[test]
fn a_layout_binds_only_its_own_source() {
    let mut types = Types::full();
    types.fields.retain(|f| f.0 != "io_tlb_pool");
    let kernel = Kernel::new(&types);
    cannot(kernel.judge(&COPY));
    ready(kernel.judge(&LIFECYCLE));
}

#[test]
fn the_small_fixtures_get_the_verdicts_they_had() {
    let maps = hooks_only(&LIFECYCLE);
    let caps = capabilities_fixture;
    let one = |name| one_hook("mv_map_result", AttachKind::FExit, name);
    let old_only: &[Target] = &[Target {
        name: "swiotlb_tbl_map_single",
        signatures: &[
            "phys_addr_t swiotlb_tbl_map_single(struct device *dev, phys_addr_t orig_addr, size_t mapping_size, unsigned int alloc_align_mask, enum dma_data_direction dir, unsigned long attrs)",
        ],
    }];
    // Both forms of the function, and other parameter names.
    for root in [
        caps("kernel-38"),
        caps("kernel-38-73"),
        gate_fixture("sig-rename"),
    ] {
        ready(fixture(&root, &maps));
    }
    ready(fixture(&caps("kernel-38"), &one(old_only)));
    assert_eq!(
        cannot(fixture(&caps("kernel-38-73"), &one(old_only))).reason,
        "fexit:swiotlb_tbl_map_single: this kernel's function takes other arguments \
         or returns another type, so this source cannot run here \
         (live: phys_addr_t (struct device *dev, \
         phys_addr_t orig_addr, size_t mapping_size, \
         unsigned int alloc_align_mask, \
         enum dma_data_direction dir, unsigned long *attrs))"
    );
    let no = cannot(fixture(&gate_fixture("sig-swap"), &maps));
    assert_eq!(no.code, "signature-mismatch");
    let no = cannot(fixture(&gate_fixture("sig-width"), &maps));
    assert_eq!(no.code, "signature-width");
    assert_eq!(
        no.reason,
        "fexit:swiotlb_tbl_map_single: this kernel's function takes other arguments \
         (size_t has 32 bits, not 64), so this source cannot run here"
    );
    assert!(
        cannot(fixture(&caps("missing-btf"), &maps))
            .reason
            .starts_with("no BTF visible: ")
    );
    assert_eq!(
        unknown(fixture(&caps("kernel-6.8"), &maps)).code,
        "btf-malformed"
    );
    assert_eq!(
        unknown(fixture(&gate_fixture("btf-split"), &maps)).code,
        "btf-split"
    );
}

#[test]
fn a_narrow_size_type_refuses() {
    let mut types = Types::full();
    types.size_t_bits = 32;
    let kernel = Kernel::new(&types);
    assert_eq!(cannot(kernel.judge(&LIFECYCLE)).code, "signature-width");
    let no = cannot(kernel.judge(&DMA));
    assert!(no.reason.contains("size_t has 32 bits"), "{no:?}");
}

#[test]
fn signatures_differ_by_count_and_by_return_type() {
    for other in [
        "void set_memory_decrypted(unsigned long addr, int numpages)",
        "int set_memory_decrypted(unsigned long addr)",
        "int set_memory_decrypted(unsigned long addr, int numpages, int more)",
        "int set_memory_decrypted(int numpages, unsigned long addr)",
    ] {
        let types = Types::full().with("set_memory_decrypted", other);
        let no = cannot(Kernel::new(&types).judge(&LIFETIMES));
        assert!(
            no.reason.contains("takes other arguments"),
            "{other}: {no:?}"
        );
        assert_eq!(no.code, LIFETIMES_NOT_AVAILABLE);
    }
}

#[test]
fn the_tracepoint_needs_its_id_and_the_format_the_probe_reads() {
    let kernel = Kernel::new(&Types::full());
    kernel.remove(&format!("{SITE}/id"));
    let no = cannot(kernel.judge(&ATTEMPT));
    assert_eq!(no.reason, "tracepoint swiotlb:swiotlb_bounced id absent");
    kernel.put(&format!("{SITE}/format"), "name: swiotlb_bounced\n");
    let no = cannot(kernel.judge(&ATTEMPT));
    assert!(no.reason.starts_with("layout: "), "{no:?}");
    assert_eq!(no.code, "layout-missing");
    kernel.remove(&format!("{SITE}/format"));
    let no = cannot(kernel.judge(&ATTEMPT));
    let want = format!("format unreadable: /{SITE}/format: absent");
    assert_eq!(no.reason, want);
    // The other sources never look at it.
    ready(kernel.judge(&COPY));
}

#[test]
fn the_writeback_probe_reads_its_fields_where_they_are() {
    let kernel = Kernel::new(&Types::full());
    let with = |fields: &[(&str, &str, u32, u32)]| {
        kernel.put(&format!("{WRITES}/format"), format_of(fields));
        kernel.judge(&WRITEBACK)
    };
    // Linux 7.4 has another order.
    let mut later = WRITE_FIELDS.to_vec();
    (later[2].1, later[4].2, later[5].2, later[7].2) = ("u64", 64, 72, 80);
    (later[3].2, later[6].2) = (56, 88);
    assert_eq!(ready(with(&later)).offsets, Offsets::Writeback([8, 64, 80]));
    // Enterprise Linux 9 has 4 more bytes before the event: the name starts there.
    let mut longer = WRITE_FIELDS.to_vec();
    longer[1].2 = 12;
    longer[2..].iter_mut().for_each(|field| field.2 += 8);
    assert_eq!(
        ready(with(&longer)).offsets,
        Offsets::Writeback([12, 64, 88])
    );
    for (at, field, want) in [
        (1, ("title[32]", "char", 8, 32), "missing field name[32]"),
        (1, ("name[16]", "char", 8, 16), "missing field name[32]"),
        (
            4,
            ("since", "unsigned long", 56, 8),
            "missing field dirtied_when",
        ),
        (
            4,
            ("dirtied_when", "unsigned int", 56, 4),
            "field dirtied_when: want unsigned long of 8 bytes, live unsigned int of 4",
        ),
        (
            7,
            ("written", "unsigned long", 80, 8),
            "missing field wrote",
        ),
        (
            7,
            ("wrote", "unsigned long", 56, 8),
            "field wrote overlaps another one",
        ),
        (
            7,
            ("wrote", "unsigned long", 84, 8),
            "field wrote: unusable place 84",
        ),
        (
            7,
            ("wrote", "unsigned long", 0, 8),
            "field wrote: unusable place 0",
        ),
        (
            7,
            ("wrote", "unsigned long", 128, 8),
            "field wrote: unusable place 128",
        ),
        (
            7,
            ("wrote", "unsigned long", 9999999, 8),
            "field wrote: unusable place 9999999",
        ),
    ] {
        let mut fields = WRITE_FIELDS;
        fields[at] = field;
        let no = cannot(with(&fields));
        assert_eq!(no.reason, format!("layout: {want}"));
        assert_eq!(no.code, "layout-missing");
        assert!(!no.fix.is_empty());
    }
    ready(with(&WRITE_FIELDS));
    kernel.remove(&format!("{WRITES}/id"));
    let no = cannot(kernel.judge(&WRITEBACK));
    let want = "tracepoint writeback:writeback_single_inode id absent";
    assert_eq!((no.reason.as_str(), no.unknown), (want, false));
    kernel.remove(&format!("{WRITES}/format"));
    let no = cannot(kernel.judge(&WRITEBACK));
    assert_eq!(
        no.reason,
        format!("format unreadable: /{WRITES}/format: absent")
    );
    // The other sources never look at it.
    ready(kernel.judge(&ATTEMPT));
}

#[test]
fn attempts_need_neither_type_data_nor_function_tracing() {
    let kernel = Kernel::new(&Types::full());
    kernel.remove(VMLINUX);
    kernel.remove(FILTER);
    kernel.put("proc/sys/kernel/ftrace_enabled", "0\n");
    ready(kernel.judge(&ATTEMPT));
    for source in [&LIFECYCLE, &COPY, &LIFETIMES, &DMA] {
        let no = cannot(kernel.judge(source));
        assert!(no.reason.starts_with("no BTF visible: "), "{no:?}");
    }
}

#[test]
fn function_tracing_must_be_on_and_listed() {
    let kernel = Kernel::new(&Types::full());
    for source in [&LIFECYCLE, &COPY, &LIFETIMES, &DMA] {
        kernel.put("proc/sys/kernel/ftrace_enabled", "0\n");
        let no = cannot(kernel.judge(source));
        assert!(no.reason.contains("ftrace_enabled is 0"), "{no:?}");
        kernel.put("proc/sys/kernel/ftrace_enabled", "many\n");
        let no = unknown(kernel.judge(source));
        assert!(no.reason.contains("ftrace_enabled unreadable"), "{no:?}");
        kernel.put("proc/sys/kernel/ftrace_enabled", "1\n");
    }
    kernel.remove(FILTER);
    let no = cannot(kernel.judge(&COPY));
    assert!(
        no.reason.starts_with("available_filter_functions absent"),
        "{no:?}"
    );
}

#[test]
fn the_kernel_gate_decides_first() {
    let kernel = Kernel::new(&Types::full());
    kernel.put(
        "sys/kernel/security/lockdown",
        "none integrity [confidentiality]\n",
    );
    kernel.remove(VMLINUX);
    for source in SOURCES {
        let no = cannot(kernel.judge(source));
        assert_eq!(no.code, "lockdown-confidentiality");
        assert!(!no.fix.is_empty());
    }
    let kernel = Kernel::new(&Types::full());
    let no = cannot(kernel.judge_as(&ATTEMPT, |env| env.kernel.arch = "aarch64".to_string()));
    assert!(no.reason.contains("aarch64"), "{no:?}");
}

#[test]
fn a_copy_of_a_conversion_function_refuses() {
    let kernel = Kernel::new(&Types::full());
    kernel.add("proc/kallsyms", "0 t set_memory_encrypted.constprop.0\n");
    let no = cannot(kernel.judge(&LIFETIMES));
    assert!(
        no.reason.contains("set_memory_encrypted.constprop.0"),
        "{no:?}"
    );
    kernel.remove("proc/kallsyms");
    let no = unknown(kernel.judge(&LIFETIMES));
    assert!(no.reason.contains("/proc/kallsyms"), "{no:?}");
    ready(kernel.judge(&DMA));
}

#[test]
fn the_offsets_must_be_there_and_usable() {
    let mut types = Types::full();
    types.fields.retain(|f| f.0 != "task_struct");
    let no = cannot(Kernel::new(&types).judge(&LIFETIMES));
    assert!(no.reason.contains("offsets unavailable"), "{no:?}");
    assert!(no.reason.contains("start_boottime"), "{no:?}");
    types
        .fields
        .push(("task_struct", "start_boottime", "unsigned long", 0));
    let no = cannot(Kernel::new(&types).judge(&LIFETIMES));
    assert!(no.reason.ends_with("start_boottime unusable"), "{no:?}");
}

/// The loaders check these too, and a refusal there would come after
/// `doctor` said yes.
#[test]
fn what_the_loaders_read_is_judged_first() {
    let mut types = Types::full();
    types.fields.retain(|f| f.1 != "pad_slots");
    let kernel = Kernel::new(&types);
    let no = cannot(kernel.judge(&COPY));
    assert!(no.reason.contains("copy-length rule"), "{no:?}");
    assert_eq!(no.code, "layout-kind");
    ready(kernel.judge(&LIFECYCLE));
    let mut types = Types::full();
    let slots = types.fields.iter_mut().find(|f| f.1 == "slots").unwrap();
    slots.2 = "struct io_tlb_mem *";
    let no = cannot(Kernel::new(&types).judge(&COPY));
    assert!(no.reason.contains("points at io_tlb_mem"), "{no:?}");
    let mut types = Types::full();
    types.enumerators.swap(1, 2);
    let kernel = Kernel::new(&types);
    let no = cannot(kernel.judge(&LIFECYCLE));
    assert!(no.reason.contains("DMA_TO_DEVICE is 2"), "{no:?}");
    assert_eq!(no.code, "layout-kind");
    // The copy probe reads the values, it does not assume them.
    ready(kernel.judge(&COPY));
}

/// The names of the parts that record, and of those that do not.
fn parts(got: &Ready) -> (Vec<&str>, Vec<&str>) {
    let there = got.parts.iter().map(|(part, _)| part.name).collect();
    let missing = got.missing.iter().map(|(part, _)| part.name).collect();
    (there, missing)
}

#[test]
fn a_missing_part_does_not_stop_its_source() {
    for part in DMA.parts {
        let own = part.hooks.iter().map(|hook| hook.first().name);
        // The marks of the direct maps sit on functions that the source needs.
        let needed = |name: &str| DMA.hooks.iter().any(|hook| hook.first().name == name);
        let mut own: Vec<&str> = own.filter(|name| !needed(name)).collect();
        own.dedup();
        for name in own {
            let other = Types::full().with(name, &format!("void {name}(unsigned int other)"));
            let unlisted = Kernel::new(&Types::full());
            let list = std::fs::read_to_string(unlisted.dir.path().join(FILTER)).expect("list");
            let list: Vec<&str> = list.lines().filter(|line| *line != name).collect();
            unlisted.put(FILTER, list.join("\n") + "\n");
            for (kernel, why) in [
                (Kernel::new(&other), "takes other arguments"),
                (unlisted, "not listed in"),
            ] {
                let got = ready(kernel.judge(&DMA));
                let (there, missing) = parts(&got);
                assert_eq!(missing, [part.name], "{name}");
                // One that only adds to it goes with it.
                let with = DMA.parts.iter().filter(|p| p.adds_to == Some(part.name));
                assert_eq!(there.len(), DMA.parts.len() - 1 - with.count());
                assert_eq!(got.hooks.len(), DMA.hooks.len());
                assert!(got.missing[0].1.contains(why), "{:?}", got.missing);
            }
            let got = ready(Kernel::new(&Types::full().without(name)).judge(&DMA));
            if part.counts == [name] {
                // Without its only function there is nothing to count.
                assert!(got.missing.is_empty(), "{:?}", got.missing);
            } else {
                assert_eq!(parts(&got).1, [part.name], "{name}");
                assert!(got.missing[0].1.contains(name), "{:?}", got.missing);
            }
        }
    }
    // So do the offsets that only its probes read.
    for (owner, member, part) in [
        ("virtqueue", "vdev", "virtio queues"),
        ("scatterlist", "length", "scatter-gather maps"),
    ] {
        let mut types = Types::full();
        types.fields.retain(|f| (f.0, f.1) != (owner, member));
        let got = ready(Kernel::new(&types).judge(&DMA));
        assert_eq!(parts(&got).1, [part]);
        assert!(got.missing[0].1.contains(member), "{:?}", got.missing);
    }
}

const RING: &str = "sys/kernel/btf/virtio_ring";

/// A kernel whose virtio is in modules: virtqueue_notify in one, the rest in
/// another one, with the layouts of the queues.
fn kernel_with_virtio_modules() -> Kernel {
    let virtio = |name: &str| name.contains("virtqueue");
    let queue = |owner: &str| matches!(owner, "virtqueue" | "virtio_device");
    let mut types = Types::full();
    types.functions.retain(|f| !virtio(&f.0));
    types.fields.retain(|f| !queue(f.0));
    let kernel = Kernel::new(&types);
    for (module, notify) in [("virtio_ring", false), ("virtio_other", true)] {
        let mut own = Types::full();
        own.functions
            .retain(|f| virtio(&f.0) && (f.0 == "virtqueue_notify") == notify);
        own.fields.retain(|f| queue(f.0));
        kernel.put(&format!("sys/kernel/btf/{module}"), own.split(&types));
        for (name, ..) in &own.functions {
            kernel.add(FILTER, &format!("{name} [{module}]\n"));
            let line = format!("0 t {name}\t[{module}]\n0 r __ksymtab_{name}\t[{module}]\n");
            kernel.add("proc/kallsyms", &line);
        }
    }
    kernel
}

#[test]
fn queues_of_a_loaded_module_are_hooked_there() {
    let kernel = kernel_with_virtio_modules();
    kernel.add(
        "proc/kallsyms",
        "0 t virtqueue_kick.part.0\t[virtio_ring]\n",
    );
    let got = ready(kernel.judge(&DMA));
    assert!(got.missing.is_empty(), "{:?}", got.missing);
    let (part, sites) = &got.parts[0];
    assert_eq!(part.name, "virtio queues");
    assert_eq!(sites.len(), part.hooks.len());
    for site in sites {
        let want = match site.target_a.as_str() {
            "virtqueue_notify" => "virtio_other",
            _ => "virtio_ring",
        };
        assert_eq!(site.module.as_deref(), Some(want), "{site:?}");
    }
    // The layouts are only in the module: 256, 192 and 0 bits.
    let Offsets::Dma(offsets) = got.offsets else {
        panic!("{:?}", got.offsets);
    };
    assert_eq!(offsets[..3], [32, 24, 0]);
    let copy = ("virtqueue_kick", "virtqueue_kick.part.0");
    assert_eq!(got.copies, [(copy.0.to_string(), copy.1.to_string())]);
    // Everything else stays in the kernel image.
    let others = got.hooks.iter().chain(&got.parts[1].1);
    assert!(others.into_iter().all(|site| site.module.is_none()));
}

#[test]
fn the_kernel_image_comes_before_a_module() {
    let kernel = Kernel::new(&Types::full());
    kernel.add(
        FILTER,
        "virtqueue_kick [other]\ndma_map_page_attrs [other]\n",
    );
    let got = ready(kernel.judge(&DMA));
    assert!(got.missing.is_empty(), "{:?}", got.missing);
    assert!(got.parts[0].1.iter().all(|site| site.module.is_none()));
    // Also when only its type data lacks the function.
    let kernel = Kernel::new(&Types::full().without("virtqueue_kick"));
    kernel.add(FILTER, "virtqueue_kick\nvirtqueue_kick [other]\n");
    kernel.add("proc/kallsyms", "0 T virtqueue_kick\n");
    let got = ready(kernel.judge(&DMA));
    assert!(
        got.missing[0].1.contains("present but not in BTF"),
        "{got:?}"
    );
    // Only the queues can be in a module: this is another function.
    let kernel = Kernel::new(&Types::full().without("dma_map_sg_attrs"));
    kernel.add(FILTER, "dma_map_sg_attrs [other]\n");
    assert_eq!(parts(&ready(kernel.judge(&DMA))).1, ["scatter-gather maps"]);
}

#[test]
fn a_virtio_module_that_cannot_be_hooked_leaves_the_queues_out() {
    let hook = "fexit:virtqueue_get_buf: ";
    let change = |edit: &dyn Fn(&Kernel)| {
        let kernel = kernel_with_virtio_modules();
        edit(&kernel);
        let got = ready(kernel.judge(&DMA));
        assert_eq!(parts(&got).1, ["virtio queues"]);
        got.missing[0].1.clone()
    };
    let other = Types::full();
    assert_eq!(
        change(&|kernel| kernel.remove(RING)),
        "the module virtio_ring has no type data (/sys/kernel/btf/virtio_ring)"
    );
    assert_eq!(
        change(&|kernel| kernel.put(RING, &other.bytes()[..40])),
        "the type data of the module virtio_ring: BTF sections out of range"
    );
    assert_eq!(
        change(&|kernel| kernel.add(FILTER, "virtqueue_get_buf [second]\n")),
        format!("{hook}hook virtqueue_get_buf ambiguous (2 available_filter_functions lines)")
    );
    assert_eq!(
        change(&|kernel| {
            let from = kernel.dir.path().join("sys/kernel/btf/virtio_other");
            kernel.put(RING, std::fs::read(from).expect("module"));
        }),
        format!(
            "{hook}function virtqueue_get_buf is not in the type data of the module \
             virtio_ring"
        )
    );
}

#[test]
fn queues_count_without_the_hooks_of_their_creation() {
    let kernel = Kernel::new(&Types::full().without("vring_create_virtqueue"));
    let got = ready(kernel.judge(&DMA));
    let (there, missing) = parts(&got);
    assert_eq!(missing, ["new virtio queues"]);
    assert!(there.contains(&"virtio queues"));
}

#[test]
fn virtio_that_is_not_loaded_leaves_the_queues_out() {
    let mut types = Types::full();
    types.functions.retain(|f| !f.0.contains("virtqueue"));
    let kernel = Kernel::new(&types);
    let got = ready(kernel.judge(&DMA));
    assert_eq!(parts(&got).1, ["virtio queues"]);
    let gaps = Admitted {
        sources: vec![(&DMA, got)],
        ..Admitted::default()
    };
    let gaps: Vec<_> = gaps
        .gaps()
        .into_iter()
        .map(|g| (g.source, g.interpretation))
        .collect();
    let want = "dma-paths: virtio queues are not counted: fexit:virtqueue_get_buf: virtio is \
                not in the kernel image, and its module virtio_ring was not loaded at the start \
                (no virtqueue_get_buf)";
    assert_eq!(gaps, [(NOT_COUNTED.to_string(), want.to_string())]);
}

#[test]
fn direct_maps_are_missing_only_where_the_kernel_has_them() {
    let got = ready(Kernel::new(&Types::full().without("dma_unmap_phys")).judge(&DMA));
    assert_eq!(parts(&got).1, ["direct maps"]);
    assert!(got.unrecorded.is_empty(), "{:?}", got.unrecorded);
    let older = Types::full()
        .without("dma_unmap_phys")
        .without("dma_map_phys")
        .without("dma_alloc_attrs_node")
        .without("virtqueue_add_inbuf_cache_clean");
    let got = ready(Kernel::new(&older).judge(&DMA));
    assert_eq!(
        parts(&got),
        (
            vec![
                "virtio queues",
                "scatter-gather maps",
                "new virtio queues",
                "buffers that drivers map for a virtio queue"
            ],
            vec![]
        )
    );
    assert!(got.unrecorded.is_empty(), "{:?}", got.unrecorded);
    let got = ready(Kernel::new(&Types::full()).judge(&DMA));
    assert!(got.unrecorded.is_empty(), "{:?}", got.unrecorded);
}

#[test]
fn a_copy_of_another_function_is_only_named() {
    let kernel = Kernel::new(&Types::full());
    kernel.add(
        "proc/kallsyms",
        "0 t dma_buf_detach.part.0\n0 t swiotlb_bounce.cold\n0 t swiotlb_map.isra.0\t[other]\n",
    );
    for source in [&LIFECYCLE, &COPY, &DMA, &LIFETIMES] {
        assert!(ready(kernel.judge(source)).copies.is_empty());
    }
    kernel.add(
        "proc/kallsyms",
        "0 t swiotlb_bounce.constprop.0\n0 t dma_map_sg_attrs.part.0\n",
    );
    let copies = |source| ready(kernel.judge(source)).copies;
    assert!(copies(&LIFECYCLE).is_empty());
    let pair = |function: &str, copy: &str| (function.to_string(), copy.to_string());
    let bounce = pair("swiotlb_bounce", "swiotlb_bounce.constprop.0");
    assert_eq!(copies(&COPY), [bounce]);
    assert_eq!(
        copies(&DMA),
        [pair("dma_map_sg_attrs", "dma_map_sg_attrs.part.0")]
    );
}

#[test]
fn conversions_need_an_identified_guest() {
    let kernel = Kernel::new(&Types::full());
    let judged = |tech: &str, conflict: &str, hyperv: [&str; 3]| {
        kernel.judge_as(&LIFETIMES, |env| {
            env.guest.tech = GuestType::parse(tech).expect("guest type");
            env.guest.conflict = conflict.to_string();
            env.hyperv.present = hyperv[0].to_string();
            env.hyperv.paravisor = hyperv[1].to_string();
            env.hyperv.conflict = hyperv[2].to_string();
        })
    };
    let absent = ["absent", "unknown", ""];
    for tech in ["sev", "sev-es", "sev-snp", "tdx"] {
        ready(judged(tech, "", absent));
        // Without a name for the platform the recording would leave them out.
        let no = unknown(judged(tech, "", ["unknown", "unknown", ""]));
        assert_eq!(no.code, "guest-unknown");
        assert!(no.reason.contains("Hyper-V"), "{no:?}");
        let no = cannot(judged(tech, "two signs", absent));
        assert_eq!(no.code, GUEST_SIGNS_CONFLICT);
        for present in ["absent", "present"] {
            let no = cannot(judged(tech, "", [present, "unknown", "two signs"]));
            assert_eq!(no.code, GUEST_SIGNS_CONFLICT);
            // It is a reason, nobody can do anything about it.
            assert!(
                no.reason.ends_with(": two signs") && no.fix.is_empty(),
                "{no:?}"
            );
        }
    }
    for tech in ["none", "unknown"] {
        let no = cannot(judged(tech, "", absent));
        assert_eq!(no.code, GUEST_NOT_SUPPORTED);
        assert!(
            no.reason
                .starts_with("needs an AMD SEV or Intel TDX guest, or an isolated one on Hyper-V")
        );
        assert!(!no.fix.is_empty(), "{tech}");
    }
    // The statement of Hyper-V is enough where the kernel names no type.
    let stated = |kind: &str, conflict: &str| {
        kernel.judge_as(&LIFETIMES, |env: &mut EnvironmentEvidence| {
            env.guest.tech = GuestType::Unknown;
            env.guest.conflict = conflict.to_string();
            env.hyperv.present = "present".to_string();
            env.hyperv.isolation = kind.to_string();
            env.hyperv.isolation_stated = true;
        })
    };
    for kind in ["vbs", "sev-snp", "tdx"] {
        ready(stated(kind, ""));
        assert_eq!(cannot(stated(kind, "two signs")).code, GUEST_NOT_SUPPORTED);
    }
    // The kernel speaks before the guest, and no other source asks for one.
    let bare = Kernel::new(&Types::full().without("set_memory_decrypted"));
    let ordinary = |env: &mut EnvironmentEvidence| env.guest.tech = GuestType::None;
    let no = cannot(bare.judge_as(&LIFETIMES, ordinary));
    assert_eq!(no.code, LIFETIMES_NOT_AVAILABLE);
    for source in [&ATTEMPT, &LIFECYCLE, &COPY, &DMA] {
        ready(kernel.judge_as(source, ordinary));
    }
}

fn hyperv_guest(paravisor: &str) {
    let kernel = Kernel::new(&Types::full());
    for tech in ["sev-snp", "tdx"] {
        let judged = |isolation: &str| {
            kernel.judge_as(&LIFETIMES, |env| {
                env.guest.tech = GuestType::parse(tech).expect("guest type");
                env.guest.conflict = String::new();
                env.hyperv.present = "present".to_string();
                env.hyperv.isolation = isolation.to_string();
                env.hyperv.paravisor = paravisor.to_string();
                env.hyperv.conflict = String::new();
                // What a real guest gives: nobody asserts it.
                env.hyperv.asserted = false;
            })
        };
        ready(judged(tech));
        let no = unknown(judged("unknown"));
        assert!(no.reason.contains("how it isolates"), "{no:?}");
    }
}

#[test]
fn conversions_are_read_on_hyperv_with_a_paravisor() {
    hyperv_guest("present");
}

#[test]
fn conversions_are_read_on_hyperv_without_a_paravisor() {
    hyperv_guest("absent");
}

/// The answer to a request on this kernel: its capabilities, or the refusal.
fn request(
    kernel: &Kernel,
    caps: &[&str],
    clock: &TimensOut,
) -> Result<Vec<&'static str>, Refusal> {
    let reader = open_evidence_reader(kernel.dir.as_str()).expect("reader");
    let mut env = detect_environment(&reader);
    env.kernel.arch = "x86_64".to_string();
    env.guest.tech = GuestType::None;
    env.hyperv.present = "absent".to_string();
    let evidence = Evidence::new(&reader, &env, clock);
    let every = caps == ["io"];
    let caps = if every { &ALL[..] } else { caps };
    let caps: Vec<String> = caps.iter().map(|cap| cap.to_string()).collect();
    let admitted = judge_request(&caps, every, &evidence)?;
    // Whatever is left out is named.
    assert_eq!(admitted.gaps().len(), caps.len() - admitted.caps.len());
    Ok(admitted
        .sources
        .iter()
        .map(|(source, _)| source.capability)
        .collect())
}

const ALL: [&str; 3] = ["attempt-trace", "mapping-lifecycle", "copy-actual"];

#[test]
fn all_records_what_can_run_and_names_the_rest() {
    let fine = clock(true, false);
    let kernel = Kernel::new(&Types::full().without("swiotlb_bounce"));
    let got = request(&kernel, &["io"], &fine).expect("two run");
    assert_eq!(got, ALL[..2]);
    // Asked for by name it refuses, and the refusal says what works.
    let no = request(&kernel, &ALL, &fine).expect_err("named");
    assert!(no.reason.contains("swiotlb_bounce"), "{no:?}");
    assert_eq!(
        no.works,
        "without copy-actual: --capability attempt-trace,mapping-lifecycle"
    );
    let no = request(&kernel, &["copy-actual"], &fine).expect_err("alone");
    assert_eq!(no.works, "");
    // Nothing runs with a wrong clock, and nothing without the attempts.
    let no = request(&kernel, &["io"], &clock(true, true)).expect_err("clock");
    assert_eq!(no.works, "");
    kernel.remove(&format!("{SITE}/id"));
    let no = request(&kernel, &["io"], &fine).expect_err("no attempts");
    assert_eq!(no.works, "");
    let caps = ["attempt-trace", "mapping-lifecycle", "dma-paths"];
    let no = request(&kernel, &caps, &fine).expect_err("no attempts");
    let want = "without attempt-trace,mapping-lifecycle: --capability dma-paths";
    assert_eq!(no.works, want);
}

#[test]
fn attempts_need_no_type_data_beside_sources_that_do() {
    let kernel = Kernel::new(&Types::full());
    kernel.remove(VMLINUX);
    let fine = clock(true, false);
    assert_eq!(
        request(&kernel, &["io"], &fine).expect("one runs"),
        ALL[..1]
    );
}

#[test]
fn one_source_that_cannot_run_refuses_its_request() {
    let kernel = Kernel::new(&Types::full());
    let fine = clock(true, false);
    let all = ["attempt-trace", "mapping-lifecycle", "copy-actual"];
    assert_eq!(request(&kernel, &all, &fine).expect("runs"), all);
    let no = request(&kernel, &["census", "object-lifetimes"], &fine).expect_err("ordinary");
    assert_eq!(no.code, GUEST_NOT_SUPPORTED);
    kernel.remove(&format!("{SITE}/id"));
    let no = request(&kernel, &all, &fine).expect_err("no id");
    assert!(no.reason.contains("id absent"), "{no:?}");
}

#[test]
fn a_request_that_attaches_nothing_needs_the_gate_and_the_clock_only() {
    let bare = Kernel::new(&Types::full().without("set_memory_decrypted"));
    bare.remove(&format!("{SITE}/format"));
    let caps = ["census", "mapping-inventory", "exposure-context"];
    assert!(
        request(&bare, &caps, &clock(true, false))
            .expect("runs")
            .is_empty()
    );
    let no = request(&bare, &caps, &clock(true, true)).expect_err("shifted");
    assert!(
        no.reason.starts_with("time namespace offset present"),
        "{no:?}"
    );
}

#[test]
fn a_shifted_or_unproven_clock_refuses_every_source() {
    let kernel = Kernel::new(&Types::full());
    let judged =
        |source: &Source, clock: &TimensOut| judge_root(kernel.dir.as_str(), source, |_| {}, clock);
    for source in SOURCES {
        let no = cannot(judged(source, &clock(true, true)));
        assert!(
            no.reason.starts_with("time namespace offset present"),
            "{no:?}"
        );
        let no = unknown(judged(source, &clock(false, false)));
        assert!(
            no.reason.starts_with("time namespace unverifiable"),
            "{no:?}"
        );
    }
}

#[test]
fn the_loaders_attach_where_the_judge_found_the_hooks() {
    let site = |program: &str| vec![AttachSpec::new(program, AttachKind::FEntry, "f", "")];
    let mut kernel = AyaKernel::with_channels(vec![1], "s", "e", vec![2], true, vec![3], true);
    let mut lifetimes = NativeLifetimes::new();
    let mut dma = NativeDma::new();
    for source in SOURCES {
        let ready = Ready {
            hooks: site(source.capability),
            parts: vec![(&DMA.parts[0], site("part"))],
            missing: vec![(&DMA.parts[1], "why".to_string())],
            copies: Vec::new(),
            renamed: Vec::new(),
            offsets: match source.capability {
                CAP_OBJECT_LIFETIMES => Offsets::Birth(8),
                CAP_DMA_PATHS => Offsets::Dma([4; DMA_OFFSETS]),
                _ => Offsets::None,
            },
            layouts: Vec::new(),
            unrecorded: Vec::new(),
        };
        ready.hand_over(source, &mut kernel, &mut lifetimes, &mut dma);
    }
    assert_eq!(
        kernel.sites(),
        [CAP_ATTEMPT_TRACE, CAP_MAPPING_LIFECYCLE, CAP_COPY_ACTUAL].map(site)
    );
    assert_eq!(lifetimes.sites, site(CAP_OBJECT_LIFETIMES));
    assert_eq!(lifetimes.preflighted_offset, Some(8));
    assert_eq!(dma.sites, site(CAP_DMA_PATHS));
    assert_eq!(dma.parts, [(&DMA.parts[0], site("part"))]);
    assert_eq!(dma.missing, [(&DMA.parts[1], "why".to_string())]);
    assert_eq!(dma.preflighted_offsets, Some([4; DMA_OFFSETS]));
}

/// Some of these files take the kernel a second, so nothing reads them twice.
#[test]
fn the_large_files_of_the_kernel_are_read_once() {
    let kernel = Kernel::new(&Types::full().without("swiotlb_bounce"));
    let reader = open_evidence_reader(kernel.dir.as_str()).expect("tree opens");
    let env = detect_environment(&reader);
    let clock = clock(true, false);
    let evidence = Evidence::new(&reader, &env, &clock);
    let judged = || -> Vec<Verdict> {
        let sources = SOURCES.iter();
        sources.map(|source| judge_new(source, &evidence)).collect()
    };
    let before = judged();
    assert!(before.iter().any(Result::is_ok) && before.iter().any(Result::is_err));
    for file in [VMLINUX, FILTER, "proc/kallsyms"] {
        kernel.remove(file);
    }
    assert_eq!(judged(), before);
}
