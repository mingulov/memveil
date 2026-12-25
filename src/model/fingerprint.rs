// SPDX-License-Identifier: GPL-3.0-or-later
//! What identifies a guest between two recordings: platform, kernel and
//! configuration. No serial number, machine id, or anything random per boot.

use super::scan::{
    Scanner, array_is_empty, array_next, expect_colon, object_is_empty, object_next,
    parse_u64_field,
};
use super::sharing::{UNKNOWN, plain_module};
use super::validate::ValidationError;

/// Most module names, and most device types, one capture keeps.
pub const MAX_NAMES: usize = 1024;
/// The kernel settings kept, in this order. Nothing else is.
pub const OPTIONS: [&str; 4] = ["swiotlb", "mem_encrypt", "iommu", "kexec_load_disabled"];
/// Value of a kernel option that the command line does not name.
pub const NOT_SET: &str = "not-set";
/// Value of a setting that the running kernel does not have.
pub const NOT_PRESENT: &str = "not-present";
/// Hypervisors told apart; `none` is a machine without one.
pub const HYPERVISORS: [&str; 8] = [
    "none", "kvm", "hyper-v", "vmware", "xen", "tcg", "bhyve", "acrn",
];
/// CPU vendors told apart.
pub const VENDORS: [&str; 3] = ["AuthenticAMD", "GenuineIntel", "HygonGenuine"];
/// Longest option value kept.
const MAX_VALUE: usize = 64;

/// The words kept of each boot option; `swiotlb` also takes numbers.
const WORDS: [(&str, &[&str]); 3] = [
    ("swiotlb", &["force", "noforce", "track_hiwater"]),
    ("mem_encrypt", &["on", "off"]),
    (
        "iommu",
        &[
            "off",
            "force",
            "noforce",
            "biomerge",
            "nobiomerge",
            "merge",
            "nomerge",
            "panic",
            "nopanic",
            "forcesac",
            "allowdac",
            "nodac",
            "usedac",
            "soft",
            "pt",
            "nopt",
            "memaper",
            "noagp",
            "noaperture",
            "fullflush",
        ],
    ),
];

/// Everything compared, from one capture. An empty field was not read.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Fingerprint {
    pub platform: Platform,
    pub kernel: Kernel,
    pub config: Config,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Platform {
    /// Confidential mode, as the guest kernel reports it.
    pub mode: String,
    /// The same as Hyper-V states it, with or without a paravisor.
    pub stated: String,
    /// CPU vendor and family.
    pub cpu_family: String,
    /// One of [`HYPERVISORS`].
    pub hypervisor: String,
    /// RAM, rounded up to whole GiB; 0 was not read.
    pub ram_class_gib: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Kernel {
    pub release: String,
    pub build_id: String,
    pub config_hash: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Config {
    /// Size of the I/O bounce pool.
    pub pool_bytes: Option<u64>,
    /// [`OPTIONS`] with their values.
    pub options: Vec<(String, String)>,
    /// Modules loaded at the end of the recording.
    pub modules: Vec<String>,
    /// PCI classes and virtio types of the devices present.
    pub device_types: Vec<String>,
    /// Consoles that the host serves; `None` was not read.
    pub consoles: Option<Vec<String>>,
    /// [`ARMED`], [`NOT_ARMED`] or empty.
    pub crash_dump: String,
}

/// The part of the fingerprint that a capture holds nowhere else.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GuestFacts {
    pub cpu_family: String,
    pub hypervisor: String,
    pub ram_class_gib: u64,
    pub options: Vec<(String, String)>,
    pub modules: Vec<String>,
    pub device_types: Vec<String>,
    /// Consoles that the host serves; `None` was not read.
    pub consoles: Option<Vec<String>>,
    /// [`ARMED`], [`NOT_ARMED`] or empty.
    pub crash_dump: String,
    /// Privilege level of an AMD SEV-SNP guest; `None` is not known.
    pub vmpl: Option<u8>,
}

/// The highest VMPL.
const MAX_VMPL: u8 = 3;

/// A kernel is loaded that writes the memory out after a crash.
pub const ARMED: &str = "armed";
/// No such kernel is loaded.
pub const NOT_ARMED: &str = "not-armed";
/// Consoles that a virtual machine gets from its host, and the one over the
/// network.
const HOST_CONSOLES: [&str; 5] = ["ttyS", "hvc", "ttyAMA", "netcon_ext", "netcon"];

/// The name of a console that the host can read.
pub(crate) fn plain_console(name: &str) -> bool {
    HOST_CONSOLES.iter().any(|kind| {
        let number = name.strip_prefix(kind);
        number.is_some_and(|n| (1..=4).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_digit()))
    })
}

const FIELD: &str = "exposure.guest_facts";

fn bad(what: &str) -> ValidationError {
    ValidationError::new(FIELD, what)
}

/// A value made only of words the kernel documents for this option. Anything
/// else can be text of the administrator and is not kept.
pub(crate) fn plain_option(name: &str, value: &str) -> bool {
    if name == "kexec_load_disabled" {
        return matches!(value, "0" | "1" | NOT_PRESENT | UNKNOWN);
    }
    let Some((_, words)) = WORDS.iter().find(|(option, _)| *option == name) else {
        return false;
    };
    let number = |word: &str| {
        name == "swiotlb" && word.len() <= 10 && word.bytes().all(|b| b.is_ascii_digit())
    };
    matches!(value, NOT_SET | UNKNOWN)
        || (value.len() <= MAX_VALUE
            && value
                .split(',')
                .all(|word| !word.is_empty() && (words.contains(&word) || number(word))))
}

/// Vendor and family number, such as `AuthenticAMD-25`.
pub(crate) fn plain_family(name: &str) -> bool {
    let number = |text: &str| {
        text.len() <= 3
            && text.bytes().all(|b| b.is_ascii_digit())
            && (text == "0" || !text.starts_with('0'))
            && !text.is_empty()
    };
    name.split_once('-')
        .is_some_and(|(vendor, family)| VENDORS.contains(&vendor) && number(family))
}

/// Sorted, without repeats, plain names only.
fn names(list: &[String]) -> bool {
    list.len() <= MAX_NAMES
        && list.iter().all(|name| plain_module(name))
        && list.windows(2).all(|pair| pair[0] < pair[1])
}

impl GuestFacts {
    /// Check that nothing but allowed names and values is kept.
    pub fn validate(&self) -> Result<(), ValidationError> {
        if !self.cpu_family.is_empty() && !plain_family(&self.cpu_family) {
            return Err(bad("unknown CPU family"));
        }
        if !self.hypervisor.is_empty() && !HYPERVISORS.contains(&self.hypervisor.as_str()) {
            return Err(bad("unknown hypervisor"));
        }
        let listed = self.options.iter().map(|(name, _)| name.as_str());
        if !self.options.is_empty() && !listed.eq(OPTIONS) {
            return Err(bad("unknown option"));
        }
        if !self.options.iter().all(|(k, v)| plain_option(k, v)) {
            return Err(bad("option value is not allowed"));
        }
        if !names(&self.modules) || !names(&self.device_types) {
            return Err(bad("invalid list of names"));
        }
        let consoles = self.consoles.as_deref().unwrap_or_default();
        if !names(consoles) || !consoles.iter().all(|name| plain_console(name)) {
            return Err(bad("unknown console"));
        }
        if !["", ARMED, NOT_ARMED].contains(&self.crash_dump.as_str()) {
            return Err(bad("unknown state of the crash dump"));
        }
        if self.vmpl.is_some_and(|level| level > MAX_VMPL) {
            return Err(bad("VMPL out of range"));
        }
        Ok(())
    }
}

fn is_null(scan: &mut Scanner) -> Result<bool, ValidationError> {
    scan.skip_ws();
    let null = scan.peek(FIELD)? == b'n';
    if null {
        scan.parse_null(FIELD)?;
    }
    Ok(null)
}

/// Null is an empty text, and an empty text is refused.
fn parse_text(scan: &mut Scanner) -> Result<String, ValidationError> {
    if is_null(scan)? {
        return Ok(String::new());
    }
    let text = scan.parse_string(FIELD)?;
    if text.is_empty() {
        return Err(bad("empty value"));
    }
    Ok(text)
}

/// Null is an empty list, and an empty list is refused.
fn parse_names(scan: &mut Scanner) -> Result<Vec<String>, ValidationError> {
    match parse_list(scan)? {
        Some(list) if list.is_empty() => Err(bad("empty value")),
        list => Ok(list.unwrap_or_default()),
    }
}

fn parse_list(scan: &mut Scanner) -> Result<Option<Vec<String>>, ValidationError> {
    let mut out = Vec::new();
    if is_null(scan)? {
        return Ok(None);
    }
    scan.begin_array(FIELD)?;
    if array_is_empty(scan, FIELD)? {
        scan.end_array(FIELD)?;
        return Ok(Some(out));
    }
    loop {
        scan.skip_ws();
        out.push(scan.parse_string(FIELD)?);
        if out.len() > MAX_NAMES {
            return Err(bad("too many names"));
        }
        if !array_next(scan, FIELD)? {
            break;
        }
    }
    scan.end_array(FIELD)?;
    Ok(Some(out))
}

/// Read an object, `each` reading the value of its key. Refuses repeats.
fn parse_keys(
    scan: &mut Scanner,
    mut each: impl FnMut(&mut Scanner, &str) -> Result<(), ValidationError>,
) -> Result<usize, ValidationError> {
    scan.skip_ws();
    scan.begin_object(FIELD)?;
    let mut seen: Vec<String> = Vec::new();
    if !object_is_empty(scan, FIELD)? {
        loop {
            scan.skip_ws();
            let key = scan.parse_string(FIELD)?;
            expect_colon(scan, FIELD)?;
            if seen.contains(&key) {
                return Err(bad("duplicate field"));
            }
            scan.skip_ws();
            each(scan, &key)?;
            seen.push(key);
            if !object_next(scan, FIELD)? {
                break;
            }
        }
    }
    scan.end_object(FIELD)?;
    Ok(seen.len())
}

/// Read and check one section.
pub(crate) fn parse_guest_facts(scan: &mut Scanner) -> Result<GuestFacts, ValidationError> {
    let mut out = GuestFacts::default();
    // The only key that can be absent, and is when it is not known.
    let mut optional = 0;
    let fields = parse_keys(scan, |scan, key| {
        match key {
            "cpu_family" => out.cpu_family = parse_text(scan)?,
            "hypervisor" => out.hypervisor = parse_text(scan)?,
            "ram_class_gib" => {
                if !is_null(scan)? {
                    out.ram_class_gib = parse_u64_field(scan, FIELD)?;
                    if out.ram_class_gib == 0 {
                        return Err(bad("empty value"));
                    }
                }
            }
            "options" => {
                if !is_null(scan)? {
                    let mut found = Vec::new();
                    parse_keys(scan, |scan, key| {
                        found.push((key.to_string(), scan.parse_string(FIELD)?));
                        Ok(())
                    })?;
                    if found.is_empty() {
                        return Err(bad("empty value"));
                    }
                    // The order in the document says nothing.
                    found.sort_by_key(|(k, _)| OPTIONS.iter().position(|name| name == k));
                    out.options = found;
                }
            }
            "modules" => out.modules = parse_names(scan)?,
            "device_types" => out.device_types = parse_names(scan)?,
            "consoles" => out.consoles = parse_list(scan)?,
            "crash_dump" => out.crash_dump = parse_text(scan)?,
            "vmpl" => {
                let level = u8::try_from(parse_u64_field(scan, FIELD)?);
                out.vmpl = Some(level.map_err(|_| bad("VMPL out of range"))?);
                optional = 1;
            }
            _ => return Err(scan.unknown_field(FIELD)),
        }
        Ok(())
    })?;
    if fields != 8 + optional {
        return Err(bad("missing field"));
    }
    out.validate()?;
    Ok(out)
}

#[cfg(test)]
impl GuestFacts {
    pub(crate) fn example() -> Self {
        let text = |list: &[&str]| list.iter().map(|s| s.to_string()).collect();
        Self {
            cpu_family: "AuthenticAMD-25".into(),
            hypervisor: "kvm".into(),
            ram_class_gib: 4,
            options: OPTIONS
                .into_iter()
                .zip([NOT_SET, NOT_SET, "pt", "0"])
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            modules: text(&["ena", "sev_guest"]),
            device_types: text(&["pci-network-0200", "virtio-block"]),
            consoles: Some(text(&["ttyS0"])),
            crash_dump: NOT_ARMED.into(),
            vmpl: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_allowed_names_and_values_are_kept() {
        GuestFacts::example().validate().expect("allowed");
        GuestFacts::default().validate().expect("nothing was read");
        type Edit = fn(&mut GuestFacts);
        let edits: [(&str, Edit); 19] = [
            ("another vendor", |f| f.cpu_family = "SomebodyElse-6".into()),
            ("vendor alone", |f| f.cpu_family = "AuthenticAMD".into()),
            ("family with a zero", |f| {
                f.cpu_family = "AuthenticAMD-025".into()
            }),
            ("text as a CPU", |f| f.cpu_family = "AMD EPYC".into()),
            ("free hypervisor", |f| f.hypervisor = "mine".into()),
            ("another option", |f| f.options[0].0 = "root".into()),
            ("one option missing", |f| {
                f.options.pop();
            }),
            ("free value", |f| f.options[2].1 = "secret".into()),
            ("empty word", |f| f.options[2].1 = "pt,".into()),
            ("number where none belongs", |f| {
                f.options[2].1 = "65536".into()
            }),
            ("path as a module", |f| f.modules[0] = "/lib/a".into()),
            ("address as a module", |f| {
                f.modules[0] = "ffffffff81000000".into()
            }),
            ("module twice", |f| f.modules[1] = f.modules[0].clone()),
            ("unsorted", |f| f.modules.reverse()),
            ("PCI address as a device", |f| {
                f.device_types[0] = "0000:00:01.0".into()
            }),
            ("screen as a console", |f| {
                f.consoles = Some(vec!["tty0".into()])
            }),
            ("console without a number", |f| {
                f.consoles = Some(vec!["ttyS".into()])
            }),
            ("another state of the dump", |f| {
                f.crash_dump = "maybe".into()
            }),
            ("a VMPL that no CPU has", |f| f.vmpl = Some(4)),
        ];
        for (what, edit) in edits {
            let mut facts = GuestFacts::example();
            edit(&mut facts);
            assert!(facts.validate().is_err(), "{what}");
        }
        for value in ["65536", "65536,8,force", "noforce", NOT_SET, UNKNOWN] {
            assert!(plain_option("swiotlb", value), "{value}");
        }
    }

    #[test]
    fn the_schema_lists_the_same_words() {
        let section = |text: &'static str| {
            let start = text.find("\"guest_facts\": {\n      \"type\"").unwrap();
            &text[start..start + text[start..].find("\n    \"sharing\"").unwrap()]
        };
        let new = section(include_str!("../../schemas/session-v0.7.schema.json"));
        for word in HYPERVISORS.into_iter().chain(OPTIONS) {
            assert!(new.contains(&format!("\"{word}\"")), "{word}");
        }
        for (name, words) in WORDS {
            let extra = if name == "swiotlb" {
                "|[0-9]{1,10}"
            } else {
                ""
            };
            let word = format!("({}{extra})", words.join("|"));
            let pattern = format!("^({NOT_SET}|{UNKNOWN}|{word}(,{word})*)$");
            assert!(new.contains(&pattern), "{name}");
        }
        let family = format!("\"^({})-(0|[1-9][0-9]{{0,2}})$\"", VENDORS.join("|"));
        assert!(new.contains(&family));
        let consoles = format!(
            "\"^({})[0-9]{{1,4}}$\"",
            "ttyS|hvc|ttyAMA|netcon|netcon_ext"
        );
        assert!(new.contains(&consoles));
        assert!(HOST_CONSOLES.iter().all(|kind| consoles.contains(kind)));
        for state in [ARMED, NOT_ARMED] {
            assert!(new.contains(&format!("\"{state}\"")), "{state}");
        }
        // As `plain_module`, for both lists.
        let name = r#""^(?!0x)(?![0-9A-Fa-f]{8,}$)[A-Za-z0-9_-]+$""#;
        assert_eq!(new.matches(name).count(), 2);
        let size = new.split("\"ram_class_gib\": {").nth(1).unwrap();
        let size = &size[..size.find("\"options\"").unwrap()];
        assert!(size.contains("\"not\"") && size.contains("\"const\": \"0\""));
    }

    #[test]
    fn parser_refuses_what_the_encoder_never_writes() {
        let good = r#"{"cpu_family":null,"hypervisor":"kvm","ram_class_gib":"4","options":null,"modules":["a"],"device_types":null,"consoles":[],"crash_dump":null}"#;
        let parse = |text: &str| parse_guest_facts(&mut Scanner::new(text.as_bytes()));
        let facts = parse(good).expect("parses");
        assert_eq!((facts.ram_class_gib, facts.modules.len()), (4, 1));
        // None in use is not the same as not read.
        assert_eq!(facts.consoles, Some(Vec::new()));
        let unread = parse(&good.replace("[]", "null")).expect("parses");
        assert_eq!(unread.consoles, None);
        // Not known is a key that is not there.
        assert_eq!(facts.vmpl, None);
        let end = r#""crash_dump":null"#;
        let with = |value: &str| parse(&good.replace(end, &format!("{end},\"vmpl\":{value}")));
        for (value, level) in [(r#""0""#, 0), (r#""3""#, 3)] {
            assert_eq!(with(value).expect("parses").vmpl, Some(level));
        }
        for value in [r#""4""#, r#""256""#, r#""-1""#, r#""x""#, "2", "null"] {
            assert!(with(value).is_err(), "{value}");
        }
        for (from, to) in [
            (r#""crash_dump":null"#, r#""vmpl":"0""#),
            (r#""options":null,"#, ""),
            (r#""options":null"#, r#""options":null,"serial":"7""#),
            (r#""options":null"#, r#""options":null,"options":null"#),
            (r#""options":null"#, r#""options":{}"#),
            (r#""options":null"#, r#""options":{"root":"x"}"#),
            (r#""cpu_family":null"#, r#""cpu_family":"""#),
            (r#""ram_class_gib":"4""#, r#""ram_class_gib":"0""#),
            (r#""ram_class_gib":"4""#, r#""ram_class_gib":4"#),
            (r#"["a"]"#, "[]"),
            (r#""consoles":[]"#, r#""consoles":["tty0"]"#),
            (r#""consoles":[],"#, ""),
            (r#""crash_dump":null"#, r#""crash_dump":"yes""#),
            (r#"["a"]"#, r#"["b","a"]"#),
        ] {
            let bad = good.replace(from, to);
            assert_ne!(bad, good);
            assert!(parse(&bad).is_err(), "{bad}");
        }
    }
}
