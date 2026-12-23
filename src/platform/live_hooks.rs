// SPDX-License-Identifier: GPL-3.0-or-later
//! Checks of traced functions on the running kernel.
//!
//! They need no list of known kernels: BTF must declare each function with
//! the expected signature, and the symbol table must hold exactly one copy
//! of it. Attaching is the remaining check and happens at capture start.

use crate::platform::artifact_files::join_root;
use crate::platform::btf::read_btf_func_sig;
use crate::platform::narrow::MAX_NARROW_BTF_BYTES;
use crate::platform::profiles::{MAX_KALLSYMS_BYTES, frozen_sig_matches};
use crate::platform::reader::read_host_file;

/// One traced function with the signature its probe was written for.
pub type LiveHook = (&'static str, &'static str);

/// The conversion wrappers the journal and lifetimes probes trace.
pub const SET_MEMORY_HOOKS: [LiveHook; 2] = [
    (
        "set_memory_decrypted",
        "int set_memory_decrypted(unsigned long addr, int numpages)",
    ),
    (
        "set_memory_encrypted",
        "int set_memory_encrypted(unsigned long addr, int numpages)",
    ),
];

/// Check every hook under `root`; the error names the first thing missing.
pub fn check_live_hooks(root: &str, hooks: &[LiveHook]) -> Result<(), String> {
    let btf = read_host_file(
        &join_root(root, "/sys/kernel/btf/vmlinux"),
        "btf",
        MAX_NARROW_BTF_BYTES,
    )
    .map_err(|_| "this kernel's BTF is not readable (/sys/kernel/btf/vmlinux)".to_string())?;
    let symbols = read_host_file(
        &join_root(root, "/proc/kallsyms"),
        "kallsyms",
        MAX_KALLSYMS_BYTES,
    )
    .map_err(|_| "the kernel symbol table is not readable (/proc/kallsyms)".to_string())?;
    check_hooks(&btf, &String::from_utf8_lossy(&symbols), hooks)
}

/// The decision over evidence already read.
pub fn check_hooks(btf: &[u8], symbols: &str, hooks: &[LiveHook]) -> Result<(), String> {
    for (function, signature) in hooks {
        let live = read_btf_func_sig(btf, function);
        if !live.ok {
            return Err(format!("{function}: {}", live.message));
        }
        if !frozen_sig_matches(&live, signature, function) {
            return Err(format!(
                "{function}: this kernel declares other arguments or another return type than \
                 the probe reads"
            ));
        }
        check_symbol(symbols, function)?;
    }
    Ok(())
}

/// A second copy would run without the probe, so one is required.
fn check_symbol(symbols: &str, function: &str) -> Result<(), String> {
    let mut copies = 0;
    for line in symbols.lines() {
        let mut fields = line.split_whitespace();
        let (Some(_), Some(kind), Some(name), owner) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        // Module symbols name their owner; the hooks are in the kernel image.
        if owner.is_some() || !matches!(kind, "t" | "T" | "w" | "W") {
            continue;
        }
        if name == function {
            copies += 1;
        } else if let Some(suffix) = name
            .strip_prefix(function)
            .and_then(|rest| rest.strip_prefix('.'))
            // A cold part is reached only through the function itself.
            && suffix.split('.').next() != Some("cold")
        {
            return Err(format!("{function}: the compiler made a copy ({name})"));
        }
    }
    match copies {
        1 => Ok(()),
        0 => Err(format!("{function}: not in the kernel symbol table")),
        n => Err(format!("{function}: {n} functions have this name")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ONE: &str = "0 T set_memory_decrypted\n0 t set_memory_decrypted.cold\n\
                       0 T __pfx_set_memory_decrypted\n0 r __ksymtab_set_memory_decrypted\n\
                       0 t set_memory_decrypted\t[other]\n";

    #[test]
    fn one_symbol_with_a_cold_part_passes() {
        assert_eq!(check_symbol(ONE, "set_memory_decrypted"), Ok(()));
    }

    #[test]
    fn copies_and_absence_refuse_by_name() {
        for (extra, want) in [
            ("0 t set_memory_decrypted\n", "2 functions have this name"),
            (
                "0 t set_memory_decrypted.constprop.0\n",
                "(set_memory_decrypted.constprop.0)",
            ),
            (
                "0 t set_memory_decrypted.isra.0\n",
                "(set_memory_decrypted.isra.0)",
            ),
            (
                "0 t set_memory_decrypted.part.0.cold\n",
                "(set_memory_decrypted.part.0.cold)",
            ),
        ] {
            let got = check_symbol(&format!("{ONE}{extra}"), "set_memory_decrypted")
                .expect_err("a copy must refuse");
            assert!(got.contains(want), "{got}");
        }
        let got = check_symbol(ONE, "set_memory_encrypted").expect_err("absent");
        assert!(got.contains("not in the kernel symbol table"), "{got}");
    }

    /// Minimal BTF: each name is `int name(long unsigned int addr, int numpages)`,
    /// or takes a `u32`-sized first argument when `narrow`.
    fn btf(names: &[&str], narrow: bool) -> Vec<u8> {
        let mut strings = vec![0u8];
        let mut name = |text: &str| {
            let at = strings.len() as u32;
            strings.extend_from_slice(text.as_bytes());
            strings.push(0);
            at
        };
        let mut types: Vec<u32> = Vec::new();
        types.extend([name("int"), 1 << 24, 4, (1 << 24) | 32]);
        types.extend([name("long unsigned int"), 1 << 24, 8, 64]);
        types.extend([0, (13 << 24) | 2, 1]);
        types.extend([name("addr"), if narrow { 1 } else { 2 }]);
        types.extend([name("numpages"), 1]);
        for function in names {
            types.extend([name(function), (12 << 24) | 1, 3]);
        }
        let type_len = (types.len() * 4) as u32;
        let mut out = vec![0x9F, 0xEB, 1, 0];
        for word in [24, 0, type_len, type_len, strings.len() as u32] {
            out.extend_from_slice(&u32::to_le_bytes(word));
        }
        for word in types {
            out.extend_from_slice(&word.to_le_bytes());
        }
        out.extend_from_slice(&strings);
        out
    }

    #[test]
    fn journal_hooks_are_judged_by_signature() {
        use crate::platform::journal_profile::JOURNAL_LIVE_HOOKS;
        let names = ["set_memory_decrypted", "set_memory_encrypted"];
        let symbols = "0 T set_memory_decrypted\n0 T set_memory_encrypted\n";
        let check = |btf: &[u8]| check_hooks(btf, symbols, &JOURNAL_LIVE_HOOKS);
        assert_eq!(check(&btf(&names, false)), Ok(()));
        let other = check(&btf(&names, true)).expect_err("other arguments");
        let words = "other arguments or another return type";
        assert!(other.contains(words), "{other}");
        let gone = check(&btf(&names[..1], false)).expect_err("one hook missing");
        assert!(gone.starts_with("set_memory_encrypted: "), "{gone}");
    }

    #[test]
    fn broken_btf_refuses_by_name() {
        let got = check_hooks(
            &[0x42; 256],
            ONE,
            &[("set_memory_decrypted", "int set_memory_decrypted(void)")],
        )
        .expect_err("broken BTF");
        assert!(got.starts_with("set_memory_decrypted: "), "{got}");
    }
}
