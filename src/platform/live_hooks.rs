// SPDX-License-Identifier: GPL-3.0-or-later
//! Checks of traced functions on the running kernel.
//!
//! The symbol table must hold exactly one copy of each function.

/// A second copy would run without the probe, so one is required.
pub(crate) fn check_symbol(symbols: &str, function: &str) -> Result<(), String> {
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
}
