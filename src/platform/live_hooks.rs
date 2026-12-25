// SPDX-License-Identifier: GPL-3.0-or-later
//! Checks of traced functions on the running kernel.
//!
//! The symbol table must hold exactly one copy of each function.

/// Names of the functions in the kernel image. Module symbols name their
/// owner; the hooks are in the image.
fn functions_of(symbols: &str) -> impl Iterator<Item = &str> {
    symbols.lines().filter_map(|line| {
        let mut fields = line.split_whitespace().skip(1);
        let (kind, name, owner) = (fields.next()?, fields.next()?, fields.next());
        (owner.is_none() && matches!(kind, "t" | "T" | "w" | "W")).then_some(name)
    })
}

/// Copies that the compiler made of these functions, as (function, copy). A
/// cold part is none: it is reached only through the function itself.
pub(crate) fn compiler_copies(symbols: &str, functions: &[&str]) -> Vec<(String, String)> {
    let mut found: Vec<(String, String)> = Vec::new();
    for name in functions_of(symbols) {
        let Some((function, suffix)) = name.split_once('.') else {
            continue;
        };
        if functions.contains(&function)
            && suffix.split('.').next() != Some("cold")
            && !found.iter().any(|(seen, _)| seen == function)
        {
            found.push((function.to_string(), name.to_string()));
        }
    }
    found
}

/// A second copy would run without the probe, so one is required.
pub(crate) fn check_symbol(symbols: &str, function: &str) -> Result<(), String> {
    if let Some((_, copy)) = compiler_copies(symbols, &[function]).first() {
        return Err(format!("{function}: the compiler made a copy ({copy})"));
    }
    match functions_of(symbols)
        .filter(|name| *name == function)
        .count()
    {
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
