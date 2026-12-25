// SPDX-License-Identifier: GPL-3.0-or-later
//! The types of guest, each with the one word that every file and output uses.

use std::fmt;

/// The type of a guest. A source row uses it for its place, the session for its
/// mode, and `doctor` for its verdict.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum GuestType {
    /// No memory encryption.
    None,
    /// AMD SEV without register or memory integrity.
    Sev,
    /// AMD SEV-ES.
    SevEs,
    /// AMD SEV-SNP.
    SevSnp,
    /// Intel TDX.
    Tdx,
    /// A guest that Hyper-V isolates.
    HyperV,
    /// Not identified.
    #[default]
    Unknown,
}

impl GuestType {
    /// Every type.
    pub const ALL: [GuestType; 7] = [
        GuestType::None,
        GuestType::Sev,
        GuestType::SevEs,
        GuestType::SevSnp,
        GuestType::Tdx,
        GuestType::HyperV,
        GuestType::Unknown,
    ];

    /// The word for this type.
    pub const fn word(self) -> &'static str {
        match self {
            GuestType::None => "none",
            GuestType::Sev => "sev",
            GuestType::SevEs => "sev-es",
            GuestType::SevSnp => "sev-snp",
            GuestType::Tdx => "tdx",
            GuestType::HyperV => "hyper-v",
            GuestType::Unknown => "unknown",
        }
    }

    /// The type of a word, `None` when it names no type.
    pub fn parse(word: &str) -> Option<GuestType> {
        GuestType::ALL.into_iter().find(|kind| kind.word() == word)
    }
}

impl fmt::Display for GuestType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.word())
    }
}

#[cfg(test)]
mod tests {
    use super::GuestType;

    #[test]
    fn each_type_has_one_word() {
        let words = GuestType::ALL.map(GuestType::word);
        assert_eq!(
            words,
            [
                "none", "sev", "sev-es", "sev-snp", "tdx", "hyper-v", "unknown"
            ]
        );
        for kind in GuestType::ALL {
            assert_eq!(GuestType::parse(kind.word()), Some(kind));
        }
        for old in [
            "ordinary",
            "snp",
            "sev_snp",
            "sev_es",
            "sev-classic",
            "ordinary-linux",
            "",
        ] {
            assert_eq!(GuestType::parse(old), None, "{old}");
        }
    }
}
