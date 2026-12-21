// SPDX-License-Identifier: GPL-3.0-or-later
//! Kernel-release helpers shared by admission and reporting.
//!
//! Capabilities have no version floors: checks on the running kernel
//! decide. The 6.7 attempt-loss exactness cutover lives here.

use super::evidence::{parse_kernel_triple, triple_ge};

/// True when attempt loss counts are exact on this release.
///
/// Kernels before 6.7 skipped programs in trace_call_bpf
/// without counting them, so loss counts there are a
/// lower bound. Unparsable releases are not exact.
pub fn attempt_loss_exact(release: &str) -> bool {
    let triple = parse_kernel_triple(release);
    if !triple.ok {
        return false;
    }
    triple_ge(&triple, 6, 7)
}

#[cfg(test)]
mod tests {
    use super::attempt_loss_exact;

    #[test]
    fn attempt_loss_exact_cutover() {
        assert!(!attempt_loss_exact("6.6.160"));
        assert!(attempt_loss_exact("6.7.0"));
        assert!(attempt_loss_exact("7.0.0-38-generic"));
        assert!(!attempt_loss_exact("6.0.19"));
        assert!(!attempt_loss_exact("bogus"));
    }
}
