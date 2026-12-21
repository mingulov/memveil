// SPDX-License-Identifier: GPL-3.0-or-later
//! Live check: does this kernel count the probe programs it skips?
//!
//! The attempt hook is a tracepoint program. `trace_call_bpf` runs one
//! kprobe or tracepoint program per CPU at a time and skips the others.
//! Only kernels that count those skips give exact attempt loss; others give
//! a lower bound. A version number cannot tell (distribution kernels
//! backport), so a short trial causes one skip and reads whether it was
//! counted.
//!
//! The trial: a tracepoint program on `signal:signal_generate`, fired by a
//! signal to our own thread, copies one byte of its own map with
//! `bpf_probe_read_kernel`. That copy calls `copy_from_kernel_nofault`,
//! where a kprobe program waits. Both go through
//! `trace_call_bpf`, so the kprobe is skipped while the tracepoint runs. A
//! nested tracepoint would not do: perf drops a tracepoint nested at the
//! same interrupt level before `trace_call_bpf`, uncounted on any kernel.

use crate::capture::kernel::{fdinfo_text, fdinfo_u64};

/// Phrase every lower-bound reason shares; reports match on it.
pub const LOWER_BOUND_PHRASE: &str = "attempt loss counts are a lower bound on this kernel";

/// The function `bpf_probe_read_kernel` calls; the victim's kprobe target.
const VICTIM_FN: &str = "copy_from_kernel_nofault";

/// What the trial saw.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observation {
    /// The trigger program ran for our thread.
    pub fired: bool,
    /// The victim ran inside the trigger, so it was not skipped.
    pub nested_ran: bool,
    /// Result of the trigger's one-byte map copy (0 = copied).
    pub read_result: i64,
    /// The victim program's recursion_misses; None when the kernel has none.
    pub misses: Option<u64>,
}

/// Verdict on attempt loss counts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LossCheck {
    /// A skipped program was counted.
    Exact,
    /// A skipped program was not counted.
    LowerBound,
    /// The trial could not decide; treated as a lower bound.
    Unknown(String),
}

impl LossCheck {
    /// True unless the kernel was seen to count skips.
    pub fn lower_bound(&self) -> bool {
        !matches!(self, LossCheck::Exact)
    }

    /// Provenance text for `attempt.loss_check`.
    pub fn provenance(&self) -> String {
        match self {
            LossCheck::Exact => "exact: this kernel counted a probe program it skipped".to_string(),
            LossCheck::LowerBound => {
                "lower bound: this kernel skipped a probe program without counting it".to_string()
            }
            LossCheck::Unknown(why) => format!("lower bound: not checked ({why})"),
        }
    }

    /// Reason suffix for the quality rows, empty when exact.
    pub fn reason(&self) -> String {
        match self {
            LossCheck::Exact => String::new(),
            LossCheck::LowerBound => {
                format!("{LOWER_BOUND_PHRASE} (skipped programs are not counted)")
            }
            LossCheck::Unknown(why) => format!("{LOWER_BOUND_PHRASE} (not checked: {why})"),
        }
    }
}

/// Judge one trial. A counted skip is enough for exact; a lower bound
/// needs the skip to be shown.
pub fn judge(seen: Result<Observation, String>) -> LossCheck {
    let seen = match seen {
        Ok(seen) => seen,
        Err(why) => return LossCheck::Unknown(why),
    };
    match seen.misses {
        None => return LossCheck::Unknown("the kernel reports no recursion_misses".to_string()),
        Some(n) if n > 0 => return LossCheck::Exact,
        Some(_) => {}
    }
    if !seen.fired {
        return LossCheck::Unknown("the trigger did not run".to_string());
    }
    if seen.read_result != 0 {
        return LossCheck::Unknown(format!("the trigger's read failed ({})", seen.read_result));
    }
    if seen.nested_ran {
        return LossCheck::Unknown("the nested program was not skipped".to_string());
    }
    LossCheck::LowerBound
}

/// Run the trial with the embedded object and judge it.
pub fn check_live() -> LossCheck {
    judge(observe())
}

/// Load and attach the kprobe victim; return its program fd.
fn attach_victim(ebpf: &mut aya::Ebpf) -> Result<std::os::fd::RawFd, String> {
    use aya::programs::KProbe;
    use std::os::fd::{AsFd, AsRawFd};
    let program: &mut KProbe = ebpf
        .program_mut("mv_loss_victim")
        .ok_or("no victim program")?
        .try_into()
        .map_err(|_| "victim is not a kprobe")?;
    program.load().map_err(|e| format!("victim load: {e}"))?;
    program
        .attach(VICTIM_FN, 0)
        .map_err(|e| format!("{VICTIM_FN} kprobe: {e}"))?;
    Ok(program
        .fd()
        .map_err(|e| format!("victim fd: {e}"))?
        .as_fd()
        .as_raw_fd())
}

/// Load and attach the tracepoint trigger.
fn attach_trigger(ebpf: &mut aya::Ebpf) -> Result<(), String> {
    use aya::programs::TracePoint;
    let program: &mut TracePoint = ebpf
        .program_mut("mv_loss_trigger")
        .ok_or("no trigger program")?
        .try_into()
        .map_err(|_| "trigger is not a tracepoint")?;
    program.load().map_err(|e| format!("trigger load: {e}"))?;
    program
        .attach("signal", "signal_generate")
        .map_err(|e| format!("signal:signal_generate attach: {e}"))?;
    Ok(())
}

/// Run the trial once and return what it saw.
pub fn observe() -> Result<Observation, String> {
    use aya::maps::Array;
    let bytes = crate::platform::runtime::embedded_object("loss-check")
        .ok_or_else(|| "no check object".to_string())?;
    let mut ebpf = aya::Ebpf::load(bytes).map_err(|e| format!("load: {e}"))?;
    let victim_fd = attach_victim(&mut ebpf)?;
    attach_trigger(&mut ebpf)?;
    // SAFETY: gettid and getpid have no preconditions.
    let (tid, pid) = unsafe { (libc::gettid(), libc::getpid()) };
    {
        let mut state: Array<_, u64> =
            Array::try_from(ebpf.map_mut("MV_LOSS_STATE").ok_or("no state map")?)
                .map_err(|e| format!("state map: {e}"))?;
        state
            .set(0, tid as u64, 0)
            .map_err(|e| format!("state write: {e}"))?;
    }
    // An ignored signal to this thread runs the trigger.
    // SAFETY: tgkill to our own thread with a default-ignored signal.
    unsafe { libc::syscall(libc::SYS_tgkill, pid, tid, libc::SIGWINCH) };
    let state: Array<_, u64> = Array::try_from(ebpf.map("MV_LOSS_STATE").ok_or("no state map")?)
        .map_err(|e| format!("state map: {e}"))?;
    let get = |index: u32| state.get(&index, 0).map_err(|e| format!("state read: {e}"));
    let text = fdinfo_text(i64::from(victim_fd)).map_err(|e| format!("fdinfo: {e}"))?;
    let seen = Observation {
        fired: get(2)? == 1,
        read_result: get(3)? as i64,
        nested_ran: get(5)? == 1,
        misses: fdinfo_u64(&text, "recursion_misses"),
    };
    Ok(seen)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seen(
        fired: bool,
        nested: bool,
        read: i64,
        misses: Option<u64>,
    ) -> Result<Observation, String> {
        Ok(Observation {
            fired,
            nested_ran: nested,
            read_result: read,
            misses,
        })
    }

    fn unknown(why: &str) -> LossCheck {
        LossCheck::Unknown(why.to_string())
    }

    #[test]
    fn verdicts_follow_the_counted_skip() {
        // The trigger read inside itself, the victim did not run, nothing counted.
        assert_eq!(judge(seen(true, false, 0, Some(0))), LossCheck::LowerBound);
        // Any counted skip shows the kernel counts them.
        assert_eq!(judge(seen(true, false, 0, Some(1))), LossCheck::Exact);
        assert_eq!(judge(seen(false, true, -14, Some(2))), LossCheck::Exact);
        // A zero is only a lower bound when the skip is shown.
        assert_eq!(
            judge(seen(false, false, 0, Some(0))),
            unknown("the trigger did not run")
        );
        assert_eq!(
            judge(seen(true, false, -14, Some(0))),
            unknown("the trigger's read failed (-14)")
        );
        assert_eq!(
            judge(seen(true, true, 0, Some(0))),
            unknown("the nested program was not skipped")
        );
        assert_eq!(
            judge(seen(true, false, 0, None)),
            unknown("the kernel reports no recursion_misses")
        );
        assert_eq!(
            judge(Err("load: denied".to_string())),
            unknown("load: denied")
        );
    }

    #[test]
    fn only_exact_drops_the_lower_bound() {
        assert!(!LossCheck::Exact.lower_bound());
        assert!(LossCheck::LowerBound.lower_bound());
        assert!(LossCheck::Unknown("x".to_string()).lower_bound());
        assert_eq!(LossCheck::Exact.reason(), "");
        for check in [LossCheck::LowerBound, LossCheck::Unknown("x".to_string())] {
            assert!(check.reason().starts_with(LOWER_BOUND_PHRASE), "{check:?}");
            assert!(check.provenance().starts_with("lower bound: "), "{check:?}");
        }
        assert_eq!(
            LossCheck::Exact.provenance(),
            "exact: this kernel counted a probe program it skipped"
        );
    }
}
