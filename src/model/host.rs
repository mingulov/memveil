// SPDX-License-Identifier: GPL-3.0-or-later
//! Declared host-interfaces admission: the capability selection
//! plus the status word decide, nothing else.
//!
//! The capture layer rebinds every runtime leg live (kernel
//! floor, profile bindings, hook inventory, guest technology,
//! peer topology); this check decides only the status word
//! those legs already proved. A zero result means
//! `ready_for_attachment`, never actual attachment.

/// Capability selection: whether host interfaces are requested.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostSelection {
    /// True when `host-interfaces` is requested.
    pub host: bool,
}

/// Declared-admission decision: an exit code plus a fixed reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostAdmission {
    /// 0 when the requested channel admits, else 3.
    pub exit_code: i32,
    /// Machine-stable reason; `ready_for_attachment` on success.
    pub reason: String,
}

/// Declared host-gate status that admits attachment.
pub const HOST_STATUS_ADMITTED: &str = "admitted";
/// Frozen refusal code: the host profile is not admitted.
pub const HOST_PROFILE_NOT_ADMITTED: &str = "host_profile_not_admitted";
/// Refusal code: the running kernel lacks what the built-in probe needs.
pub const HOST_HOOKS_NOT_USABLE: &str = "host_hooks_not_usable";
/// Frozen refusal code: the host shows no runtime evidence for
/// the technology the host profile declares. Decided by the
/// capture layer (which rebinds guest evidence live), never by
/// the declared check below.
pub const HOST_RUNTIME_TECHNOLOGY_NOT_BOUND: &str = "host_runtime_technology_not_bound";
/// Frozen refusal code: the observed peer topology is not
/// bound by the host profile. Decided by the capture layer,
/// never by the declared check below.
pub const HOST_PEER_TOPOLOGY_NOT_BOUND: &str = "host_peer_topology_not_bound";

/// Check declared admission only; attachment remains a separate gate.
///
/// The host side needs no attempts base and no caller
/// processing, so the check decides only the status word.
/// An unrequested channel can never cause refusal.
pub fn host_admission(selection: HostSelection, host_status: &str) -> HostAdmission {
    if selection.host && host_status != HOST_STATUS_ADMITTED {
        return HostAdmission {
            exit_code: 3,
            reason: HOST_PROFILE_NOT_ADMITTED.to_string(),
        };
    }
    HostAdmission {
        exit_code: 0,
        reason: "ready_for_attachment".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_declared_check_pins_status_word() {
        // Requested plus admitted admits; requested plus any
        // other status refuses with the binding code;
        // unrequested never refuses whatever the status.
        let yes = HostSelection { host: true };
        let no = HostSelection { host: false };
        let ready = host_admission(yes, HOST_STATUS_ADMITTED);
        assert_eq!(ready.exit_code, 0);
        assert_eq!(ready.reason, "ready_for_attachment");
        let refused = host_admission(yes, "unadmitted");
        assert_eq!(refused.exit_code, 3);
        assert_eq!(refused.reason, HOST_PROFILE_NOT_ADMITTED);
        let silent = host_admission(no, "unadmitted");
        assert_eq!(silent.exit_code, 0);
    }
}
