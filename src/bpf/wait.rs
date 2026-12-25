// SPDX-License-Identifier: GPL-3.0-or-later
//! Wait until every BPF program that runs now has ended.

use super::module::{command, empty_attr, new_fd};
use aya_obj::generated::{bpf_attr, bpf_cmd, bpf_map_type};
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};

/// The kernel has no call for this alone. But an update of a map of maps does
/// not return before "all programs that could be running use the new map
/// value", so such an update waits here for all of them. Another way,
/// `membarrier`, waits neither on one processor nor with `nohz_full`.
pub fn programs_ended() -> io::Result<()> {
    let inner = one_slot(bpf_map_type::BPF_MAP_TYPE_ARRAY, None)?;
    let outer = one_slot(bpf_map_type::BPF_MAP_TYPE_ARRAY_OF_MAPS, Some(&inner))?;
    let slot = 0u32;
    let value = inner.as_raw_fd();
    let mut attr = empty_attr();
    // Both addresses are of locals that outlive the call.
    attr.__bindgen_anon_2.map_fd = outer.as_raw_fd() as u32;
    attr.__bindgen_anon_2.key = std::ptr::from_ref(&slot) as u64;
    attr.__bindgen_anon_2.__bindgen_anon_1.value = std::ptr::from_ref(&value) as u64;
    command(bpf_cmd::BPF_MAP_UPDATE_ELEM, &mut attr).map(drop)
}

fn one_slot(kind: bpf_map_type, inner: Option<&OwnedFd>) -> io::Result<OwnedFd> {
    let mut attr: bpf_attr = empty_attr();
    attr.__bindgen_anon_1.map_type = kind as u32;
    attr.__bindgen_anon_1.key_size = 4;
    attr.__bindgen_anon_1.value_size = 4;
    attr.__bindgen_anon_1.max_entries = 1;
    if let Some(inner) = inner {
        attr.__bindgen_anon_1.inner_map_fd = inner.as_raw_fd() as u32;
    }
    new_fd(bpf_cmd::BPF_MAP_CREATE, &mut attr)
}
