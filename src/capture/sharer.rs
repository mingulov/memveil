// SPDX-License-Identifier: GPL-3.0-or-later
//! Who shared a range or gave it back: a kernel function and the first module in the call
//! stack. The kernel prints the frames; what is not a plain name stays here.

use super::lifetime_resolver::LifetimeObservation;
use super::lifetimes::LifetimesKernel;
use crate::bpf::attach::AttachSpec;
use crate::model::sharing::{NAMED, Sharer, UNKNOWN, plain_function, plain_module, says_why};
use memveil_ebpf_common::{MV_LT_STACK_FAILED, MV_LT_STACK_KEY, MV_LT_STACK_NONE};
use std::collections::{BTreeMap, BTreeSet};

/// Frame text that stands for frames beyond the ones read.
pub(crate) const MORE_FRAMES: &str = "...";

/// Frame text that stands for a direct caller nobody can name.
pub(crate) const NO_CALLER: &str = "!";

/// What the probes attach to by default; it can be listed below its caller.
const SHARED: [&str; 2] = ["set_memory_decrypted", "set_memory_encrypted"];

/// The frames from the direct caller on. The unwinder can leave it out, so
/// `caller` is what the stack itself holds; empty when that is not known.
/// `sites` are the places where the probes attached here.
pub(crate) fn from_caller(frames: Vec<String>, caller: &str, sites: &[AttachSpec]) -> Vec<String> {
    // Without a symbol it is no kernel text.
    if caller.is_empty() || caller.starts_with("0x") {
        return vec![NO_CALLER.to_string()];
    }
    let probe = |f: &String| f.starts_with("bpf_prog_") || f.starts_with("bpf_trampoline_");
    let mut rest = frames.into_iter().skip_while(probe).peekable();
    let hooked = |frame: &String| {
        SHARED.contains(&&**frame) || sites.iter().any(|site| site.target_a == *frame)
    };
    rest.next_if(hooked);
    rest.next_if(|frame| frame == caller);
    std::iter::once(caller.to_string()).chain(rest).collect()
}

/// Layers every share and return passes through, and the probe's own frames.
const SHARED_LAYERS: [&str; 19] = [
    "set_memory_",
    "__set_memory_",
    "dma_alloc_",
    "dma_direct_",
    "__dma_direct_",
    "dma_common_",
    "dma_set_decrypted",
    "dma_free_",
    "dma_set_encrypted",
    "swiotlb_",
    "atomic_pool_",
    "bpf_prog_",
    "bpf_trampoline_",
    "alloc_shared_pages",
    "free_shared_pages",
    // Proposed for kernels after 7.5.
    "alloc_cc_shared",
    "free_cc_shared",
    "vmalloc_decrypted",
    "vzalloc_decrypted",
];

/// The bus of Hyper-V shares and gives back for its drivers, through these.
const BUS: &str = "hv_vmbus";
const BUS_LAYERS: [&str; 12] = [
    "__vmbus_establish_gpadl",
    "vmbus_establish_gpadl",
    "vmbus_establish_gpadl_caller_decrypted",
    "vmbus_alloc_buffer",
    "vmbus_connect_ring",
    "vmbus_open",
    "__vmbus_open",
    "vmbus_free_buffer",
    "vmbus_teardown_gpadl",
    "vmbus_close_internal",
    "vmbus_disconnect_ring",
    "vmbus_close",
];

/// Names that start-up and exit code of every module has besides its own.
const NO_FUNCTION: [&str; 2] = ["init_module", "cleanup_module"];

/// A sharer without a name.
pub(crate) fn unnamed(reason: &str) -> Sharer {
    Sharer::unnamed(reason)
}

/// Function and module of one frame, or why it names neither.
fn parse(frame: &str) -> Result<(&str, Option<&str>), &'static str> {
    if frame == MORE_FRAMES {
        return Err("stack-too-deep");
    }
    if frame == NO_CALLER {
        return Err("direct-caller-not-known");
    }
    // The kernel prints the address of code it has no symbol for.
    if frame.is_empty() || frame.starts_with("0x") {
        return Err("symbol-not-found");
    }
    const WHY: &str = "name-not-plain";
    let (symbol, module) = match frame.split_once(" [") {
        Some((symbol, rest)) => (symbol, Some(rest.strip_suffix(']').ok_or(WHY)?)),
        None => (frame, None),
    };
    // The compiler's suffixes start with a dot and differ between kernels.
    let function = symbol.split('.').next().unwrap_or(symbol);
    let suffix = symbol[function.len()..].bytes();
    if !plain_function(function)
        || function == UNKNOWN
        || !module.is_none_or(plain_module)
        || !suffix
            .into_iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.'))
    {
        return Err(WHY);
    }
    Ok((function, module))
}

/// Name the caller. `frames`: kernel text per frame, innermost first.
///
/// A frame that cannot be read ends the search: what lies behind it may not
/// be the first caller or the first module.
pub(crate) fn name_sharer(frames: &[String]) -> Sharer {
    if frames.is_empty() {
        return unnamed("stack-not-read");
    }
    // Without a driver behind it, it was the bus.
    let of_bus = |frame: &&String| {
        let bus = |(function, module): (&str, Option<&str>)| {
            module.is_none_or(|module| module == BUS) && BUS_LAYERS.contains(&function)
        };
        parse(frame).is_ok_and(bus)
    };
    let bus = frames.iter().take_while(of_bus).count();
    let behind = name_behind(&frames[bus..]);
    if bus > 0 && behind.function == UNKNOWN && behind.module.is_none() {
        return name_behind(&frames[..bus]);
    }
    behind
}

fn name_behind(frames: &[String]) -> Sharer {
    let mut out = unnamed("only-shared-layers");
    for (at, frame) in frames.iter().enumerate() {
        let (function, module) = match parse(frame) {
            Ok(names) => names,
            Err(why) => {
                out.reason = why.to_string();
                return out;
            }
        };
        if module.is_none() && out.function == UNKNOWN && says_why(function).is_some() {
            out.function = function.to_string();
            out.reason = NAMED.to_string();
            return out;
        }
        let layer = |name: &str| SHARED_LAYERS.iter().any(|l| name.starts_with(l));
        if out.function == UNKNOWN && (module.is_some() || !layer(function)) {
            // Prefer the module's own caller of its wrapper.
            let caller = frames[at + 1..]
                .iter()
                .map_while(|next| parse(next).ok().filter(|(_, m)| *m == module))
                .find(|(name, _)| !layer(name));
            let function = match caller {
                Some((name, _)) if layer(function) => name,
                _ => function,
            };
            if NO_FUNCTION.contains(&function) {
                out.reason = "module-function-not-known".to_string();
            } else {
                out.function = function.to_string();
                out.reason = NAMED.to_string();
            }
        }
        if let Some(module) = module {
            out.module = Some(module.to_string());
            return out;
        }
    }
    out
}

/// Layers between a driver and its bounce buffer, in whatever module, and the
/// frames of the trace event itself.
const BOUNCE_LAYERS: [&str; 18] = [
    "perf_trace_",
    "__traceiter_",
    "swiotlb_",
    "dma_",
    "__dma_",
    "iommu_dma_",
    "virtqueue_",
    "__virtqueue_",
    "vring_",
    "blk_dma_",
    "blk_rq_",
    "__blk_rq_",
    "scsi_dma_map",
    "usb_hcd_",
    "page_pool_",
    "__page_pool_",
    "bpf_prog_",
    "bpf_trampoline_",
];

/// Name the code that asked for a bounce buffer: the first frame that is no
/// layer. `frames`: kernel text per frame, innermost first.
pub(crate) fn name_caller(frames: &[String]) -> Sharer {
    for frame in frames {
        let (function, module) = match parse(frame) {
            Ok(names) => names,
            Err(why) => return unnamed(why),
        };
        if !BOUNCE_LAYERS
            .iter()
            .any(|layer| function.starts_with(layer))
        {
            return Sharer {
                function: function.to_string(),
                module: module.map(str::to_string),
                module_loaded_at_end: None,
                reason: NAMED.to_string(),
            };
        }
    }
    unnamed("only-shared-layers")
}

/// Whether `module` is in the text of `/proc/modules`. `None` when the text
/// does not say.
pub(crate) fn is_loaded(modules: &[u8], module: &str) -> Option<bool> {
    let mut found = Some(false);
    for line in std::str::from_utf8(modules).ok()?.lines() {
        // Name, size, users, their names, state.
        let mut fields = line.split_ascii_whitespace();
        let (name, state) = (fields.next()?, fields.nth(3)?);
        if name == module {
            found = matches!(state, "Live" | "Loading").then_some(true);
        }
    }
    found
}

/// The sharers of one recording by the key of their stack.
#[derive(Clone, Default)]
pub(crate) struct Sharers {
    named: BTreeMap<u64, Sharer>,
    refused: bool,
    returns_refused: bool,
}

impl Sharers {
    /// Name every stack the calls refer to. `modules` reads the module list.
    pub(crate) fn read(
        kernel: &mut dyn LifetimesKernel,
        calls: &[LifetimeObservation],
        modules: impl FnOnce() -> Option<Vec<u8>>,
    ) -> Self {
        let keys: BTreeSet<u64> = calls
            .iter()
            .filter(|call| call.stack & MV_LT_STACK_KEY != 0)
            .map(|call| call.stack)
            .collect();
        let mut named = BTreeMap::new();
        for key in keys {
            if let Some(frames) = kernel.share_stack(key) {
                named.insert(key, name_sharer(&frames));
            }
        }
        if named.values().any(|sharer| sharer.module.is_some())
            && let Some(list) = modules()
        {
            for sharer in named.values_mut() {
                let module = sharer.module.as_deref();
                sharer.module_loaded_at_end = module.and_then(|name| is_loaded(&list, name));
            }
        }
        Self {
            named,
            refused: kernel.names_refused(),
            returns_refused: kernel.returns_refused(),
        }
    }

    /// The sharer behind the stack field of a record of a share.
    pub(crate) fn of(&self, stack: u64) -> Sharer {
        self.behind(stack, self.refused)
    }

    /// The same for a record of a return.
    pub(crate) fn of_return(&self, stack: u64) -> Sharer {
        self.behind(stack, self.returns_refused)
    }

    fn behind(&self, stack: u64, refused: bool) -> Sharer {
        let why = match stack {
            _ if refused => "names-refused-by-the-kernel",
            MV_LT_STACK_NONE | MV_LT_STACK_FAILED => "stack-not-read",
            _ => "stack-not-kept",
        };
        self.named
            .get(&stack)
            .cloned()
            .unwrap_or_else(|| unnamed(why))
    }
}

#[cfg(test)]
#[path = "sharer_tests.rs"]
mod tests;
