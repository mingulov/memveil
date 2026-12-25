// SPDX-License-Identifier: GPL-3.0-or-later
//! What an isolated guest on Hyper-V opened to the host, by the kernel's own
//! records: its list of these pages, and the VMBus channels that use a part.
//!
//! Such a guest need not have a mark in its page tables. The kernel notes each
//! page that it makes visible to the host, and the list is all that says so.
//! Only the fields of these records are read. The numbers of the pages stay in
//! memory for the time of one sweep; counts come out.

use super::guest_facts::VMBUS_TYPES;
use super::page_kinds::SharedRuns;
use super::shared_places::{NO_POOL_LAYOUT, NO_POOL_SYMBOL, PoolAddresses, PoolPages};
use crate::bpf::btf::Btf;
use crate::bpf::offsets::{need_member, need_pointer};
use crate::platform::btf::{KERNEL_BTF, MAX_KERNEL_BTF_BYTES, known_btf};
use crate::platform::evidence::hypervisor_isolates;
use crate::platform::live_types::read_module_btf;
use crate::platform::reader::{EvidenceReader, LineSink, read_evidence, stream_evidence_lines};
use memveil_ebpf_common::DmRun;

/// Sample class: pages of the message rings of the VMBus devices.
pub const RING_CLASS: &str = "vmbus-ring-slots";
/// Sample class: pages of the receive and send buffers of network devices.
pub const NETWORK_CLASS: &str = "vmbus-network-slots";
/// Sample class: open VMBus channels.
pub const CHANNEL_CLASS: &str = "vmbus-channels";
/// Sample class: open channels whose message rings the host cannot read.
pub const HIDDEN_RING_CLASS: &str = "vmbus-hidden-rings";
/// Sample class: open channels whose data buffers can stay hidden too.
pub const HIDDEN_DATA_CLASS: &str = "vmbus-hidden-buffers";

/// Before the reason in the evidence, after the name of the reading.
pub(crate) const NO_LIST: &str = ": no list of shared pages: ";
/// No list: there is no page in it, or it could not be read twice the same.
pub(crate) const LIST_NOT_READ: &str = "it is empty, could not be read or changed each time";

const CHANNEL_STATE: &str = "vmbus_channel_state";
const BUS_MODULE: &str = "hv_vmbus";
const NET_MODULE: &str = "hv_netvsc";
/// Pieces of the list that are read at most.
const MAX_PIECES: usize = 1 << 16;
/// Channels, sub-channels and pools that are read at most, of each.
const MAX_CHANNELS: usize = 4096;
const MAX_BUFFER: u64 = 1 << 30;
/// Looks at lists that change.
const LOOKS: usize = 3;
const PAGE: u64 = 4096;
/// The type of a network device: f8615163-df3e-46c5-913f-f2d2f965ed0e.
const NETWORK: [u64; 4] = [0xf861_5163, 0x46c5_df3e, 0xd2f2_3f91, 0x0eed_65f9];

/// Reads one aligned word of the kernel's memory.
pub(super) type Word<'a> = dyn FnMut(u64) -> Option<u64> + 'a;

/// Where the kernel keeps these records. No `Debug`: they are addresses.
pub(super) struct Records {
    list: u64,
    mark: u64,
    /// Offsets of a piece's first page and of its size.
    page: u64,
    count: u64,
    bus: Option<Bus>,
}

/// The channels, and offsets in `vmbus_channel`.
struct Bus {
    channels: u64,
    entry: u64,
    subs: u64,
    kind: u64,
    device: u64,
    /// The state of the channel, and its value for one in use.
    state: u64,
    in_use: u64,
    ring_pages: u64,
    ring_open: u64,
    /// This kernel can keep the data of a device hidden.
    data_hidden: Option<u64>,
    net: Option<Net>,
}

/// The way from a network device to its buffers.
struct Net {
    driver_data: u64,
    private: u64,
    back: u64,
    state: u64,
    buffers: [Buffer; 2],
}

/// Offsets in the state of a network device for one of its buffers.
struct Buffer {
    size: u64,
    /// The bus opened it to the host.
    open: u64,
    /// The driver did it before, piece by piece; not on every kernel.
    pieces: Option<u64>,
}

/// Classes of devices told apart; the last one is every other.
pub const DEVICE_CLASSES: usize = VMBUS_TYPES.len() + 1;

/// The word of a class, as in the list of device types.
pub fn class_word(class: usize) -> &'static str {
    VMBUS_TYPES.get(class).map_or("other", |(_, word)| word)
}

/// The class of a device by the bytes of its type.
fn class_of(kind: [u64; 4]) -> usize {
    let bytes = kind.iter().flat_map(|part| (*part as u32).to_le_bytes());
    let id: String = bytes.map(|byte| format!("{byte:02x}")).collect();
    let known = VMBUS_TYPES.iter().position(|(known, _)| *known == id);
    known.unwrap_or(DEVICE_CLASSES - 1)
}

/// The open channels of one class, with the meaning they have in
/// [`BusMemory`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ClassChannels {
    pub channels: u64,
    pub hidden_rings: u64,
    /// 0 when this kernel has no such.
    pub hidden_data: u64,
}

/// The sample class of a count for one class of devices.
pub fn class_name(count: &str, class: usize) -> String {
    format!("{count}-{}", class_word(class))
}

/// What the VMBus devices use.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BusMemory {
    /// Shared pages of the message rings.
    pub ring_pages: u64,
    /// Shared pages of the buffers of network devices; `None` when a network
    /// device has another driver.
    pub network_pages: Option<u64>,
    /// Open channels.
    pub channels: u64,
    /// Those whose rings the host cannot read.
    pub hidden_rings: u64,
    /// Those whose data can stay hidden; `None` when this kernel has no such.
    pub hidden_data: Option<u64>,
    /// The channels by class of device.
    pub by_class: [ClassChannels; DEVICE_CLASSES],
}

impl BusMemory {
    pub(super) fn classes(&self) -> impl Iterator<Item = (String, u64)> {
        let known = [
            (RING_CLASS, Some(self.ring_pages)),
            (NETWORK_CLASS, self.network_pages),
            (CHANNEL_CLASS, Some(self.channels)),
            (HIDDEN_RING_CLASS, Some(self.hidden_rings)),
            (HIDDEN_DATA_CLASS, self.hidden_data),
        ];
        let known = known.into_iter();
        let known = known.filter_map(|(name, n)| Some((name.to_string(), n?)));
        let hidden_data = self.hidden_data;
        let used = self.by_class.into_iter().enumerate();
        let used = used.filter(|(_, own)| own.channels > 0);
        let each = used.flat_map(move |(class, own)| {
            let counts = [
                (CHANNEL_CLASS, Some(own.channels)),
                (HIDDEN_RING_CLASS, Some(own.hidden_rings)),
                (HIDDEN_DATA_CLASS, hidden_data.map(|_| own.hidden_data)),
            ];
            let counts = counts.into_iter();
            counts.filter_map(move |(name, n)| Some((class_name(name, class), n?)))
        });
        known.chain(each)
    }
}

/// One look at all of them.
#[derive(Clone, PartialEq, Eq)]
pub(super) struct Look {
    /// Every page that the host can read.
    list: SharedRuns,
    /// The bounce pools, when they could be read.
    pools: Option<Vec<DmRun>>,
    pub(super) bus: Option<BusMemory>,
}

impl Look {
    pub(super) fn pages(&self) -> u64 {
        pages_of(&self.list.runs)
    }

    pub(super) fn pool(&self) -> Option<PoolPages> {
        let pools = self.pools.as_ref()?;
        Some(PoolPages {
            shared: common_pages(&self.list.runs, pools),
            slots: pages_of(pools),
        })
    }

    /// How many of these pieces' pages are in the list; both are in order.
    pub(super) fn pages_in(&self, runs: &[DmRun]) -> u64 {
        let mut listed = self.list.runs.iter().peekable();
        let mut pages = 0;
        for run in runs {
            while listed.next_if(|own| own.to <= run.from).is_some() {}
            // The last one can reach into the next piece.
            while let Some(own) = listed.peek().filter(|own| own.from < run.to) {
                pages += own.to.min(run.to) - own.from.max(run.from);
                if own.to > run.to {
                    break;
                }
                listed.next();
            }
        }
        pages
    }

    pub(super) fn outside_pools(self) -> SharedRuns {
        self.list.without(&self.pools.unwrap_or_default())
    }
}

pub(super) fn pages_of(runs: &[DmRun]) -> u64 {
    runs.iter().map(|run| run.to - run.from).sum()
}

/// Pages that both have; no page is twice in one of them.
fn common_pages(runs: &[DmRun], ranges: &[DmRun]) -> u64 {
    let both = |a: &DmRun, b: &DmRun| a.to.min(b.to).saturating_sub(a.from.max(b.from));
    let each = |run| ranges.iter().map(move |range| both(run, range));
    runs.iter().flat_map(each).sum()
}

/// The symbols; the bus can be a module.
#[derive(Default)]
struct Symbols {
    list: u64,
    mark: u64,
    bus: u64,
}

impl LineSink for Symbols {
    fn feed(&mut self, line: Vec<u8>) -> String {
        let line = String::from_utf8_lossy(&line);
        let mut fields = line.split_ascii_whitespace();
        let (at, _, name) = (fields.next(), fields.next(), fields.next());
        let module = fields.next();
        let place = match (name, module) {
            (Some("hv_list_enc"), None) => &mut self.list,
            (Some("cc_mask"), None) => &mut self.mark,
            (Some("vmbus_connection"), None | Some("[hv_vmbus]")) => &mut self.bus,
            _ => return String::new(),
        };
        if *place == 0 {
            *place = at.map_or(0, |at| u64::from_str_radix(at, 16).unwrap_or(0));
        }
        match self.list != 0 && self.mark != 0 && self.bus != 0 {
            true => "every symbol found".to_string(),
            false => String::new(),
        }
    }
}

/// Offsets from the kernel's type data.
struct Types<'a>(Btf<'a>);

impl<'a> Types<'a> {
    fn of(data: &'a [u8]) -> Option<Self> {
        Btf::parse(data).ok().map(Self)
    }

    fn size(&self, name: &str) -> Option<u32> {
        self.0.struct_size(name).ok()
    }

    /// The offset of a member that has this many bytes.
    fn at(&self, owner: &str, member: &str, bytes: u32) -> Option<u64> {
        let found = need_member(&self.0, owner, self.size(owner)?, member, bytes);
        found.ok().map(u64::from)
    }

    fn pointer(&self, owner: &str, member: &str, to: &str) -> Option<u64> {
        let found = need_pointer(&self.0, owner, self.size(owner)?, member, to);
        found.ok().map(u64::from)
    }
}

impl Records {
    /// `None` where no hypervisor states isolation; else why there is no list.
    pub(super) fn find(
        reader: &EvidenceReader,
        symbols: &str,
        cap: usize,
    ) -> Option<Result<Self, &'static str>> {
        hypervisor_isolates(reader).then(|| {
            let mut found = Symbols::default();
            // Without the bus the scan runs to the end of the file.
            let read = stream_evidence_lines(reader, symbols, cap, &mut found);
            read.map_err(|_| NO_POOL_SYMBOL)?;
            Self::with_symbols(reader, &found)
        })
    }

    /// The same with a symbol list that was read before.
    pub(super) fn find_in(
        reader: &EvidenceReader,
        symbols: &str,
    ) -> Option<Result<Self, &'static str>> {
        hypervisor_isolates(reader).then(|| {
            let mut found = Symbols::default();
            let mut lines = symbols.lines();
            lines.find(|line| !found.feed(line.as_bytes().to_vec()).is_empty());
            Self::with_symbols(reader, &found)
        })
    }

    fn with_symbols(reader: &EvidenceReader, found: &Symbols) -> Result<Self, &'static str> {
        if found.list == 0 || found.mark == 0 {
            return Err(NO_POOL_SYMBOL);
        }
        Self::with_types(reader, found).ok_or(NO_POOL_LAYOUT)
    }

    fn with_types(reader: &EvidenceReader, found: &Symbols) -> Option<Self> {
        let btf = known_btf(read_evidence(reader, KERNEL_BTF, MAX_KERNEL_BTF_BYTES).ok()?);
        let types = Types::of(&btf)?;
        let piece = |member, bytes| types.at("hv_enc_pfn_region", member, bytes);
        if piece("list", 16)? != 0 {
            return None;
        }
        Some(Self {
            list: found.list,
            mark: found.mark,
            page: piece("pfn", 8)?,
            count: piece("count", 4)?,
            bus: Bus::find(reader, &btf, found.bus),
        })
    }

    /// Where the mark of shared pages is; `Some(None)` when they have none.
    pub(super) fn mark(&self, word: &mut Word) -> Option<Option<u64>> {
        word(self.mark).map(|mark| (mark != 0).then_some(self.mark))
    }

    /// `None` when the list is empty, as without isolation, could not be read,
    /// or changed each time.
    pub(super) fn look(
        &self,
        ram: &[(u64, u64)],
        pool: Option<PoolAddresses>,
        word: &mut Word,
    ) -> Option<Look> {
        let list = (0..LOOKS).find_map(|_| self.pages(ram, word))?;
        let pools = pool.and_then(|at| (0..LOOKS).find_map(|_| pools(at, word)));
        let bus = self.bus.as_ref();
        let bus = bus.and_then(|bus| (0..LOOKS).find_map(|_| bus.memory(word)));
        (!list.runs.is_empty()).then_some(Look { list, pools, bus })
    }

    /// The pages of the list in order.
    fn pages(&self, ram: &[(u64, u64)], word: &mut Word) -> Option<SharedRuns> {
        let mut runs = Vec::new();
        for piece in entries(self.list, 0, MAX_PIECES, word)? {
            let from = word(piece + self.page)?;
            let count = half(piece + self.count, word)?;
            let to = from.checked_add(count)?;
            let inside = |&(start, end): &(u64, u64)| start <= from && to <= end;
            // The count has a sign.
            if count == 0 || count > i32::MAX as u64 || !ram.iter().any(inside) {
                return None;
            }
            runs.push(DmRun { from, to });
        }
        in_order(runs).map(|runs| SharedRuns { runs, more: false })
    }
}

/// Sorted; `None` when a page is in two of them.
fn in_order(mut runs: Vec<DmRun>) -> Option<Vec<DmRun>> {
    runs.sort_unstable_by_key(|run| run.from);
    let apart = runs.windows(2).all(|pair| pair[0].to <= pair[1].from);
    apart.then_some(runs)
}

/// Four bytes at a place that is a multiple of 4.
fn half(at: u64, word: &mut Word) -> Option<u64> {
    Some(word(at & !7)? >> (8 * (at & 7)) & 0xffff_ffff)
}

/// One byte that says yes or no.
fn flag(at: u64, word: &mut Word) -> Option<bool> {
    match word(at & !7)? >> (8 * (at & 7)) & 0xff {
        0 => Some(false),
        1 => Some(true),
        _ => None,
    }
}

/// The records of one of the kernel's lists; each holds its entry at `offset`.
/// `None` when a link back does not fit: the list changed.
fn entries(head: u64, offset: u64, most: usize, word: &mut Word) -> Option<Vec<u64>> {
    let (mut before, mut at) = (head, word(head)?);
    let mut found = Vec::new();
    while at != head {
        if found.len() == most || word(at.checked_add(8)?)? != before {
            return None;
        }
        found.push(at.checked_sub(offset)?);
        (before, at) = (at, word(at)?);
    }
    (word(head.checked_add(8)?)? == before).then_some(found)
}

/// The pages of every bounce pool of the kernel.
fn pools(at: PoolAddresses, word: &mut Word) -> Option<Vec<DmRun>> {
    if at.list == 0 {
        return Some(vec![one_pool(at, 0, word)?]);
    }
    let nodes = entries(at.list, 0, MAX_CHANNELS, word)?;
    let each = nodes.into_iter().map(|node| {
        // All pools are the same struct.
        one_pool(at, node.wrapping_sub(at.node), word)
    });
    in_order(each.collect::<Option<_>>()?).filter(|pools| !pools.is_empty())
}

fn one_pool(at: PoolAddresses, by: u64, word: &mut Word) -> Option<DmRun> {
    let from = word(at.start.wrapping_add(by))?;
    let to = word(at.end.wrapping_add(by))?;
    let whole = from.is_multiple_of(PAGE) && to.is_multiple_of(PAGE) && from < to;
    // 2 KiB for each slot.
    let slots = word(at.slabs.wrapping_add(by))?.checked_mul(2048)?;
    (whole && slots == to - from).then_some(DmRun {
        from: from / PAGE,
        to: to / PAGE,
    })
}

impl Bus {
    fn find(reader: &EvidenceReader, btf: &[u8], at: u64) -> Option<Self> {
        if at == 0 {
            return None;
        }
        // Built into the kernel, or a module with its own types.
        let of_module = |module| read_module_btf(reader, btf, module).ok();
        let (own, net) = (of_module(BUS_MODULE), of_module(NET_MODULE));
        let types = Types::of(own.as_deref().unwrap_or(btf))?;
        let net = Types::of(net.as_deref().unwrap_or(btf));
        let channel = |member, bytes| types.at("vmbus_channel", member, bytes);
        let gpadl = types.size("vmbus_gpadl")?;
        let (offer, message) = ("vmbus_channel_offer", "vmbus_channel_offer_channel");
        Some(Self {
            channels: at.checked_add(types.at("vmbus_connection", "chn_list", 16)?)?,
            entry: channel("listentry", 16)?,
            subs: channel("sc_list", 16)?,
            kind: channel("offermsg", types.size(message)?)?
                + types.at(message, "offer", types.size(offer)?)?
                + types.at(offer, "if_type", 16)?,
            device: types.pointer("vmbus_channel", "device_obj", "hv_device")?,
            state: channel("state", 4)?,
            in_use: u64::from(
                types
                    .0
                    .enum_value(CHANNEL_STATE, "CHANNEL_OPENED_STATE")
                    .ok()?,
            ),
            ring_pages: channel("ringbuffer_pagecount", 4)?,
            ring_open: channel("ringbuffer_gpadlhandle", gpadl)?
                + types.at("vmbus_gpadl", "decrypted", 1)?,
            data_hidden: channel("co_external_memory", 1),
            net: net.as_ref().and_then(Net::find),
        })
    }

    fn memory(&self, word: &mut Word) -> Option<BusMemory> {
        let mut out = BusMemory {
            network_pages: Some(0),
            hidden_data: self.data_hidden.map(|_| 0),
            ..BusMemory::default()
        };
        let mut left = MAX_CHANNELS;
        for first in entries(self.channels, self.entry, MAX_CHANNELS, word)? {
            let more = entries(first + self.subs, self.subs, left, word)?;
            left -= more.len();
            let mut kind = [0; 4];
            for (at, part) in (first + self.kind..).step_by(4).zip(&mut kind) {
                *part = half(at, word)?;
            }
            let class = &mut out.by_class[class_of(kind)];
            for channel in std::iter::once(first).chain(more) {
                let pages = half(channel + self.ring_pages, word)?;
                let open = flag(channel + self.ring_open, word)?;
                if open {
                    out.ring_pages = out.ring_pages.checked_add(pages)?;
                }
                // The host offers a channel also without a driver for it.
                if half(channel + self.state, word)? != self.in_use {
                    continue;
                }
                out.channels += 1;
                out.hidden_rings += u64::from(!open);
                class.channels += 1;
                class.hidden_rings += u64::from(!open);
                if let (Some(at), Some(hidden)) = (self.data_hidden, &mut out.hidden_data) {
                    let own = u64::from(flag(channel + at, word)?);
                    *hidden += own;
                    class.hidden_data += own;
                }
            }
            if kind == NETWORK {
                let device = word(first + self.device)?;
                let pages = self.net.as_ref().and_then(|net| net.pages(device, word));
                let sum = out.network_pages.zip(pages);
                out.network_pages = sum.and_then(|(sum, pages)| sum.checked_add(pages));
            }
        }
        Some(out)
    }
}

impl Net {
    fn find(types: &Types<'_>) -> Option<Self> {
        let gpadl = types.size("vmbus_gpadl")?;
        let buffer = |member, pieces| {
            let at = types.at("netvsc_device", member, gpadl)?;
            Some(Buffer {
                size: at + types.at("vmbus_gpadl", "size", 4)?,
                open: at + types.at("vmbus_gpadl", "decrypted", 1)?,
                pieces: types.at("netvsc_device", pieces, 8),
            })
        };
        Some(Self {
            driver_data: types.at("hv_device", "device", types.size("device")?)?
                + types.at("device", "driver_data", 8)?,
            private: types.at("net_device", "priv", 0)?,
            back: types.pointer("net_device_context", "device_ctx", "hv_device")?,
            state: types.pointer("net_device_context", "nvdev", "netvsc_device")?,
            buffers: [
                buffer("recv_buf_gpadl_handle", "recv_buf_chunks")?,
                buffer("send_buf_gpadl_handle", "send_buf_chunks")?,
            ],
        })
    }

    /// Shared pages of the buffers of the network device behind `device`.
    fn pages(&self, device: u64, word: &mut Word) -> Option<u64> {
        if device == 0 {
            return Some(0);
        }
        let interface = word(device.checked_add(self.driver_data)?)?;
        if interface == 0 {
            // No driver.
            return Some(0);
        }
        let private = interface.checked_add(self.private)?;
        // Another driver keeps something else there.
        if word(private + self.back)? != device {
            return None;
        }
        let state = word(private + self.state)?;
        if state == 0 {
            // The interface is being set up or taken down.
            return Some(0);
        }
        let mut pages = 0;
        for buffer in &self.buffers {
            let size = half(state + buffer.size, word)?;
            if size > MAX_BUFFER {
                return None;
            }
            let pieces = match buffer.pieces {
                Some(at) => word(state + at)? != 0,
                None => false,
            };
            if pieces || flag(state + buffer.open, word)? {
                pages += size.div_ceil(PAGE);
            }
        }
        Some(pages)
    }
}

#[cfg(test)]
#[path = "opened_tests.rs"]
mod tests;
