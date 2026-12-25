// SPDX-License-Identifier: GPL-3.0-or-later
//! Tracing programs on functions of a loaded kernel module.
//!
//! Aya 0.16 attaches only to functions of the kernel image: it cannot name
//! the type data of a module. So the same object is prepared here a second
//! time with Aya's own parser, bound to the maps that Aya made, and its
//! programs go to the kernel with five commands of bpf(). When Aya can name
//! a module, this file can go.

use super::attach::{AttachKind, AttachSpec};
use super::{kernel_btf, kernel_types};
use crate::platform::btf::{MAX_KERNEL_BTF_BYTES, join_split_btf};
use crate::platform::live_types::module_btf_path;
use crate::platform::reader::read_host_file;
use aya::maps::{Map, MapData};
use aya::programs::ProgramError;
use aya::sys::SyscallError;
use aya::{Btf, BtfError, Ebpf, EbpfError, Endianness, VerifierLogLevel};
use aya_obj::btf::{BtfFeature, BtfKind};
use aya_obj::generated::{
    bpf_attach_type, bpf_attr, bpf_btf_info, bpf_cmd, bpf_func_info, bpf_line_info, bpf_prog_type,
};
use aya_obj::{Object, VerifierLog};
use std::io;
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd, RawFd};

/// First and largest size of the verifier's log, as in Aya.
const LOG_BYTES: (usize, usize) = (10 * 1024, (u32::MAX >> 8) as usize);
/// The kernel's limit for the name of a module, with the final zero.
const NAME_BYTES: usize = 64;

/// The programs of one object, ready to load.
pub struct ModulePrograms {
    object: Object,
    /// The object's own type data in the kernel.
    types: Option<OwnedFd>,
    /// The last module asked for.
    module: Option<Module>,
}

/// The type data of one loaded module.
struct Module {
    name: String,
    fd: OwnedFd,
    types: Btf,
}

/// The data of a map of the kinds that the probe objects have.
pub fn map_data(map: &Map) -> Option<&MapData> {
    match map {
        Map::Array(data) | Map::HashMap(data) | Map::PerCpuArray(data) | Map::RingBuf(data) => {
            Some(data)
        }
        _ => None,
    }
}

impl ModulePrograms {
    /// Prepare `elf` as Aya did for `bpf`, with the same maps. The programs
    /// name these maps by number, so load them while `bpf` is open.
    pub fn new(elf: &[u8], bpf: &Ebpf) -> Result<Self, EbpfError> {
        let mut object = Object::parse(elf)?;
        let mut types = own_types(&mut object, |_| true);
        if types.is_err() {
            object = Object::parse(elf)?;
            types = own_types(&mut object, |kind| !NEWER_KINDS.contains(&kind));
        }
        let types = types?;
        if object.has_btf_relocations() {
            object.relocate_btf(&kernel_types()?)?;
        }
        let maps = std::mem::take(&mut object.maps);
        let numbers = maps.iter().filter_map(|(name, map)| {
            let fd = map_data(bpf.map(name)?)?.fd().as_fd().as_raw_fd();
            Some((name.as_str(), fd, map))
        });
        let text = object.functions.keys().map(|(section, _)| *section);
        let text = text.collect();
        object.relocate_maps(numbers, &text)?;
        object.relocate_calls(&text)?;
        // Older than the type data of modules, as the name of a program below.
        object.sanitize_functions(|| true);
        Ok(Self {
            object,
            types,
            module: None,
        })
    }

    /// Load the program of one site through the verifier.
    pub fn load(&mut self, site: &AttachSpec) -> Result<OwnedFd, ProgramError> {
        let attach_type = match site.kind {
            AttachKind::FEntry => bpf_attach_type::BPF_TRACE_FENTRY,
            AttachKind::FExit => bpf_attach_type::BPF_TRACE_FEXIT,
            AttachKind::Tracepoint => return Err(ProgramError::UnexpectedProgramType),
        };
        let name = site.module.as_deref().unwrap_or_default();
        if self.module.as_ref().is_none_or(|have| have.name != name) {
            self.module = Some(Module::open(name)?);
        }
        let (Some(module), Some(program)) = (&self.module, self.object.programs.get(&site.program))
        else {
            return Err(ProgramError::NotLoaded);
        };
        let function = &self.object.functions[&program.function_key()];
        let target = module
            .types
            .id_by_type_name_kind(&site.target_a, BtfKind::Func)?;
        let functions = function.func_info.func_info_bytes();
        let lines = function.line_info.line_info_bytes();

        let mut attr = empty_attr();
        // SAFETY: every bit pattern is a valid value of these plain numbers.
        let load = unsafe { &mut attr.__bindgen_anon_3 };
        load.prog_type = bpf_prog_type::BPF_PROG_TYPE_TRACING as u32;
        load.expected_attach_type = attach_type as u32;
        load.attach_btf_id = target;
        load.__bindgen_anon_1.attach_btf_obj_fd = module.fd.as_raw_fd() as u32;
        load.insns = function.instructions.as_ptr() as u64;
        load.insn_cnt = function.instructions.len() as u32;
        load.license = program.license.as_ptr() as u64;
        let room = load.prog_name.len() - 1;
        for (to, from) in load.prog_name[..room].iter_mut().zip(site.program.bytes()) {
            *to = from as _;
        }
        if let Some(types) = &self.types {
            load.prog_btf_fd = types.as_raw_fd() as u32;
            if function.func_info_rec_size > 0 {
                load.func_info = functions.as_ptr() as u64;
                load.func_info_cnt = function.func_info.len() as u32;
                load.func_info_rec_size = size_of::<bpf_func_info>() as u32;
            }
            if function.line_info_rec_size > 0 {
                load.line_info = lines.as_ptr() as u64;
                load.line_info_cnt = function.line_info.len() as u32;
                load.line_info_rec_size = size_of::<bpf_line_info>() as u32;
            }
        }
        with_log(|log| {
            // SAFETY: as above.
            let load = unsafe { &mut attr.__bindgen_anon_3 };
            if !log.is_empty() {
                load.log_level = VerifierLogLevel::default().bits();
                load.log_buf = log.as_mut_ptr() as u64;
                load.log_size = log.len() as u32;
            }
            new_fd(bpf_cmd::BPF_PROG_LOAD, &mut attr)
        })
        .map_err(|(io_error, verifier_log)| ProgramError::LoadError {
            io_error,
            verifier_log,
        })
    }
}

/// Attach a loaded program where it was loaded for. It stays attached, and
/// the module cannot be unloaded, until the result is dropped.
pub fn attach(program: &OwnedFd) -> Result<OwnedFd, ProgramError> {
    let mut attr = empty_attr();
    attr.raw_tracepoint.prog_fd = program.as_raw_fd() as u32;
    new_fd(bpf_cmd::BPF_RAW_TRACEPOINT_OPEN, &mut attr)
        .map_err(|error| failed("bpf_raw_tracepoint_open", error))
}

impl Module {
    fn open(name: &str) -> Result<Self, ProgramError> {
        let absent = || failed("bpf_btf_get_next_id", io::ErrorKind::NotFound.into());
        let read = |path: &str| {
            read_host_file(path, "btf", MAX_KERNEL_BTF_BYTES)
                .map_err(|error| failed("read", io::Error::other(error.to_string())))
        };
        let (id, fd) = module_fd(name)?.ok_or_else(absent)?;
        let split = read(&module_btf_path(name).ok_or_else(absent)?)?;
        // Loaded again in between: the ids would be those of the old one.
        if module_fd(name)?.is_none_or(|(now, _)| now != id) {
            return Err(absent());
        }
        let kernel =
            kernel_btf().map_err(|error| failed("read", io::Error::other(error.to_string())))?;
        let joined =
            join_split_btf(&kernel, &split).map_err(|why| failed("read", io::Error::other(why)))?;
        Ok(Self {
            name: name.to_string(),
            fd,
            types: Btf::parse(&joined, Endianness::default())?,
        })
    }
}

/// The kernel's type data of the module `name` with its number, which is never
/// used twice: ask for one after another.
fn module_fd(name: &str) -> Result<Option<(u32, OwnedFd)>, ProgramError> {
    let mut id = 0;
    loop {
        let mut attr = empty_attr();
        attr.__bindgen_anon_6.__bindgen_anon_1.start_id = id;
        match command(bpf_cmd::BPF_BTF_GET_NEXT_ID, &mut attr) {
            Ok(_) => {}
            Err(error) if error.raw_os_error() == Some(libc::ENOENT) => return Ok(None),
            Err(error) => return Err(failed("bpf_btf_get_next_id", error)),
        }
        // SAFETY: the kernel wrote this number, and any number is valid.
        id = unsafe { attr.__bindgen_anon_6.next_id };
        let mut attr = empty_attr();
        attr.__bindgen_anon_6.__bindgen_anon_1.btf_id = id;
        let fd = match new_fd(bpf_cmd::BPF_BTF_GET_FD_BY_ID, &mut attr) {
            Ok(fd) => fd,
            // Unloaded since the last call.
            Err(error) if error.raw_os_error() == Some(libc::ENOENT) => continue,
            Err(error) => return Err(failed("bpf_btf_get_fd_by_id", error)),
        };
        if kernel_name(&fd)?.as_deref() == Some(name.as_bytes()) {
            return Ok(Some((id, fd)));
        }
    }
}

/// The name of type data that is the kernel's own; none for a program's.
fn kernel_name(fd: &OwnedFd) -> Result<Option<Vec<u8>>, ProgramError> {
    let mut name = [0u8; NAME_BYTES];
    // SAFETY: a struct of plain numbers, for which all-zero is valid.
    let mut info: bpf_btf_info = unsafe { std::mem::zeroed() };
    info.name = name.as_mut_ptr() as u64;
    info.name_len = name.len() as u32;
    let mut attr = empty_attr();
    attr.info.bpf_fd = fd.as_raw_fd() as u32;
    attr.info.info = std::ptr::from_mut(&mut info) as u64;
    attr.info.info_len = size_of::<bpf_btf_info>() as u32;
    command(bpf_cmd::BPF_OBJ_GET_INFO_BY_FD, &mut attr)
        .map_err(|error| failed("bpf_obj_get_info_by_fd", error))?;
    let len = name.iter().position(|byte| *byte == 0).unwrap_or(0);
    Ok((info.kernel_btf != 0).then(|| name[..len].to_vec()))
}

/// What a kernel with type data of modules can still refuse in ours.
const NEWER_KINDS: [BtfFeature; 5] = [
    BtfFeature::DataSecZero,
    BtfFeature::Float,
    BtfFeature::DeclTag,
    BtfFeature::TypeTag,
    BtfFeature::Enum64,
];

/// The object's own type data in the kernel, with the kinds that it `knows`.
/// Aya writes the others in an older way.
fn own_types(
    object: &mut Object,
    knows: impl FnMut(BtfFeature) -> bool,
) -> Result<Option<OwnedFd>, EbpfError> {
    let types = object.fixup_and_sanitize_btf(|| Some(knows))?;
    let types = types.map(|types| types.to_bytes());
    Ok(types.map(|bytes| load_types(&bytes)).transpose()?)
}

/// Give the kernel the object's own type data.
fn load_types(bytes: &[u8]) -> Result<OwnedFd, BtfError> {
    with_log(|log| {
        let mut attr = empty_attr();
        attr.__bindgen_anon_7.btf = bytes.as_ptr() as u64;
        attr.__bindgen_anon_7.btf_size = bytes.len() as u32;
        if !log.is_empty() {
            attr.__bindgen_anon_7.btf_log_level = VerifierLogLevel::default().bits();
            attr.__bindgen_anon_7.btf_log_buf = log.as_mut_ptr() as u64;
            attr.__bindgen_anon_7.btf_log_size = log.len() as u32;
        }
        new_fd(bpf_cmd::BPF_BTF_LOAD, &mut attr)
    })
    .map_err(|(io_error, verifier_log)| BtfError::LoadError {
        io_error,
        verifier_log,
    })
}

/// Try without a log, and after a refusal with one that is large enough.
fn with_log<T>(
    mut try_load: impl FnMut(&mut [u8]) -> io::Result<T>,
) -> Result<T, (io::Error, VerifierLog)> {
    let mut log = Vec::new();
    loop {
        let error = match try_load(&mut log) {
            Ok(done) => return Ok(done),
            Err(error) => error,
        };
        let full = error.raw_os_error() == Some(libc::ENOSPC) && log.len() < LOG_BYTES.1;
        if log.is_empty() || full {
            log = vec![0; (log.len() * 10).clamp(LOG_BYTES.0, LOG_BYTES.1)];
            continue;
        }
        log.truncate(log.iter().position(|byte| *byte == 0).unwrap_or(log.len()));
        let text = String::from_utf8_lossy(&log).into_owned();
        return Err((error, VerifierLog::new(text)));
    }
}

fn failed(call: &'static str, io_error: io::Error) -> ProgramError {
    SyscallError { call, io_error }.into()
}

pub(super) fn empty_attr() -> bpf_attr {
    // SAFETY: a union of plain numbers, for which all-zero is valid.
    unsafe { std::mem::zeroed() }
}

/// One bpf() command. Addresses in `attr` must be of memory that lives.
pub(super) fn command(cmd: bpf_cmd, attr: &mut bpf_attr) -> io::Result<RawFd> {
    // SAFETY: `attr` is a live union of the size given; the callers in this
    // module put only addresses of their own live buffers into it.
    let done = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            cmd as libc::c_long,
            std::ptr::from_mut(attr),
            size_of::<bpf_attr>(),
        )
    };
    if done < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(done as RawFd)
}

/// One command that makes a new descriptor.
pub(super) fn new_fd(cmd: bpf_cmd, attr: &mut bpf_attr) -> io::Result<OwnedFd> {
    let fd = command(cmd, attr)?;
    // SAFETY: these commands return a new descriptor that nobody else has.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refusal_brings_the_whole_log() {
        let mut sizes = Vec::new();
        let done: Result<(), _> = with_log(|log| {
            sizes.push(log.len());
            if let Some(text) = log.get_mut(..5) {
                text.copy_from_slice(b"why\0x");
            }
            let short = log.len() < 200_000 && !log.is_empty();
            Err(io::Error::from_raw_os_error(if short {
                libc::ENOSPC
            } else {
                libc::EACCES
            }))
        });
        let (error, log) = done.expect_err("refused");
        assert_eq!(sizes, [0, 10_240, 102_400, 1_024_000]);
        assert_eq!(error.raw_os_error(), Some(libc::EACCES));
        assert_eq!(log.to_string(), "why");
        assert!(with_log(|log| Ok(log.len())).is_ok_and(|len| len == 0));
    }

    #[test]
    fn a_log_that_never_fits_ends() {
        let done: Result<(), _> = with_log(|_| Err(io::Error::from_raw_os_error(libc::ENOSPC)));
        assert_eq!(
            done.expect_err("refused").0.raw_os_error(),
            Some(libc::ENOSPC)
        );
    }

    #[test]
    fn a_module_that_is_not_loaded_is_named_by_the_kernel_call() {
        for name in ["", "../vmlinux", "memveil_no_such_module"] {
            let error = Module::open(name).err().expect("refused").to_string();
            assert!(!error.contains("/sys/kernel/btf/vmlinux"), "{error}");
        }
    }
}
