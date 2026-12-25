// SPDX-License-Identifier: GPL-3.0-or-later
//! memveil pack: a recording, what `doctor` says here and a list of both in
//! one new file. The list is on the screen before the file is there.

use super::doctor;
use super::options::{self, Misuse, Verb, Words, misuse, path};
use super::report::{EXIT_ERROR, EXIT_INVALID, EXIT_OK, EXIT_REFUSAL, stdout_failed};
use super::shared::{analyzed, closed_to};
use crate::analysis::first_run::sealed;
use crate::capture::child::with_access_of_caller;
use crate::capture::reader::{default_limits, read_capture_os};
use crate::platform::gzip::GzipWriter;
use crate::platform::new_file::NewFile;
use crate::platform::signal::LiveSignalSource;
use crate::platform::stdout::write_stdout;
use crate::render::shared::quoted;
use crate::render::text::escape_text;
use crate::say::{Refusal, Stop, stop};
use std::ffi::{OsStr, OsString};
use std::fmt::Write as _;
use std::fs::{File, Metadata};
use std::io::{self, ErrorKind, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

const OUTPUT: &str = "--output";
/// Where all files of a pack are.
const ROOT: &str = "memveil-pack";
const CONTENTS: &str = "CONTENTS.txt";
const DOCTOR: &str = "doctor.json";
/// The files that a recording can have, and what each says.
const MEMBERS: [(&str, &str); 3] = [
    ("session.json", SESSION),
    ("checkpoint.json", SESSION),
    (
        "events.ndjson",
        "one line for each event: when, how many bytes, which device or driver",
    ),
];
const SESSION: &str = "how it was recorded, how complete it is, the guest, its drivers and disks";
/// The largest size that a header of this form can have.
const MAX_SIZE: u64 = 0o77_777_777_777;
const BLOCK: usize = 512;
/// The command that root starts for a recording that only root can open.
const AGAIN: &str = "memveil pack DIR -o FILE";

/// The options of the pack verb.
pub(crate) const VERB: Verb = Verb {
    name: "pack",
    usage: "usage: memveil pack --output FILE DIR\n",
    about: "Put a recording in one new file, to send it to somebody or to keep it. The file \
        also has what memveil doctor says about this machine, and a list of what is inside. \
        The list is printed before the file is written. Nothing is sent.",
    examples: &[(
        "memveil pack ./rec --output rec.tar.gz",
        "the recording in ./rec",
    )],
    options: &[path(OUTPUT, "FILE", "the new file, a .tar.gz; also -o FILE").short("-o")],
    sources: false,
    more: &[
        "There are no memory contents, memory addresses or keys inside. It is not anonymous: \
         it names the kernel, its modules and the devices. Read it before you send it.",
        "Pack on the machine that recorded, with sudo: root sees more for doctor. A recording \
         that was cut off or changed is packed too, and the list says so. To read one, \
         unpack it: tar -xzf FILE, then memveil report memveil-pack/recording.",
        "A recording under sudo that was cut off still belongs to root. For that one: \
         sudo env -u SUDO_UID -u SUDO_GID memveil pack DIR -o FILE",
    ],
    exits: &[
        (0, "the file is there, also when the recording is not whole"),
        (1, "an error while writing; no part of the file is left"),
        (
            2,
            "wrong options, no recording there, or one that cannot be opened",
        ),
        (3, "the file exists already, or cannot be made there"),
    ],
    support: false,
    page: "recording.md",
    words: Words::Dir,
};

#[derive(Debug)]
struct Options {
    output: OsString,
    dir: OsString,
}

fn parse(args: &[OsString]) -> Result<Options, Misuse> {
    let found = options::parse(&VERB, args)?;
    if found.dir.is_empty() {
        return Err(misuse("missing capture directory"));
    }
    let output = found.path(OUTPUT);
    Ok(Options {
        output: output.ok_or_else(|| misuse("missing --output"))?.to_owned(),
        dir: found.dir.to_owned(),
    })
}

/// One file of the pack.
struct Member {
    name: String,
    says: &'static str,
    size: u64,
    from: Box<dyn Read>,
}

impl Member {
    fn text(name: &str, says: &'static str, text: String) -> Self {
        Self {
            name: name.to_string(),
            says,
            size: text.len() as u64,
            from: Box::new(io::Cursor::new(text)),
        }
    }
}

/// How much of a recording is there.
#[derive(Clone, Debug, PartialEq, Eq)]
enum State {
    Whole,
    CutOff,
    Damaged(String),
}

struct Found {
    members: Vec<Member>,
    state: State,
    /// Other files in the directory, which stay out.
    others: usize,
    /// When the recording was written.
    mtime: u64,
}

/// Open a file of the recording; none when it is not there.
fn open_member(dir: &OsStr, name: &str) -> io::Result<Option<File>> {
    let mut open = std::fs::OpenOptions::new();
    // Never waits for the other side of a pipe.
    open.read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    match open.open(Path::new(dir).join(name)) {
        Ok(file) if file.metadata()?.is_file() => Ok(Some(file)),
        Ok(_) => Err(io::Error::other("it is no regular file")),
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => Ok(None),
        Err(e) => Err(e),
    }
}

const CHANGED: &str = "it was changed just now";

/// What tells that a file is still the one that was checked.
fn mark(about: &Metadata) -> [i64; 4] {
    let (inode, size) = (about.ino() as i64, about.len() as i64);
    [inode, size, about.mtime(), about.mtime_nsec()]
}

/// Find the files of a recording and check them. Any state is packed, but not
/// what is no recording or cannot be opened.
fn look(dir: &OsStr) -> Result<Found, Refusal> {
    let cannot = |why: Refusal| why.after("cannot read the recording: ");
    let stat = |name| std::fs::symlink_metadata(Path::new(dir).join(name)).ok();
    let before = MEMBERS.map(|(name, _)| stat(name).as_ref().map(mark));
    let read = read_capture_os(dir, true, default_limits());
    let (mut state, refusal) = match read {
        Ok(reader) => {
            let partial = reader.partial;
            let state = match analyzed(reader) {
                Err(why) => State::Damaged(why.reason),
                Ok(_) if partial => State::CutOff,
                Ok((rep, (session, _))) if sealed(&rep, &session) => State::Whole,
                Ok(_) => State::Damaged("its checksums are not there".to_string()),
            };
            (state, None)
        }
        Err(e) => (State::Damaged(e.message.clone()), Some(Refusal::from(e))),
    };
    if let Some(why) = &refusal
        && why.reason == "the recording is still being written"
    {
        return Err(cannot(why.clone()));
    }
    let mut members = Vec::new();
    let mut mtime = 0;
    for ((name, says), before) in MEMBERS.into_iter().zip(before) {
        let file = match open_member(dir, name) {
            Ok(Some(file)) => file,
            Ok(None) => {
                if before.is_some() && state == State::Whole {
                    state = State::Damaged(CHANGED.to_string());
                }
                continue;
            }
            Err(e) => return Err(cannot(refusal.unwrap_or(format!("{name}: {e}").into()))),
        };
        let about = file.metadata().map_err(|e| cannot(e.to_string().into()))?;
        if about.len() > MAX_SIZE {
            return Err(cannot(format!("{name} is too large").into()));
        }
        if before != Some(mark(&about)) && state == State::Whole {
            state = State::Damaged(CHANGED.to_string());
        }
        if members.is_empty() {
            mtime = about.mtime().clamp(0, MAX_SIZE as i64) as u64;
        }
        members.push(Member {
            name: format!("recording/{name}"),
            says,
            size: about.len(),
            from: Box::new(file),
        });
    }
    if members.is_empty() {
        let none = || "there is no recording".into();
        return Err(cannot(refusal.unwrap_or_else(none)));
    }
    let all = std::fs::read_dir(dir).map_or(0, |list| list.flatten().count());
    Ok(Found {
        others: all.saturating_sub(members.len()),
        members,
        state,
        mtime,
    })
}

/// The list of what is inside, for the screen and for the file.
fn contents(found: &Found) -> String {
    let mut out = format!("In this file of memveil {}:\n\n", crate::PRODUCT_VERSION);
    for member in &found.members {
        let (name, size) = (&member.name, member.size);
        writeln!(out, "{ROOT}/{name}  {size} bytes\n    {}", member.says).unwrap();
    }
    write!(out, "{ROOT}/{CONTENTS}\n    this list\n\n").unwrap();
    match &found.state {
        State::Whole => out += "The recording is whole: its checksums are right.\n",
        State::CutOff => {
            out += "The recording is not whole: it was cut off.\n\
                    memveil report --allow-partial shows what is left.\n";
        }
        State::Damaged(why) => {
            let why = escape_text(why);
            writeln!(
                out,
                "The recording is not whole: {why}.\n\
                 It was changed or is damaged, so nobody checked what its files have."
            )
            .unwrap();
        }
    }
    if found.others > 0 {
        let files = if found.others == 1 { "file" } else { "files" };
        writeln!(
            out,
            "{} other {files} in that directory stayed out.",
            found.others
        )
        .unwrap();
    }
    out + "\nMemVeil writes none of these: memory contents, memory addresses, page numbers,\n\
           keys, names of hosts, users or files of yours, command lines.\n\
           Not anonymous: the kernel, its modules, the boot and the devices are named.\n\
           Read the files before you send them.\n"
}

/// The header of one regular file (ustar), without an owner.
fn header(name: &str, size: u64, mtime: u64) -> [u8; BLOCK] {
    let mut out = [0; BLOCK];
    let mut put = |at: usize, text: &str| {
        out[at..at + text.len()].copy_from_slice(text.as_bytes());
    };
    put(0, name);
    put(100, "0000600");
    put(108, "0000000");
    put(116, "0000000");
    put(124, &format!("{size:011o}"));
    put(136, &format!("{mtime:011o}"));
    // The sum counts its own place as blanks.
    put(148, "        ");
    put(156, "0");
    put(257, "ustar\0");
    put(263, "00");
    let sum: u32 = out.iter().map(|byte| u32::from(*byte)).sum();
    out[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    out
}

/// Write the archive; `stopped` is asked again and again.
fn write_pack<W: Write>(
    to: W,
    members: &mut [Member],
    mtime: u64,
    mut stopped: impl FnMut() -> bool,
) -> io::Result<W> {
    let mut gzip = GzipWriter::new(to)?;
    let mut chunk = vec![0; 64 * 1024];
    for member in members {
        let name = format!("{ROOT}/{}", member.name);
        gzip.write_all(&header(&name, member.size, mtime))?;
        let mut left = member.size;
        while left > 0 {
            if stopped() {
                return Err(io::Error::other("stopped"));
            }
            let most = chunk.len().min(usize::try_from(left).unwrap_or(usize::MAX));
            // A file that grows meanwhile keeps the size of its header.
            let got = match member.from.read(&mut chunk[..most]) {
                Ok(0) => return Err(io::Error::other(format!("{name} became shorter"))),
                Ok(got) => got,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            };
            gzip.write_all(&chunk[..got])?;
            left -= got as u64;
        }
        let rest = (member.size % BLOCK as u64) as usize;
        if rest > 0 {
            gzip.write_all(&[0; BLOCK][rest..])?;
        }
    }
    gzip.write_all(&[0; 2 * BLOCK])?;
    gzip.finish()
}

/// Run the pack verb; return the process exit code.
pub(crate) fn run_pack(args: &[OsString]) -> i64 {
    match options::read(&VERB, args, parse) {
        Ok(options) => pack(&options).unwrap_or_else(|stop| stop.tell(VERB.name)),
        Err(code) => code,
    }
}

fn pack(options: &Options) -> Result<i64, Stop> {
    let output = Path::new(&options.output);
    let error = stop::<String>(EXIT_ERROR);
    // Under sudo the files are read and written as the user who called it.
    let look = |who| {
        // Gone again at once: is there a place for it?
        NewFile::create(output, OUTPUT).map_err(stop(EXIT_REFUSAL))?;
        look(&options.dir)
            .map_err(|why| closed_to(who, &options.dir, AGAIN).unwrap_or(why))
            .map_err(stop(EXIT_INVALID))
    };
    let mut found = with_access_of_caller(look).map_err(&error)??;
    let doctor = doctor::json_of_this_machine().map_err(stop(EXIT_ERROR))?;
    let says = "what memveil doctor says about the machine where this was packed";
    found.members.push(Member::text(DOCTOR, says, doctor));
    let list = contents(&found);
    if write_stdout(&list).is_err() {
        return Ok(stdout_failed(VERB.name));
    }
    found.members.push(Member::text(CONTENTS, "", list));
    let mut signals = LiveSignalSource::new();
    let armed = signals.setup();
    if !armed.ok {
        return Err(error(armed.message));
    }
    let write = |_| {
        let new = NewFile::create(output, OUTPUT).map_err(stop(EXIT_REFUSAL))?;
        let stopped = || signals.check().state == "pending";
        write_pack(new, &mut found.members, found.mtime, stopped)
            .and_then(NewFile::publish)
            .map_err(|e| error(format!("cannot write the file of {OUTPUT}: {e}")))
    };
    with_access_of_caller(write).map_err(&error)??;
    let name = quoted(&options.output.to_string_lossy());
    // The file is there, also when nobody reads this any more.
    let _ = write_stdout(&format!("\nPacked in {name}\n"));
    Ok(EXIT_OK)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::gzip::gunzip_member;
    use crate::platform::test_support::{TestDir, repo_root};

    fn copy_of(fixture: &str) -> TestDir {
        let tmp = TestDir::create("memveil-pack").expect("dir");
        let from = repo_root().join("tests/fixtures/reader").join(fixture);
        for entry in std::fs::read_dir(from).expect("fixture") {
            let entry = entry.expect("entry");
            std::fs::copy(entry.path(), tmp.path().join(entry.file_name())).expect("copy");
        }
        tmp
    }

    /// Name, content and header of each file.
    fn unpack(raw: &[u8]) -> Vec<(String, Vec<u8>, Vec<u8>)> {
        let tar = gunzip_member(raw);
        assert!(tar.ok, "{}", tar.message);
        let (mut rest, mut out) = (&tar.data[..], Vec::new());
        while rest[0] != 0 {
            let text = |at: usize, len: usize| {
                let end = rest[at..at + len].iter().position(|b| *b == 0);
                String::from_utf8(rest[at..at + end.unwrap_or(len)].to_vec()).unwrap()
            };
            let size = usize::from_str_radix(&text(124, 12), 8).unwrap();
            let sum: u32 = rest[..BLOCK].iter().map(|b| u32::from(*b)).sum();
            let own: u32 = rest[148..156].iter().map(|b| u32::from(*b)).sum();
            let want = u32::from_str_radix(&text(148, 6), 8).unwrap();
            assert_eq!(sum - own + 8 * 32, want);
            let data = rest[BLOCK..BLOCK + size].to_vec();
            out.push((text(0, 100), data, rest[..BLOCK].to_vec()));
            rest = &rest[BLOCK + size.next_multiple_of(BLOCK)..];
        }
        assert!(rest.len() == 2 * BLOCK && rest.iter().all(|b| *b == 0));
        out
    }

    fn pack_of(dir: &Path) -> (Found, Vec<u8>) {
        let mut found = look(dir.as_os_str()).unwrap();
        let raw = write_pack(Vec::new(), &mut found.members, found.mtime, || false).unwrap();
        (found, raw)
    }

    #[test]
    fn a_pack_has_the_bytes_of_the_recording_and_no_owner() {
        let tmp = copy_of("sealed-complete");
        let (found, raw) = pack_of(tmp.path());
        assert_eq!((&found.state, found.others), (&State::Whole, 0));
        let files = unpack(&raw);
        assert_eq!(files.len(), 2);
        for ((name, data, head), own) in files.iter().zip(["session.json", "events.ndjson"]) {
            assert_eq!(*name, format!("memveil-pack/recording/{own}"));
            assert!(*data == std::fs::read(tmp.path().join(own)).unwrap());
            assert_eq!(&head[100..124], b"0000600\x000000000\x000000000\x00");
            assert_eq!(&head[136..147], format!("{:011o}", found.mtime).as_bytes());
            assert_eq!(&head[156..157], b"0");
            assert_eq!(&head[257..265], b"ustar\x0000");
            assert!(head[265..].iter().all(|b| *b == 0));
        }
        let about = std::fs::metadata(tmp.path().join("session.json")).unwrap();
        assert_eq!(found.mtime, about.mtime() as u64);
        // The same recording gives the same bytes.
        assert!(pack_of(tmp.path()).1 == raw);
    }

    #[test]
    fn the_list_says_how_much_of_the_recording_is_there() {
        let tmp = copy_of("sealed-complete");
        let list = |others| {
            let found = look(tmp.path().as_os_str()).unwrap();
            assert_eq!(found.others, others);
            contents(&found)
        };
        let whole = list(0);
        let size = std::fs::metadata(tmp.path().join("events.ndjson")).unwrap();
        let line = format!(
            "memveil-pack/recording/events.ndjson  {} bytes\n",
            size.len()
        );
        assert!(whole.contains(&line), "{whole}");
        assert!(whole.contains("The recording is whole"), "{whole}");
        assert!(whole.contains("memory contents, memory addresses"));
        assert!(whole.is_ascii() && whole.lines().all(|line| line.len() <= 78));
        // One changed byte, and a file of somebody else.
        let events = tmp.path().join("events.ndjson");
        let mut raw = std::fs::read(&events).unwrap();
        raw.pop();
        std::fs::write(&events, raw).unwrap();
        std::fs::write(tmp.path().join("secret-name"), "x").unwrap();
        let damaged = list(1);
        assert!(
            damaged.contains("The recording is not whole: "),
            "{damaged}"
        );
        assert!(damaged.contains("\n1 other file in that directory stayed out.\n"));
        assert!(!damaged.contains("secret"), "{damaged}");
        let cut = copy_of("open-checkpoint");
        let found = look(cut.path().as_os_str()).unwrap();
        assert_eq!(found.state, State::CutOff);
        let list = contents(&found);
        assert!(list.contains("it was cut off.\nmemveil report --allow-partial"));
        assert!(list.contains("recording/checkpoint.json"), "{list}");
    }

    #[test]
    fn what_is_no_recording_is_refused() {
        let tmp = TestDir::create("memveil-pack").expect("dir");
        let no = |dir: &Path| look(dir.as_os_str()).err().expect("refused").reason;
        let said = "cannot read the recording: not a memveil capture";
        assert!(no(tmp.path()).starts_with(said));
        assert!(no(&tmp.path().join("none")).contains("does not exist"));
        let events = tmp.path().join("events.ndjson");
        std::os::unix::fs::symlink("/etc/passwd", &events).unwrap();
        assert!(look(tmp.path().as_os_str()).is_err());
        // One that is being written, as long as its directory is locked.
        let open = copy_of("open-checkpoint");
        let lock = File::open(open.path()).unwrap();
        lock.lock().unwrap();
        assert!(no(open.path()).contains("still being written"));
    }

    #[test]
    fn a_file_that_shrinks_and_a_stop_are_errors() {
        let member = |size| {
            let mut member = Member::text("x", "", "ab".to_string());
            member.size = size;
            [member]
        };
        assert!(write_pack(Vec::new(), &mut member(3), 0, || false).is_err());
        assert!(write_pack(Vec::new(), &mut member(2), 0, || true).is_err());
        // One that grows keeps the size of the header.
        let raw = write_pack(Vec::new(), &mut member(1), 0, || false).unwrap();
        assert_eq!(unpack(&raw)[0].1, b"a");
    }
}
