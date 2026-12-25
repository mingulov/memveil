// SPDX-License-Identifier: GPL-3.0-or-later
use super::*;
use crate::analysis::changes::tests::guest;
use crate::capture::shared_places::IMAGE_CLASS as IMAGE;
use crate::cli::options;
use crate::cli::shared::VERB;
use crate::model::sharing::{MAX_SHARED_RANGES, NAMED, ReturnedBefore, SharedRange, Sharer};
use crate::render::shared::Fact;
use std::ffi::OsString;

fn limits(list: &[&str]) -> Result<Limits, String> {
    let list: Vec<OsString> = list.iter().map(OsString::from).collect();
    let found = options::parse(&VERB, &list).map_err(|e| e.message)?;
    Limits::read(&found).map_err(|e| e.message)
}

fn by(function: &str, module: Option<&str>) -> Sharer {
    Sharer {
        function: function.into(),
        module: module.map(str::to_string),
        module_loaded_at_end: module.map(|_| true),
        reason: NAMED.into(),
    }
}

/// The guest with these shares: caller, pages, pages given back and pages
/// whose return failed; and with these returns of older memory: caller, pages
/// and failed pages. The page tables agree and were read at both ends.
fn recording(shares: &[(Sharer, u64, u64, u64)], old: &[(Sharer, u64, u64)]) -> Session {
    let mut out = guest();
    let (mut first, mut row) = (
        out.exposure.samples[0].clone(),
        out.exposure.sources[0].clone(),
    );
    first.sample_id = "direct-map-baseline".into();
    (first.start_ns, first.end_ns) = (10, 18);
    (row.window_start_ns, row.window_end_ns) = (10, 18);
    out.exposure.samples.push(first);
    out.exposure.sources.push(row);
    let sharing = out.exposure.sharing.as_mut().unwrap();
    let ranges = shares.iter().zip(1..);
    sharing.ranges = ranges
        .map(|((sharer, pages, back, failed), id)| SharedRange {
            range_id: format!("r-{id}"),
            pages: *pages,
            returned_pages: *back,
            failed_pages: *failed,
            opened: (20, 21),
            last_return: (*back > 0).then_some((30, 31)),
            sharer: sharer.clone(),
        })
        .collect();
    let groups = old.iter().map(|(caller, pages, failed)| {
        let came = *pages > 0;
        ReturnedBefore {
            caller: caller.clone(),
            calls: came.into(),
            pages: *pages,
            failed_pages: *failed,
            first: came.then_some((40, 41)),
            last: came.then_some((40, 41)),
        }
    });
    sharing.returned_before = groups.collect();
    sharing.shared_pages = shares.iter().map(|s| s.1).sum();
    sharing.returned_pages = shares.iter().map(|s| s.2).sum();
    sharing.returned_unseen_pages = old.iter().map(|o| o.1).sum();
    sharing.failed_unseen_pages = old.iter().map(|o| o.2).sum();
    sharing.validate().expect("coherent");
    let more = i128::from(sharing.shared_pages)
        - i128::from(sharing.returned_pages + sharing.returned_unseen_pages);
    grow(&mut out, more);
    out
}

/// More pages are shared at the end.
fn grow(session: &mut Session, pages: i128) {
    for (key, n) in &mut session.exposure.samples[0].counts {
        if key == "direct-enc-marked-slots" {
            *n = (i128::from(*n) - pages) as u64;
        }
    }
}

fn uncompared(mut session: Session) -> Session {
    let sharing = session.exposure.sharing.as_mut().unwrap();
    sharing.crosscheck = "unknown".into();
    sharing.crosscheck_reason = "sweep-missing".into();
    sharing.crosscheck_pages = None;
    session
}

/// The report of a sealed recording.
fn sealed(session: &Session) -> Report {
    Report {
        session_id: session.session_id.clone(),
        window_start_ns: session.window_start_ns,
        window_end_ns: session.window_end_ns,
        integrity_status: "verified".into(),
        exposure: session.exposure.clone(),
        has_exposure: true,
        ..Report::default()
    }
}

fn found(session: &Session, list: &[&str], old: Option<&Session>, lines: &[Fact]) -> Vec<Check> {
    let screen = Screen {
        lines: lines.to_vec(),
        ..Screen::default()
    };
    let earlier = old.map(|session| Earlier {
        session,
        refusal: None,
    });
    let strict = list.contains(&"--strict");
    let whole = (&sealed(session), session);
    judge(&limits(list).unwrap(), strict, &screen, whole, earlier)
}

/// The exit code and the last line on stderr.
fn say(session: &Session, list: &[&str]) -> (i64, String) {
    let checks = found(session, list, None, &[]);
    let last = report(&checks).pop().unwrap_or_default();
    (exit_code(&checks), last)
}

const G: &str = "--fail-if-grown";
const K: &str = "--fail-if-kept";

/// Each case: option, value, exit code and what the last line says.
fn expect(session: &Session, cases: &[(&str, &str, i64, &str)]) {
    for (option, value, code, words) in cases {
        let want = (*code, format!("{option} {value}: {words}"));
        assert_eq!(say(session, &[option, value]), want);
    }
}

const NOTHING: &str = "ok: nothing more is shared";
const NONE_KEPT: &str = "ok: nothing that was shared while recording is still shared";

#[test]
fn a_limit_is_a_size_and_perhaps_a_driver() {
    let both = limits(&[G, "64M", K, "4K:nvme-core"]).unwrap();
    let grown = Limit {
        typed: "64M".into(),
        bytes: 64 << 20,
        name: None,
    };
    // A module has one name in the kernel, however it is written.
    let kept = Limit {
        typed: "4K:nvme-core".into(),
        bytes: 4096,
        name: Some("nvme_core".into()),
    };
    assert_eq!(both, Limits(vec![(G, grown), (K, kept)]));
    for (list, want) in [
        ([K, "much"], "--fail-if-kept: much is no size"),
        ([K, "0:"], "like 0:hv_netvsc or 0:vmlinux"),
        (
            [G, "0:a b"],
            "--fail-if-grown takes SIZE or SIZE:MODULE, like",
        ),
        ([K, "0:fn="], "a kernel function after fn=, like 0:fn="),
        ([K, "0:fn=a-b"], "a kernel function after fn=, like 0:fn="),
        (
            [K, "0:fn=unknown"],
            "a kernel function after fn=, like 0:fn=",
        ),
    ] {
        let message = limits(&list).unwrap_err();
        assert!(message.contains(want), "{message}");
    }
}

#[test]
fn two_drivers_are_judged_one_by_one() {
    let (a, b) = (
        || by("a_alloc", Some("driver_a")),
        || by("b_free", Some("driver_b")),
    );
    let idle =
        |name| format!("not judged: {name} shared nothing and gave nothing back while recording");
    let (no_a, no_b, no_c) = (idle("driver_a"), idle("driver_b"), idle("no_such_module"));
    let still = "over: 32 KiB (32768 bytes) that was shared while recording is still shared";
    let more = "over: 32 KiB (32768 bytes) more is shared";
    let healthy = recording(&[(a(), 4, 4, 0), (a(), 8, 0, 0)], &[(a(), 8, 0)]);
    expect(
        &healthy,
        &[
            (G, "0", 0, NOTHING),
            (G, "0:driver_a", 0, NOTHING),
            (G, "0:driver-a", 0, NOTHING),
            (G, "0:driver_b", 4, &no_b),
            (K, "0:driver_a", 5, still),
            (K, "0", 5, still),
        ],
    );
    let leak = recording(&[(a(), 4, 4, 0), (a(), 8, 0, 0)], &[]);
    expect(
        &leak,
        &[
            (G, "0", 5, more),
            (G, "0:driver_a", 5, more),
            (G, "0:driver_b", 4, &no_b),
            (K, "0:driver_a", 5, still),
            (
                G,
                "32K:driver_a",
                0,
                "ok: 32 KiB (32768 bytes) more is shared",
            ),
            (G, "32767:driver_a", 5, more),
        ],
    );
    let masked = recording(&[(a(), 4, 4, 0), (a(), 8, 0, 0)], &[(b(), 8, 0)]);
    let less = "ok: 32 KiB (32768 bytes) less is shared";
    expect(
        &masked,
        &[
            (G, "0", 0, NOTHING),
            (G, "0:driver_a", 5, more),
            (G, "0:driver_b", 0, less),
            (K, "0:driver_a", 5, still),
            (K, "0:driver_b", 0, NONE_KEPT),
        ],
    );
    let nothing = recording(&[], &[]);
    expect(
        &nothing,
        &[
            (G, "0", 0, NOTHING),
            (G, "0:driver_a", 4, &no_a),
            (K, "0:driver_a", 4, &no_a),
            (K, "0:no_such_module", 4, &no_c),
            (K, "0", 0, NONE_KEPT),
        ],
    );
    let late = recording(&[], &[(a(), 8, 0)]);
    expect(
        &late,
        &[
            (G, "0", 0, less),
            (G, "0:driver_a", 0, less),
            (K, "0:driver_a", 0, NONE_KEPT),
        ],
    );
}

#[test]
fn code_without_a_module_can_be_of_any_driver() {
    let nvme = || by("nvme_probe", Some("nvme"));
    let hint = "not judged: nvme shared nothing and gave nothing back while recording. \
                Code that is built into the kernel did: its name here is vmlinux";
    let built_in = recording(&[(by("nvme_alloc_queue", None), 1, 0, 0)], &[]);
    let still = "over: 4 KiB (4096 bytes) that was shared while recording is still shared";
    expect(
        &built_in,
        &[
            (K, "0:nvme", 4, hint),
            (G, "0:nvme", 4, hint),
            (K, "0:vmlinux", 5, still),
        ],
    );
    let both = recording(
        &[(nvme(), 1, 1, 0), (by("dma_direct_alloc", None), 2, 0, 0)],
        &[],
    );
    let can = "not judged: 8 KiB was shared by code without a module name \
               (dma_direct_alloc): it can belong to nvme";
    let most = "ok: at most 8 KiB (8192 bytes) more is shared";
    expect(
        &both,
        &[
            (K, "4K:nvme", 4, can),
            (G, "0:nvme", 4, can),
            (G, "8K:nvme", 0, most),
        ],
    );
    // The old memory can have been of it, then less of it is shared.
    let back = recording(&[(nvme(), 2, 0, 0)], &[(by("dma_direct_free", None), 2, 0)]);
    let can = "not judged: 8 KiB was given back by code without a module name \
               (dma_direct_free): it can belong to nvme";
    expect(&back, &[(G, "0:nvme", 4, can)]);
    let unnamed = recording(
        &[
            (nvme(), 1, 0, 0),
            (Sharer::unnamed("stack-not-read"), 1, 0, 0),
        ],
        &[],
    );
    let can = "not judged: 4 KiB was shared by a caller that is not known: it can belong to nvme";
    let two = "over: 8 KiB (8192 bytes) that was shared while recording is still shared";
    let least = "over: at least 4 KiB (4096 bytes) that was shared while recording is still shared";
    expect(
        &unnamed,
        &[
            (K, "4K:nvme", 4, can),
            (K, "4095:nvme", 5, least),
            (K, "0", 5, two),
        ],
    );
}

/// Drivers that are built into the kernel have one name together: vmlinux.
#[test]
fn a_function_is_judged_by_its_name() {
    let (ring, page) = (
        || by("ring_alloc", None),
        || by("page_alloc", Some("mlx5_core")),
    );
    let still = "over: 4 KiB (4096 bytes) that was shared while recording is still shared";
    let session = recording(&[(ring(), 1, 0, 0), (page(), 2, 2, 0)], &[]);
    let no_module = "not judged: ring_alloc shared nothing and gave nothing back while recording. \
                     Code that is built into the kernel did: its name here is vmlinux";
    let absent = "not judged: ring_free is not in this recording: it shared nothing, or the \
                  kernel renamed it or built it into its caller. Only the function in the line \
                  called from is recorded";
    expect(
        &session,
        &[
            (K, "0:fn=ring_alloc", 5, still),
            (K, "0:fn=ring_alloc.isra.0", 5, still),
            (
                K,
                "4K:fn=ring_alloc",
                0,
                "ok: 4 KiB (4096 bytes) that was shared while recording is still shared",
            ),
            (
                G,
                "0:fn=ring_alloc",
                5,
                "over: 4 KiB (4096 bytes) more is shared",
            ),
            (K, "0:fn=page_alloc", 0, NONE_KEPT),
            (K, "0:fn=ring_free", 4, absent),
            // A module and a function are two names.
            (K, "0:ring_alloc", 4, no_module),
        ],
    );
    let check = &found(&session, &[K, "0:fn=ring_alloc"], None, &[])[0];
    assert_eq!(check.name.as_deref(), Some("fn=ring_alloc"));
}

#[test]
fn a_stack_without_a_name_can_be_of_any_function() {
    let ring = || by("ring_alloc", None);
    let unread = || Sharer::unnamed("stack-not-read");
    let session = recording(&[(ring(), 1, 1, 0), (unread(), 1, 0, 0)], &[]);
    let can =
        "not judged: 4 KiB was shared by a caller that is not known: it can belong to ring_alloc";
    expect(
        &session,
        &[
            (K, "0:fn=ring_alloc", 4, can),
            (G, "0:fn=ring_alloc", 4, can),
            (
                K,
                "4K:fn=ring_alloc",
                0,
                "ok: at most 4 KiB (4096 bytes) that was shared while recording is still shared",
            ),
        ],
    );
    // Nothing named it, so it is not green at any size.
    let session = recording(&[(unread(), 1, 0, 0)], &[]);
    let absent = "not judged: ring_alloc is not in this recording: it shared nothing, or the \
                  kernel renamed it or built it into its caller. Only the function in the line \
                  called from is recorded";
    expect(&session, &[(K, "1G:fn=ring_alloc", 4, absent)]);
}

/// One function shares and another gives back: whose the old memory was is open.
#[test]
fn old_memory_that_another_function_gave_back_is_a_doubt() {
    let new = (by("ring_alloc", Some("a")), 2, 0, 0);
    let swapped =
        |function, module| recording(std::slice::from_ref(&new), &[(by(function, module), 2, 0)]);
    let can = "not judged: 8 KiB was given back by another function (ring_free): it can belong \
               to ring_alloc";
    let more = "over: 8 KiB (8192 bytes) more is shared";
    for module in [Some("a"), None] {
        let session = swapped("ring_free", module);
        expect(&session, &[(G, "0:fn=ring_alloc", 4, can)]);
    }
    expect(
        &swapped("ring_free", Some("b")),
        &[(G, "0:fn=ring_alloc", 5, more)],
    );
    expect(
        &swapped("ring_alloc", Some("a")),
        &[(G, "0:fn=ring_alloc", 0, NOTHING)],
    );
}

/// Static functions of two drivers can have one name.
#[test]
fn another_driver_with_a_function_of_this_name_hides_nothing() {
    let init = |module| by("init_ring", module);
    let judged = |shared: &[(Sharer, u64, u64, u64)], back: &[(Sharer, u64, u64)], code, text| {
        expect(
            &recording(shared, back),
            &[(G, "0:fn=init_ring", code, text)],
        );
    };
    let more = "over: 8 KiB (8192 bytes) more is shared";
    let (a, b) = (|| init(Some("a")), || init(Some("b")));
    judged(&[(a(), 2, 0, 0)], &[(b(), 2, 0)], 5, more);
    // Also when the other one shared less than it gave back.
    judged(&[(a(), 2, 0, 0), (b(), 1, 0, 0)], &[(b(), 3, 0)], 5, more);
    judged(&[(a(), 2, 0, 0), (b(), 3, 0, 0)], &[(b(), 3, 0)], 5, more);
    judged(
        &[(a(), 2, 0, 0), (b(), 1, 0, 0)],
        &[(a(), 2, 0), (b(), 1, 0)],
        0,
        NOTHING,
    );
    // Without a module nobody can tell whose code it is.
    let can = "not judged: 8 KiB was given back by a function of the same name: it can belong \
               to init_ring";
    judged(&[(a(), 2, 0, 0)], &[(init(None), 2, 0)], 4, can);
    // The part that can belong to the other one is named too.
    let can = can.replace("8 KiB", "4 KiB");
    let shared = [(a(), 2, 0, 0), (init(None), 1, 0, 0)];
    judged(&shared, &[(a(), 3, 0)], 4, &can);
    let can = can.replace("4 KiB", "8 KiB");
    judged(&shared, &[(init(None), 3, 0)], 4, &can);
}

/// A function that only gives back was named by mistake.
#[test]
fn a_function_that_shared_nothing_kept_nothing() {
    let session = recording(
        &[(by("ring_alloc", Some("a")), 1, 0, 0)],
        &[(by("ring_free", Some("a")), 1, 0)],
    );
    let only_back = "not judged: ring_free shared nothing while recording, it only gave memory \
                     back: name the function that shares";
    expect(&session, &[(K, "0:fn=ring_free", 4, only_back)]);
}

/// For everybody else the pool is nobody's.
#[test]
fn the_function_that_grows_a_pool_counts_when_it_is_named() {
    let session = recording(&[(by("swiotlb_dyn_alloc", None), 2, 0, 0)], &[]);
    let still = "over: 8 KiB (8192 bytes) that was shared while recording is still shared";
    expect(
        &session,
        &[
            (K, "0:fn=swiotlb_dyn_alloc", 5, still),
            (K, "0", 0, &format!("{NONE_KEPT} ({POOL_GREW})")),
        ],
    );
}

/// The start-up code of a module has no name, but the module has.
#[test]
fn a_module_counts_also_without_the_name_of_its_function() {
    let start = Sharer {
        module: Some("nvme".into()),
        ..Sharer::unnamed("name-not-plain")
    };
    let session = recording(&[(start, 1, 0, 0)], &[]);
    let still = "over: 4 KiB (4096 bytes) that was shared while recording is still shared";
    expect(&session, &[(K, "0:nvme", 5, still), (K, "0", 5, still)]);
}

#[test]
fn a_failed_return_is_possible_and_not_sure() {
    let a = || by("a_alloc", Some("a"));
    // Pages of `a` whose return failed, while old ones of `b` came back.
    let mixed = recording(&[(a(), 4, 0, 2)], &[(by("b_free", Some("b")), 2, 0)]);
    let failed = "not judged: the return of 8 KiB failed";
    let least = "over: at least 8 KiB (8192 bytes)";
    let (kept, grown) = (
        format!("{least} that was shared while recording is still shared"),
        format!("{least} more is shared"),
    );
    let most = "ok: at most 16 KiB (16384 bytes) that was shared while recording is still shared";
    expect(
        &mixed,
        &[
            (K, "4K", 5, &kept),
            (K, "8K", 4, failed),
            (K, "16K", 0, most),
            (G, "0:a", 5, &grown),
            (G, "0:b", 0, NOTHING),
        ],
    );
    // Old pages: nobody saw them being shared, and the page tables agree.
    let old = "not judged: the return of 8 KiB that was shared before the recording failed";
    let session = recording(&[], &[(a(), 0, 2)]);
    expect(&session, &[(K, "0", 4, old), (K, "0:a", 4, old)]);
    // The page tables did not test this return: the line says so.
    let mut early = recording(&[(a(), 2, 0, 0)], &[(a(), 2, 0)]);
    let sharing = early.exposure.sharing.as_mut().unwrap();
    let group = &mut sharing.returned_before[0];
    (group.first, group.last) = (Some((5, 6)), Some((5, 6)));
    let note = format!(
        "{NOTHING} (8 KiB came back outside the two readings of the page tables, so nothing \
         shows that it was shared)"
    );
    expect(&early, &[(G, "0:a", 0, &note)]);
}

/// The last reading of `recording` begins at this time.
fn last_begin(session: &Session) -> u64 {
    crate::analysis::sharing::last_reading(session).unwrap().0
}

#[test]
fn a_total_that_a_call_can_be_missing_in_is_not_green() {
    let a = || by("a_alloc", Some("a"));
    // Each case: when it was shared, when it came back, pages that came back,
    // and the codes for a limit of 0 on the growth and of the total.
    let probe = recording(&[(a(), 2, 0, 0)], &[]);
    let late = last_begin(&probe);
    let between = (20, 21);
    let missed = "not judged: 8 KiB was shared or given back when a reading of the page \
                  tables can have missed it";
    for (opened, back) in [
        ((5, 6), None),
        ((12, 13), None),
        ((late + 1, late + 2), None),
        (between, Some((late + 1, late + 2))),
    ] {
        let returned = if back.is_some() { 2 } else { 0 };
        let mut session = recording(&[(a(), 2, returned, 0)], &[]);
        let range = &mut session.exposure.sharing.as_mut().unwrap().ranges[0];
        (range.opened, range.last_return) = (opened, back);
        // What the readings then show is no growth, or all of it.
        let shown = 2 - returned as i128;
        grow(&mut session, if back.is_some() { 2 } else { -shown });
        let limit = if back.is_some() { "4K" } else { "0" };
        expect(&session, &[(G, limit, 4, missed)]);
    }
    // In between nothing is missed.
    expect(&recording(&[(a(), 2, 2, 0)], &[]), &[(G, "0", 0, NOTHING)]);
    // Old memory that came back while the last reading ran.
    let mut old = recording(&[], &[(a(), 2, 0)]);
    let group = &mut old.exposure.sharing.as_mut().unwrap().returned_before[0];
    group.last = Some((late + 1, late + 2));
    group.first = group.last;
    grow(&mut old, 2);
    expect(&old, &[(G, "0", 0, NOTHING)]);
    let bounds = |session: &Session| {
        let check = found(session, &[G, "0"], None, &[]).remove(0);
        (check.found, check.possible)
    };
    assert_eq!(bounds(&old), (Some(-8192), Some(0)));
    grow(&mut old, 1);
    expect(&old, &[(G, "0", 4, missed)]);
    // Shared and given back before the first reading: in neither of them.
    let mut before = recording(&[(a(), 2, 2, 0)], &[]);
    let range = &mut before.exposure.sharing.as_mut().unwrap().ranges[0];
    (range.opened, range.last_return) = ((3, 4), Some((5, 6)));
    expect(&before, &[(G, "0", 0, NOTHING)]);
    // The same calls for the whole total: 82 pages, and 2 more perhaps.
    let mut session = others(&[("", 5)]);
    let shares = recording(&[(a(), 2, 0, 0)], &[]).exposure.sharing;
    session.exposure.sharing = shares;
    let sharing = session.exposure.sharing.as_mut().unwrap();
    sharing.ranges[0].opened = (late + 1, late + 2);
    let most = "ok: at most 336 KiB (344064 bytes) is shared";
    let over = "over: at least 328 KiB (335872 bytes) is shared";
    expect(
        &session,
        &[(OVER, "336K", 0, most), (OVER, "328K", 4, missed)],
    );
    let (code, text) = say(&session, &[OVER, "324K"]);
    assert_eq!((code, text.contains(over)), (EXIT_OVER, true), "{text}");
}

#[test]
fn a_total_without_the_kernel_image_says_so() {
    let unread = |session: &mut Session, handle: &str| {
        let mut samples = session.exposure.samples.iter_mut();
        let sample = samples.find(|s| s.sample_id == handle).unwrap();
        sample.counts.retain(|(key, _)| key != IMAGE);
    };
    let close = "direct-map-close";
    let mut session = others(&[("", 5)]);
    unread(&mut session, close);
    let why = "not judged: the size of the kernel image could not be read, so it is not in \
               the total";
    let over = "over: at least 320 KiB (327680 bytes) is shared";
    expect(&session, &[(OVER, "1G", 4, why), (OVER, "0", 5, over)]);
    // The growth is compared without it, at one end or at both.
    let note = format!("{NOTHING} (without the kernel image)");
    let mut session = recording(&[], &[]);
    unread(&mut session, close);
    expect(&session, &[(G, "0", 0, &note)]);
    unread(&mut session, "direct-map-baseline");
    expect(&session, &[(G, "0", 0, &note)]);
}

#[test]
fn a_total_beside_lost_calls_says_that_nothing_else_checks_it() {
    let mut lost = recording(&[(by("a_alloc", Some("a")), 1, 1, 0)], &[]);
    let sharing = lost.exposure.sharing.as_mut().unwrap();
    (sharing.complete, sharing.reason) = (false, "records-lost".into());
    (sharing.crosscheck, sharing.crosscheck_reason) = ("unknown".into(), "records-lost".into());
    sharing.crosscheck_pages = None;
    let note = format!("{NOTHING} (some calls were lost)");
    expect(&lost, &[(G, "0", 0, &note)]);
    // What is known still counts: shared after the last reading.
    let late = last_begin(&lost);
    let sharing = lost.exposure.sharing.as_mut().unwrap();
    let range = &mut sharing.ranges[0];
    (range.opened, range.last_return) = ((late + 1, late + 2), None);
    (range.returned_pages, sharing.returned_pages) = (0, 0);
    let why = "not judged: 4 KiB was shared or given back when a reading of the page tables can \
               have missed it; some calls were lost";
    expect(&lost, &[(G, "0", 4, why)]);
}

/// Not compared for this reason, and not complete for that one.
fn doubt(session: &mut Session, compared: &str, complete: &str) {
    let sharing = session.exposure.sharing.as_mut().unwrap();
    (sharing.complete, sharing.reason) = (false, complete.into());
    (sharing.crosscheck, sharing.crosscheck_reason) = ("unknown".into(), compared.into());
    sharing.crosscheck_pages = None;
    sharing.validate().expect("coherent");
}

#[test]
fn a_call_at_the_end_counts_with_its_pages() {
    let mut edge = recording(&[(by("a_alloc", Some("a")), 2, 0, 0)], &[]);
    let late = last_begin(&edge);
    doubt(
        &mut edge,
        "operation-during-a-sweep",
        "call-at-the-window-edge",
    );
    let range = &mut edge.exposure.sharing.as_mut().unwrap().ranges[0];
    range.opened = (late + 1, u64::MAX);
    // The last reading does not have it.
    grow(&mut edge, -2);
    let ran = "a call was running when recording started or ended";
    let why = format!(
        "not judged: 8 KiB was shared or given back when a reading of the page tables can have \
         missed it; {ran}"
    );
    let most = format!("ok: at most 8 KiB (8192 bytes) more is shared ({ran})");
    expect(&edge, &[(G, "0", 4, &why), (G, "8K", 0, &most)]);
    grow(&mut edge, 1);
    let over = "over: at least 4 KiB (4096 bytes) more is shared";
    expect(&edge, &[(G, "0", 5, over)]);
}

#[test]
fn a_cut_list_leaves_room_for_what_is_not_in_it() {
    let one = (by("a_alloc", Some("a")), 1, 0, 0);
    let mut cut = recording(&vec![one; MAX_SHARED_RANGES], &[]);
    // The page tables show 10 pages more.
    grow(&mut cut, 10 - MAX_SHARED_RANGES as i128);
    let sharing = cut.exposure.sharing.as_mut().unwrap();
    // Not in the list: 10 pages, of which 4 came back.
    (sharing.shared_pages, sharing.returned_pages) = (sharing.shared_pages + 10, 4);
    (sharing.complete, sharing.reason) = (false, "too-many-ranges".into());
    let many = "too many ranges were shared to list them";
    let all = format!("ok: 40 KiB (40960 bytes) more is shared ({many})");
    // The page tables agree: nothing ran after them.
    expect(&cut, &[(G, "40K", 0, &all)]);
    doubt(&mut cut, "changed-after-the-last-sweep", "too-many-ranges");
    let why = format!(
        "not judged: 40 KiB was shared or given back when a reading of the page tables can have \
         missed it; {many}"
    );
    let most = format!("ok: at most 64 KiB (65536 bytes) more is shared ({many})");
    expect(&cut, &[(G, "40K", 4, &why), (G, "64K", 0, &most)]);
    // What came back lowers the certain number, and what did not does not.
    let over = "over: at least 24 KiB (24576 bytes) more is shared";
    expect(&cut, &[(G, "20K", 5, over)]);
    // A return that failed is not in the list either.
    for reason in ["failed-call", "operation-during-a-sweep"] {
        doubt(&mut cut, reason, "too-many-ranges");
        expect(&cut, &[(G, "20K", 4, &why.replace("40 KiB", "64 KiB"))]);
    }
    // The calls do not explain the page tables: they can also have run after.
    let sharing = cut.exposure.sharing.as_mut().unwrap();
    (sharing.crosscheck, sharing.crosscheck_reason) = ("differs".into(), "compared".into());
    sharing.crosscheck_pages = Some(1);
    expect(&cut, &[(G, "40K", 4, &why), (G, "64K", 0, &most)]);
    // The list ends before the first reading does: all of the rest can be growth.
    let ranges = &mut cut.exposure.sharing.as_mut().unwrap().ranges;
    ranges.iter_mut().for_each(|range| range.opened = (5, 6));
    let found = found(&cut, &[G, "0"], None, &[]).remove(0);
    assert_eq!(found.possible, Some((4096 + 10 + 10) * 4096));
}

#[test]
fn a_failed_share_leaves_a_total_open() {
    let mut failed = recording(&[(by("a_alloc", Some("a")), 1, 0, 0)], &[]);
    let sharing = failed.exposure.sharing.as_mut().unwrap();
    (sharing.complete, sharing.reason) = (false, "share-failed".into());
    let why = "a call to share memory failed and may have shared some of it";
    // The page tables agree, so it changed nothing.
    let same = format!("ok: 4 KiB (4096 bytes) more is shared ({why})");
    expect(&failed, &[(G, "4K", 0, &same)]);
    doubt(&mut failed, "failed-call", "share-failed");
    let open = format!("not judged: {why}");
    let over = "over: at least 4 KiB (4096 bytes) more is shared";
    expect(
        &failed,
        &[
            (G, "1G", 4, &open),
            (G, "0", 5, over),
            (OVER, "1G", 4, &open),
        ],
    );
    assert_eq!(
        found(&failed, &[G, "1G"], None, &[]).remove(0).possible,
        None
    );
}

#[test]
fn a_failed_return_can_have_changed_a_total_after_it_was_read() {
    let a = || by("a_alloc", Some("a"));
    let mut session = recording(&[(a(), 2, 0, 2)], &[]);
    // Between the readings it is in the total.
    expect(
        &session,
        &[(G, "0", 5, "over: 8 KiB (8192 bytes) more is shared")],
    );
    let sharing = session.exposure.sharing.as_mut().unwrap();
    (sharing.crosscheck, sharing.crosscheck_reason) =
        ("unknown".into(), "operation-during-a-sweep".into());
    sharing.crosscheck_pages = None;
    let why = "not judged: the return of 8 KiB failed";
    expect(&session, &[(G, "0", 4, why)]);
}

#[test]
fn what_was_not_compared_or_left_out_is_said() {
    let a = || by("a_alloc", Some("a"));
    let session = uncompared(recording(&[(a(), 2, 0, 0)], &[(a(), 2, 0)]));
    let note = format!("{NOTHING} (the page tables were not compared)");
    expect(&session, &[(G, "0:a", 0, &note)]);
    let pool = recording(&[(by("swiotlb_dyn_alloc", None), 1024, 0, 0)], &[]);
    let note = format!("{NONE_KEPT} (a pool of the kernel grew and does not count)");
    expect(&pool, &[(K, "0", 0, &note)]);
    let why = "not judged: vmlinux shared nothing and gave nothing back while recording; a \
               pool of the kernel grew and does not count";
    expect(&pool, &[(K, "0:vmlinux", 4, why)]);
    let grew = (by("swiotlb_dyn_alloc", None), 1024, 0, 0);
    let both = recording(&[grew, (by("k_alloc", None), 1, 1, 0)], &[]);
    let note = format!("{NONE_KEPT} (a pool of the kernel grew and does not count)");
    expect(&both, &[(K, "0:vmlinux", 0, &note)]);
}

#[test]
fn a_total_that_nobody_knows_is_not_judged() {
    let a = || by("a_alloc", Some("a"));
    let mut session = recording(&[(a(), 1, 1, 0)], &[]);
    session
        .exposure
        .samples
        .retain(|s| s.sample_id != "direct-map-baseline");
    let why = "not judged: the page tables were not read twice; a limit for one driver \
               works here: --fail-if-grown 0:MODULE";
    expect(&session, &[(G, "0", 4, why)]);
    // The calls are the only source, and some are lost.
    let mut lost = recording(&[(a(), 1, 1, 0)], &[]);
    let sharing = lost.exposure.sharing.as_mut().unwrap();
    (sharing.complete, sharing.reason) = (false, "records-lost".into());
    (sharing.crosscheck, sharing.crosscheck_reason) = ("unknown".into(), "records-lost".into());
    sharing.crosscheck_pages = None;
    let why = "not judged: some calls were lost";
    expect(
        &lost,
        &[(G, "0:a", 4, why), (K, "0:a", 4, why), (K, "0", 4, why)],
    );
    // An ordinary machine has no such memory.
    let mut plain = recording(&[(a(), 1, 1, 0)], &[]);
    plain.env_mode = "none".into();
    for (option, value) in [(G, "0"), (G, "0:a"), (K, "0"), (K, "0:a")] {
        let (code, text) = say(&plain, &[option, value]);
        assert_eq!(code, EXIT_INCOMPLETE);
        assert!(!text.contains("works here"), "{text}");
    }
    // Neither has a recording that nobody proved.
    let session = recording(&[(a(), 1, 1, 0)], &[]);
    let limits = limits(&[G, "0", K, "0"]).unwrap();
    let whole = (&Report::default(), &session);
    let checks = judge(&limits, false, &Screen::default(), whole, None);
    let why = "the recording did not finish cleanly";
    assert!(checks.iter().all(|c| c.text == why), "{checks:?}");
    assert_eq!(exit_code(&checks), EXIT_INCOMPLETE);
}

#[test]
fn growth_since_another_recording_is_exact() {
    let old = guest();
    let mut new = guest();
    grow(&mut new, 5);
    let judged = |limit: &str, old: &Session, new: &Session| {
        let checks = found(new, &[G, limit], Some(old), &[]);
        (exit_code(&checks), checks[0].text.clone())
    };
    let more = "20 KiB (20480 bytes) more is shared".to_string();
    assert_eq!(judged("20480", &old, &new), (EXIT_OK, more.clone()));
    assert_eq!(judged("20479", &old, &new), (EXIT_OVER, more));
    let less = "20 KiB (20480 bytes) less is shared".to_string();
    assert_eq!(judged("0", &new, &old), (EXIT_OK, less));
    // Without one of the totals nobody can tell.
    new.exposure.samples.clear();
    new.exposure.sources.remove(0);
    for (old, new) in [(&old, &new), (&new, &old)] {
        let (code, text) = judged("0", old, new);
        assert_eq!(code, EXIT_INCOMPLETE);
        assert!(
            text.starts_with("the page tables were not read; "),
            "{text}"
        );
    }
    // A limit for one driver never asks the other recording.
    let checks = found(&old, &[G, "0:ena"], Some(&new), &[]);
    assert_eq!(exit_code(&checks), EXIT_OK, "{checks:?}");
}

#[test]
fn recordings_that_cannot_be_compared_are_a_reason_of_their_own() {
    let session = recording(&[(by("a_alloc", Some("a")), 1, 0, 0)], &[]);
    let earlier = Some(Earlier {
        session: &session,
        refusal: Some("the guests differ"),
    });
    let judged = |list: &[&str]| {
        let whole = (&sealed(&session), &session);
        let screen = Screen::default();
        let checks = judge(&limits(list).unwrap(), false, &screen, whole, earlier);
        (exit_code(&checks), report(&checks))
    };
    let since = "--since: not compared: the guests differ".to_string();
    assert_eq!(judged(&[]), (EXIT_INCOMPLETE, vec![since.clone()]));
    let (code, lines) = judged(&[G, "0"]);
    let grown = "--fail-if-grown 0: not judged: the two recordings cannot be compared".to_string();
    assert_eq!((code, lines), (EXIT_INCOMPLETE, vec![grown, since.clone()]));
    // A passed limit on this recording stays certain.
    let (code, lines) = judged(&[K, "0"]);
    assert_eq!((code, &lines[0]), (EXIT_OVER, &since));
}

fn ended(status: &str) -> Fact {
    Fact::known("command", "ended").with("exit-status", status)
}

#[test]
fn a_failed_command_is_not_judged_and_a_passed_limit_comes_first() {
    let one = recording(&[(by("nvme_probe", Some("nvme")), 1, 0, 0)], &[]);
    let none = recording(&[], &[]);
    let judged = |session: &Session, list: &[&str], command: Fact| {
        let checks = found(session, list, None, &[command]);
        (exit_code(&checks), report(&checks))
    };
    assert_eq!(judged(&none, &[K, "0"], ended("0")).0, EXIT_OK);
    assert_eq!(judged(&one, &[K, "0"], ended("0")).0, EXIT_OVER);
    let failed = "not judged: the command ended with exit status 7".to_string();
    for list in [&[K, "0"][..], &["--strict"]] {
        let (code, lines) = judged(&none, list, ended("7"));
        assert_eq!((code, lines.last()), (EXIT_INCOMPLETE, Some(&failed)));
    }
    // What is over is last, also with a limit that holds.
    let (code, lines) = judged(&one, &[G, "4K", K, "0"], ended("7"));
    assert_eq!((code, lines.len(), &lines[1]), (EXIT_OVER, 3, &failed));
    assert!(lines[0].starts_with("--fail-if-grown 4K: ok: "));
    assert!(lines[2].starts_with("--fail-if-kept 0: over: "));
    let killed = Fact::known("command", "ended-by-a-signal")
        .with("signal", 9)
        .with("signal-name", "SIGKILL");
    let (_, lines) = judged(&none, &[K, "0"], killed);
    let want = "not judged: the command ended by signal 9 (SIGKILL)";
    assert_eq!(lines.last().unwrap(), want);
    // Without a limit a failed command is only a line on the screen.
    assert_eq!(judged(&none, &[], ended("7")), (EXIT_OK, Vec::new()));
}

#[test]
fn strict_names_each_unknown_line() {
    let session = recording(&[], &[]);
    let unknown = |id| Fact::unknown(id, "records-lost", "some calls were lost");
    let ids = [
        BY_DRIVER,
        "still-shared",
        "given-back",
        "failed-returns",
        "given-back-late",
        "page-table-check",
        "swap",
    ];
    let line = |name: &str| format!("not complete: {name}: some calls were lost");
    let judged = |ids: &[&'static str], list: &[&str]| {
        let lines: Vec<Fact> = ids.iter().map(|id| unknown(id)).collect();
        let checks = found(&session, list, None, &lines);
        (exit_code(&checks), report(&checks))
    };
    // The callers have no unknown line on the screen.
    let (code, lines) = judged(&ids[..3], &["--strict"]);
    assert_eq!(code, EXIT_INCOMPLETE);
    assert_eq!(lines, [line("still_shared"), line("given_back")]);
    // But they never pass without a word.
    let (code, lines) = judged(&ids[..1], &["--strict"]);
    assert_eq!((code, lines), (EXIT_INCOMPLETE, vec![line("by_driver")]));
    let (_, lines) = judged(&ids, &["--strict"]);
    assert_eq!(lines.len(), 5);
    assert_eq!(lines[4], "not complete: and 2 more");
    assert_eq!(judged(&ids, &[]), (EXIT_OK, Vec::new()));
}

#[test]
fn json_has_each_answer() {
    let session = recording(
        &[(by("a_alloc", Some("driver_a")), 2, 0, 0)],
        &[(by("b_free", Some("driver_b")), 1, 0)],
    );
    let json = |list: &[&str], lines: &[Fact]| {
        let screen = Screen {
            checks: found(&session, list, None, lines),
            ..Screen::default()
        };
        let line = crate::render::shared::json(&screen);
        let checks = line.split_once("\"checks\":").unwrap().1;
        checks.split_once(",\"limits\":").unwrap().0.to_string()
    };
    assert_eq!(json(&[], &[ended("7")]), "[]");
    assert_eq!(
        json(&[G, "0:driver-b", K, "4K"], &[ended("0")]),
        r#"[{"option":"--fail-if-grown","name":"driver_b","allowed_bytes":"0","found_bytes":"-4096","possible_bytes":"-4096","verdict":"ok","why":null},{"option":"--fail-if-kept","name":null,"allowed_bytes":"4096","found_bytes":"8192","possible_bytes":"8192","verdict":"over","why":null}]"#
    );
    assert_eq!(
        json(
            &["--strict"],
            &[Fact::unknown("swap", "x", "not read"), ended("7")]
        ),
        r#"[{"option":"--strict","name":"swap","allowed_bytes":null,"found_bytes":null,"possible_bytes":null,"verdict":"not-judged","why":"not read"},{"option":"command","name":null,"allowed_bytes":null,"found_bytes":null,"possible_bytes":null,"verdict":"not-judged","why":"the command ended with exit status 7"}]"#
    );
}

#[test]
fn json_says_what_an_ok_relies_on() {
    let a = || by("a_alloc", Some("a"));
    let session = uncompared(recording(&[(a(), 4, 0, 2)], &[]));
    let checks = found(&session, &[K, "16K"], None, &[]);
    let why = Some("the page tables were not compared".to_string());
    let check = &checks[0];
    assert_eq!((check.verdict, &check.why), (Verdict::Ok, &why));
    assert_eq!((check.found, check.possible), (Some(8192), Some(16384)));
}

/// The guest with these shared pages outside the pools, by class. The kernel
/// image adds 2 and the pools 75.
fn others(classes: &[(&str, u64)]) -> Session {
    let mut out = recording(&[], &[]);
    let other: u64 = classes.iter().map(|(_, n)| n).sum();
    for (key, n) in &mut out.exposure.samples[0].counts {
        match key.as_str() {
            "direct-4k-slots" => *n = 10_000,
            "direct-enc-marked-slots" => *n = 10_000 - 75 - other,
            _ => {}
        }
    }
    let close = &mut out.exposure.samples[0];
    (close.visited, close.returned) = (10_000, 10_000);
    let named = classes.iter().filter(|(key, _)| !key.is_empty());
    let mut named: Vec<(&str, u64)> = named.copied().collect();
    if !named.is_empty() {
        // The looks see the DMA pools too, which have no mark.
        let at = |class| named.iter().position(|(key, _)| *key == class);
        match at("shared-unread-slots").or(at("shared-unmarked-slots")) {
            Some(at) => named[at].1 += 5,
            None => named.push(("shared-unmarked-slots", 5)),
        }
    }
    let named = named.iter().map(|(key, n)| (key.to_string(), *n));
    close.counts.extend(named);
    close.counts.sort();
    out
}

const STRAY_KINDS: [(&str, u64); 5] = [
    ("shared-free-slots", 1024),
    ("shared-process-slots", 3),
    ("shared-cache-slots", 2),
    ("shared-slab-slots", 1),
    ("shared-table-slots", 1),
];

#[test]
fn memory_that_nobody_shares_on_purpose_is_stray() {
    let session = others(&STRAY_KINDS);
    let all = "4.0 MiB (4222976 bytes) is shared and free or in use by programs: free memory \
               4.0 MiB, process memory 12 KiB, cached files 8 KiB, kernel objects 4 KiB, page \
               tables 4 KiB";
    let (over, ok) = (format!("over: {all}"), format!("ok: {all}"));
    expect(
        &session,
        &[(STRAY, "4222975", 5, &over), (STRAY, "4222976", 0, &ok)],
    );
    // Buffers of drivers, reserved memory and pages that were just given back.
    let none = "ok: nothing that is free or in use by programs is shared";
    let usual = [
        ("shared-unmarked-slots", 7),
        ("shared-reserved-slots", 2),
        ("shared-changed-slots", 5),
    ];
    expect(&others(&usual), &[(STRAY, "0", 0, none)]);
    // Nobody looked at some of them.
    let blind = others(&[("shared-free-slots", 1), ("shared-unread-slots", 2)]);
    let free = "4 KiB (4096 bytes) is shared and free or in use by programs: free memory 4 KiB";
    let least = format!("over: at least {free}, not looked at 8 KiB");
    let why = "not judged: nobody looked at what 8 KiB more is used for";
    let most = "ok: at most 12 KiB (12288 bytes) is shared and free or in use by programs: \
                free memory 4 KiB, not looked at 8 KiB";
    expect(
        &blind,
        &[
            (STRAY, "0", 5, &least),
            (STRAY, "8K", 4, why),
            (STRAY, "12K", 0, most),
        ],
    );
    // The kinds are not known, which matters only when there are such pages.
    assert_eq!(say(&others(&[("", 5)]), &[STRAY, "0"]).0, EXIT_INCOMPLETE);
    expect(&others(&[]), &[(STRAY, "0", 0, none)]);
}

#[test]
fn the_whole_total_has_a_limit() {
    // 75 of the pools, 5 others and 2 of the kernel image.
    let session = others(&[("", 5)]);
    let all = "328 KiB (335872 bytes) is shared";
    let (over, ok) = (format!("over: {all}"), format!("ok: {all}"));
    expect(
        &session,
        &[(OVER, "335871", 5, &over), (OVER, "335872", 0, &ok)],
    );
    let mut session = session;
    session.exposure.samples.clear();
    session.exposure.sources.truncate(2);
    session.exposure.sources.remove(0);
    let why = "not judged: the page tables were not read";
    expect(&session, &[(OVER, "1G", 4, why), (STRAY, "1G", 4, why)]);
    for option in [STRAY, OVER] {
        let message = limits(&[option, "0:nvme"]).unwrap_err();
        assert_eq!(message, format!("{option} takes SIZE, like 64M"));
    }
}

#[test]
fn limits_of_one_kind_are_judged_one_by_one() {
    let session = recording(
        &[
            (by("a_alloc", Some("driver_a")), 2, 0, 0),
            (by("b_alloc", Some("driver_b")), 1, 0, 0),
        ],
        &[],
    );
    let list = [
        "--fail-if-over",
        "1G",
        K,
        "4K:driver_b",
        G,
        "0:driver_c",
        G,
        "1M",
        G,
        "0:driver_a",
        K,
        "8K:driver_a",
    ];
    let checks = found(&session, &list, None, &[]);
    let seen = checks
        .iter()
        .map(|c| (c.option, c.name.as_deref(), c.verdict));
    let seen: Vec<_> = seen.collect();
    let want = [
        ("--fail-if-over", None, Verdict::Ok),
        (K, Some("driver_b"), Verdict::Ok),
        (G, Some("driver_c"), Verdict::NotJudged),
        (G, None, Verdict::Ok),
        (G, Some("driver_a"), Verdict::Over),
        (K, Some("driver_a"), Verdict::Ok),
    ];
    assert_eq!(seen, want);
    // One line for each, and what decided is last.
    let lines = report(&checks);
    let starts = [
        "--fail-if-over 1G: ok",
        "--fail-if-kept 4K:driver_b: ok",
        "--fail-if-grown 1M: ok",
        "--fail-if-kept 8K:driver_a: ok",
        "--fail-if-grown 0:driver_c: not judged",
        "--fail-if-grown 0:driver_a: over",
    ];
    assert_eq!(lines.len(), starts.len());
    for (line, start) in lines.iter().zip(starts) {
        assert!(line.starts_with(start), "{line}");
    }
    let code = |list: &[&str]| say(&session, list).0;
    assert_eq!(code(&list), EXIT_OVER);
    assert_eq!(code(&list[..8]), EXIT_INCOMPLETE);
    assert_eq!(code(&list[..4]), EXIT_OK);
}

#[test]
fn the_same_limit_twice_is_refused() {
    for (list, want) in [
        (
            [G, "0", G, "4K"],
            "--fail-if-grown 4K: the same limit is there already, as 0",
        ),
        (
            [K, "0:nvme_core", K, "0:nvme-core"],
            "--fail-if-kept 0:nvme-core: the same limit is there already, as 0:nvme_core",
        ),
        (
            ["--fail-if-over", "1M", "--fail-if-over", "2M"],
            "--fail-if-over can be given only once",
        ),
    ] {
        assert_eq!(limits(&list).unwrap_err(), want);
    }
    for list in [
        [G, "0", G, "0:a"],
        [G, "0:a", K, "0:a"],
        [K, "0:a", K, "0:b"],
    ] {
        assert_eq!(limits(&list).expect("two questions").0.len(), 2);
    }
}

/// The recording of a guest with the answers for its folders: start and end.
fn with_folders(ends: &[[FolderDisk; 2]]) -> Session {
    use crate::capture::folders::{Reading, samples};
    let mut out = guest();
    let of = |end: usize| {
        let states = ends.iter().map(|both| both[end].clone()).collect();
        Some(Reading { ts_ns: 5, states })
    };
    out.exposure.samples.extend(samples(&[of(0), of(1)]));
    out
}

const P: &str = "--fail-if-plain";

#[test]
fn a_folder_on_an_open_disk_fails_at_either_end() {
    let unknown = || FolderDisk::Unknown("served_by_the_network".into());
    let (plain, crypt) = (|| FolderDisk::Plain, || FolderDisk::Encrypted);
    let open = "over: the disk below it is not encrypted by dm-crypt";
    let network = "not judged: nobody can tell whether the disk below it is encrypted";
    for (ends, code, want) in [
        (
            [crypt(), crypt()],
            0,
            "ok: the disk below it is encrypted".to_string(),
        ),
        (
            [plain(), plain()],
            5,
            format!("{open} at the start and at the end"),
        ),
        ([plain(), crypt()], 5, format!("{open} at the start")),
        ([unknown(), plain()], 5, format!("{open} at the end")),
        (
            [crypt(), unknown()],
            4,
            format!("{network} at the end: it is on the network"),
        ),
    ] {
        let session = with_folders(&[ends]);
        // While recording the path is there; later only the answer.
        let got = say(&session, &[P, "/secret/path"]);
        assert_eq!(got, (code, format!("{P} folder 1: {want}")));
        assert_eq!(say(&session, &["--from", "run", P]), got);
    }
}

#[test]
fn each_folder_has_its_own_answer_and_no_path() {
    let one = |state: FolderDisk| [state.clone(), state];
    let session = with_folders(&[one(FolderDisk::Encrypted), one(FolderDisk::Plain)]);
    let list = [K, "1G", P, "/secret/a", P, "/secret/b"];
    let checks = found(&session, &list, None, &[]);
    let got: Vec<_> = checks
        .iter()
        .map(|c| (c.option, c.name.as_deref(), c.verdict))
        .collect();
    assert_eq!(
        got[1..],
        [
            (P, Some("folder-1"), Verdict::Ok),
            (P, Some("folder-2"), Verdict::Over)
        ]
    );
    assert!(!format!("{checks:?}").contains("secret"));
    assert_eq!(exit_code(&checks), 5);
    let later = found(&session, &["--from", "run", P], None, &[]);
    assert_eq!(later, checks[1..]);
}

#[test]
fn a_recording_without_the_answer_is_not_judged() {
    let none = with_folders(&[]);
    let (code, line) = say(&none, &["--from", "run", P]);
    assert_eq!(
        (code, line.as_str()),
        (
            4,
            "--fail-if-plain: not judged: --fail-if-plain was not given when this was recorded"
        )
    );
    let (code, line) = say(&none, &[P, "/secret"]);
    let want = "--fail-if-plain folder 1: not judged: the recording has no answer for this folder";
    assert_eq!((code, line.as_str()), (4, want));
}

#[test]
fn a_folder_is_only_for_a_new_recording() {
    let no = "--fail-if-plain takes no value beside --from";
    for (list, want) in [
        (&["--from", "run", P, "/secret"][..], no),
        (&[P, "/secret", "--from", "run"], no),
        (&["--from=run", "--fail-if-plain=/secret"], no),
        (
            &["--from", "run", P, P],
            "--fail-if-plain can be given only once with --from",
        ),
        (&[P], "--fail-if-plain needs a value"),
        (
            &[P, "/secret"].repeat(17),
            "--fail-if-plain can be given 16 times at most",
        ),
    ] {
        assert_eq!(limits(list).unwrap_err(), want);
    }
}
