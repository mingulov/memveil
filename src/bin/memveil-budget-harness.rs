// SPDX-License-Identifier: GPL-3.0-or-later
//! Test-only aggregate-budget harness: the one shared startup
//! path below admission, with substituted charges and stub
//! loader bodies.
//!
//! Enters [`startup_guarded`] with a config built from
//! `--loaders`, substituting declared non-per-CPU charges
//! from `--override-charge ID=N` (repeatable). Per-CPU
//! charges always scale by the live possible-CPU count.
//! Over budget refuses exit 3 with the guard-refusal record
//! and zero loader markers. On fit each stub body prints one
//! marker line to stderr, without touching BPF, and the harness
//! exits 0. The first stderr line is always the guard verdict.
//!
//! Charge override and admission bypass compile only into
//! this binary, and packages do not ship it (pinned by the
//! packaging suite).

use memveil::capture::budget::{AGGREGATE_OVER_BUDGET, BudgetLoader};
use memveil::capture::collector::{CollectorConfig, budget_gate, select_loaders, startup_guarded};
use memveil::capture::host::HostLoader;
use std::io::Write;

fn usage() -> String {
    "usage: memveil-budget-harness --loaders CSV [--override-charge ID=N]...\n".to_string()
}

fn parse_loaders(value: &str) -> Result<Vec<BudgetLoader>, String> {
    let mut out = Vec::new();
    for item in value.split(',') {
        let id = item.trim();
        if id.is_empty() {
            continue;
        }
        match BudgetLoader::parse(id) {
            Some(loader) => out.push(loader),
            None => return Err(format!("unknown loader: {id}")),
        }
    }
    if out.is_empty() {
        return Err("no loaders selected".to_string());
    }
    Ok(out)
}

fn parse_override(value: &str) -> Result<(BudgetLoader, u64), String> {
    let (id, charge) = value
        .split_once('=')
        .ok_or_else(|| format!("override needs ID=N: {value}"))?;
    let loader = BudgetLoader::parse(id.trim()).ok_or_else(|| format!("unknown loader: {id}"))?;
    let charge: u64 = charge
        .trim()
        .parse()
        .map_err(|_| format!("override charge is not a u64: {value}"))?;
    Ok((loader, charge))
}

fn main() {
    let mut loaders: Vec<BudgetLoader> = Vec::new();
    let mut overrides: Vec<(BudgetLoader, u64)> = Vec::new();
    let mut args = std::env::args().skip(1).peekable();
    let mut failed: Option<String> = None;
    while let Some(arg) = args.next() {
        if arg == "--loaders" {
            match args.next() {
                Some(value) => match parse_loaders(&value) {
                    Ok(parsed) => loaders.extend(parsed),
                    Err(e) => {
                        failed = Some(e);
                        break;
                    }
                },
                None => {
                    failed = Some("--loaders needs a value".to_string());
                    break;
                }
            }
        } else if arg == "--override-charge" {
            match args.next() {
                Some(value) => match parse_override(&value) {
                    Ok(parsed) => overrides.push(parsed),
                    Err(e) => {
                        failed = Some(e);
                        break;
                    }
                },
                None => {
                    failed = Some("--override-charge needs a value".to_string());
                    break;
                }
            }
        } else if arg == "--help" || arg == "-h" {
            let _ = std::io::stdout().write_all(usage().as_bytes());
            std::process::exit(0);
        } else {
            failed = Some(format!("unknown option: {arg}"));
            break;
        }
    }
    if failed.is_none() && loaders.is_empty() {
        failed = Some("--loaders is required".to_string());
    }
    if let Some(e) = failed {
        let _ = writeln!(std::io::stderr(), "memveil-budget-harness: {e}");
        std::process::exit(2);
    }
    // Below admission by construction: the config is built
    // from flags alone, with no profiles, no guest checks,
    // and no record paths involved.
    let mut cfg = CollectorConfig::default();
    for loader in &loaders {
        match loader {
            BudgetLoader::Ordinary => cfg.has_attempt = true,
            BudgetLoader::Journal => cfg.has_journal = true,
            BudgetLoader::Lifetimes => {
                cfg.has_lifetimes = true;
                cfg.lifetimes_cell = "harness".to_string();
            }
            BudgetLoader::Dma => {
                cfg.has_dma = true;
                cfg.dma_cell = "harness".to_string();
            }
            BudgetLoader::Buffers => {
                cfg.has_buffers = true;
                cfg.buffers_cell = "harness".to_string();
            }
            BudgetLoader::DirectMap => cfg.census_cell = "harness".to_string(),
            BudgetLoader::HostGhcb => {
                cfg.host_loader = HostLoader::Ghcb;
                cfg.host_cell = "harness".to_string();
            }
            BudgetLoader::HostTdx => {
                cfg.host_loader = HostLoader::Tdx;
                cfg.host_cell = "harness".to_string();
            }
            BudgetLoader::HostVmbus => {
                cfg.host_loader = HostLoader::Vmbus;
                cfg.host_cell = "harness".to_string();
            }
        }
    }
    // The verdict line lists what was selected: an override for an
    // unselected loader substitutes nothing.
    let mut err = std::io::stderr();
    let verdict = budget_gate(&cfg, &overrides);
    let ids: Vec<&str> = verdict.loaders.iter().map(|loader| loader.id()).collect();
    let _ = writeln!(
        err,
        "budget verdict={} total={} ceiling={} loaders={} cpus={}",
        if verdict.fit { "fit" } else { "over-budget" },
        verdict.total,
        verdict.ceiling,
        ids.join(","),
        verdict.cpus,
    );
    let started = startup_guarded(&cfg, &overrides, &select_loaders(&cfg), |loader| {
        let _ = writeln!(std::io::stderr(), "loader-enter id={}", loader.id());
        Ok(())
    });
    if started.is_err() {
        let _ = writeln!(
            err,
            "memveil-budget-harness: aggregate charges exceed the ceiling"
        );
        let _ = writeln!(err, "code: {AGGREGATE_OVER_BUDGET}");
        let _ = err.flush();
        std::process::exit(3);
    }
    let _ = err.flush();
    std::process::exit(0);
}
