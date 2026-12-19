// SPDX-License-Identifier: GPL-3.0-or-later
//! Mint a NEW, explicitly synthetic test fixture. Never consumes or rewrites
//! a session from an existing capture or treats a legacy capture as qualified.
use std::{env,fs,path::Path};
use memveil::model::encode::{canonical_commitment, encode_session};
use memveil::model::event::parse_event;
use memveil::model::integrity::{Integrity,integrity_kind_index};
use memveil::model::regions::RegionObservation;
use memveil::model::session::parse_session;
use memveil::model::workload::{WorkloadBoundary,WorkloadReceipt};
use memveil::platform::hash::sha256_hex;
const TEMPLATE:&[u8]=include_bytes!("../region-union/session.json");
fn main() -> Result<(),Box<dyn std::error::Error>> {
 let a:Vec<_>=env::args_os().collect(); if a.len()!=4{return Err("usage: seal_fixture NEW_DIRECTORY synthetic_events.ndjson CASE".into())}
 let dir=Path::new(&a[1]);let events=fs::read(&a[2])?;let case=a[3].to_str().ok_or("case")?;
 if !["fast","slow","gap","pending","failure","uncertain"].contains(&case){return Err("bad case".into())}
 if events.last()!=Some(&b'\n'){return Err("last event needs newline".into())}
 // This is a fixed synthetic schema scaffold, never a data capture. All
 // evidence-bearing fields are set explicitly below for a newly authored case.
 let mut s=parse_session(TEMPLATE)?;
 s.session_id=format!("synthetic-cleanup-{case}");s.synthetic=true;s.capture_mode="synthetic".into();
 s.window_start_ns=1_000_000_000;let t=s.window_start_ns;s.window_end_ns=t+80_000_001;
 s.has_baseline_start_ns=true;s.baseline_start_ns=t;s.baseline_complete=true;
 let region=|state:&str,offset,length|RegionObservation{region_id:"r1".into(),state:state.into(),offset,length,address_space:"guest_physical".into(),provenance:"synthetic-cleanup-050".into(),generation:1};
 s.baseline_regions=vec![region("shared",0,4096),region("private",4096,8192)];s.baseline_region_count=2;
 s.q_baseline.scope="synthetic region baseline".into();s.q_baseline.reason="authored exact initial state".into();
 s.q_detail.status=if case=="gap"{"partial"}else{"complete_for_scope"}.into();s.q_detail.has_loss_count=true;s.q_detail.loss_count=if case=="gap"{1}else{0};
 s.stop.outcome="complete".into();s.stop.reason="".into();s.stop.admission_closed=true;s.stop.quiescence_observed=true;s.stop.counters_valid=true;
 let mut i=Integrity {events_bytes:events.len() as u64,events_sha256:sha256_hex(&events),..Integrity::default()};
 for (seq,line) in events.split(|b|*b==b'\n').filter(|l|!l.is_empty()).enumerate() {
  let e=parse_event(line)?;
  if e.seq!=seq as u64 || e.session_id!=s.session_id || e.source_backend!="synthetic" || e.source_hook!="synthetic:transition" || e.source_profile_id!="synthetic-regions-1" {return Err("not the authored synthetic input".into())}
  let k=integrity_kind_index(&e.kind).ok_or("unknown kind")?;i.kinds[k]+=1;i.line_count+=1;
 }
 i.has_seq=i.line_count>0;i.first_seq=0;i.last_seq=i.line_count.saturating_sub(1);i.validate()?;
 s.integrity=i;s.has_integrity=true;
 let (c1,c2)=if case=="uncertain"{(9_000_000,11_000_000)}else{(10_000_000,10_000_000)};
 s.workload_boundary=Some(WorkloadBoundary{readiness_ns:t,active_end_ns:t+80_000_000,requested_follow_up_ns:10_000_000,rejected:false,receipt:Some(WorkloadReceipt{completion_earliest_ns:t+c1,completion_latest_ns:t+c2,received_ns:t+c2})});
 s.has_commitment=true;s.commitment.version="4".into();s.commitment.algorithm="sha256".into();s.commitment.sealed_sha256=sha256_hex(canonical_commitment(&s)?.as_bytes());
 let out=encode_session(&s)?;let parsed=parse_session(out.as_bytes())?;
 if parsed.commitment.sealed_sha256!=sha256_hex(canonical_commitment(&parsed)?.as_bytes()) {return Err("round trip mismatch".into())}
 fs::create_dir(dir)?;fs::write(dir.join("events.ndjson"),events)?;fs::write(dir.join("session.json"),out)?;
 println!("new synthetic v4 fixture generated");Ok(())
}
