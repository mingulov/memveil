// SPDX-License-Identifier: GPL-3.0-or-later
//! Mint NEW synthetic copy fixtures. Never consumes an existing capture.
use std::{env,fs,path::Path};
use memveil::model::encode::{canonical_commitment,encode_session};
use memveil::model::event::parse_event;
use memveil::model::integrity::{Integrity,integrity_kind_index};
use memveil::model::session::parse_session;
use memveil::model::workload::{WorkloadBoundary,WorkloadReceipt};
use memveil::platform::hash::sha256_hex;
const TEMPLATE:&[u8]=include_bytes!("../region-union/session.json");
fn main()->Result<(),Box<dyn std::error::Error>> {
 let a:Vec<_>=env::args_os().collect();if a.len()!=3{return Err("usage: seal_copy NEW_DIRECTORY baseline|changed|zero|mismatch|partial".into())}
 let dir=Path::new(&a[1]);let case=a[2].to_str().ok_or("case")?;
 if !["baseline","changed","zero","mismatch","partial","short"].contains(&case){return Err("bad case".into())}
 let mut s=parse_session(TEMPLATE)?;s.session_id=format!("synthetic-copy-{case}");s.synthetic=true;s.capture_mode="synthetic".into();
 s.window_start_ns=1_000_000_000;let t=s.window_start_ns;s.window_end_ns=t+80_000_001;
 s.has_baseline_start_ns=true;s.baseline_start_ns=t;s.baseline_complete=true;
 s.baseline_regions.clear();s.baseline_region_count=0;
 s.cap_copy_bytes.status="verified".into();s.cap_copy_bytes.reason="synthetic copy model".into();
 s.cap_copy_bytes.hooks=vec!["fentry:swiotlb_bounce".into()];s.cap_copy_bytes.has_profile_id=true;
 s.cap_copy_bytes.profile_id=if case=="mismatch"{"unexpected-copy-profile"}else{"controlled-copy-test"}.into();
 s.q_detail.status=if case=="partial"{"partial"}else{"complete_for_scope"}.into();s.q_detail.has_loss_count=true;s.q_detail.loss_count=if case=="partial"{1}else{0};
 s.q_terminal.status="complete_for_scope".into();s.q_terminal.has_loss_count=true;s.q_terminal.loss_count=0;
 s.stop.outcome="complete".into();s.stop.reason="".into();s.stop.admission_closed=true;s.stop.quiescence_observed=true;s.stop.counters_valid=true;
 let event=if case=="zero" {String::new()} else {format!("{{\"schema_version\":\"0.1.1\",\"session_id\":\"{}\",\"seq\":\"0\",\"ts_ns\":\"{}\",\"kind\":\"copy\",\"source\":{{\"hook\":\"fentry:swiotlb_bounce\",\"backend\":\"synthetic\",\"profile_id\":\"controlled-copy-test\",\"measurement\":\"observed\",\"correlation\":\"unpaired\"}},\"data\":{{\"operation_id\":\"synthetic-copy-op\",\"mapping_id\":null,\"direction\":\"original_to_bounce\",\"bytes\":\"{}\"}}}}\n",s.session_id,t+5_000_000,if case=="changed"{8192}else{4096})};
 let mut i=Integrity {events_bytes:event.len() as u64,events_sha256:sha256_hex(event.as_bytes()),..Integrity::default()};
 if !event.is_empty(){let e=parse_event(event.trim_end().as_bytes())?;if e.seq!=0 || e.session_id!=s.session_id || e.kind!="copy" || e.source_backend!="synthetic" {return Err("unexpected synthetic event".into())} i.kinds[integrity_kind_index("copy").unwrap()]=1;i.line_count=1;i.has_seq=true;}
 i.validate()?;s.integrity=i;s.has_integrity=true;
 s.workload_boundary=Some(WorkloadBoundary{readiness_ns:t,active_end_ns:t+80_000_000,requested_follow_up_ns:if case=="short"{100_000_000}else{10_000_000},rejected:false,receipt:Some(WorkloadReceipt{completion_earliest_ns:t+10_000_000,completion_latest_ns:t+10_000_000,received_ns:t+10_000_000})});
 s.copy_capability_binding=true;
 s.has_commitment=true;s.commitment.version="4".into();s.commitment.algorithm="sha256".into();s.commitment.sealed_sha256=sha256_hex(canonical_commitment(&s)?.as_bytes());
 let out=encode_session(&s)?;let parsed=parse_session(out.as_bytes())?;
 if parsed.commitment.sealed_sha256!=sha256_hex(canonical_commitment(&parsed)?.as_bytes()){return Err("round trip mismatch".into())}
 fs::create_dir(dir)?;fs::write(dir.join("events.ndjson"),event)?;fs::write(dir.join("session.json"),out)?;println!("new synthetic copy fixture generated");Ok(())
}
