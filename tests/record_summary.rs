// SPDX-License-Identifier: GPL-3.0-or-later
//! A lost record summary keeps the capture's exit and names where the capture is.

use std::os::fd::AsRawFd;
use std::process::Command;

use memveil::cli::report::final_capture_summary;

const NAME: &str = "a_lost_summary_keeps_the_exit_and_names_the_capture";
const CHILD: &str = "MV_SUMMARY_CHILD_EXIT";

#[test]
fn a_lost_summary_keeps_the_exit_and_names_the_capture() {
    // The child: stdout becomes a full device before the summary is written.
    if let Ok(code) = std::env::var(CHILD) {
        let full = std::fs::OpenOptions::new()
            .write(true)
            .open("/dev/full")
            .expect("full device");
        // SAFETY: both descriptors are open for the whole call.
        assert_eq!(unsafe { libc::dup2(full.as_raw_fd(), 1) }, 1);
        let code = code.parse().expect("exit code");
        std::process::exit(final_capture_summary("done\n", "path-\n-\x1b", code) as i32);
    }
    let own = std::env::current_exe().expect("test binary");
    for code in [0, 4] {
        let child = Command::new(&own)
            .args(["--exact", NAME, "--nocapture"])
            .env(CHILD, code.to_string())
            .output()
            .expect("child runs");
        assert_eq!(child.status.code(), Some(code));
        assert_eq!(
            String::from_utf8_lossy(&child.stderr),
            "memveil: cannot write stdout; capture retained at path-\\n-\u{fffd}\n"
        );
    }
}
