# SPDX-License-Identifier: GPL-3.0-or-later
"""No test may be skipped: what cannot run here is no pass."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))


def pytest_sessionfinish(session):
    stats = session.config.pluginmanager.get_plugin("terminalreporter").stats
    if stats.get("skipped") or stats.get("xfailed"):
        session.exitstatus = 1


def pytest_terminal_summary(terminalreporter):
    for report in terminalreporter.stats.get("skipped", []):
        terminalreporter.write_line(
            "ERROR %s: a skip is an error: %s" % (
                report.nodeid, report.longrepr[-1]), red=True)
