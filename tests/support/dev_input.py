# SPDX-License-Identifier: GPL-3.0-or-later
"""Development test inputs: explicit binary or MEMVEIL_BIN override.

Suites resolve the binary under test through here: an explicit
path wins, then the MEMVEIL_BIN environment override, then the
caller's development default (usually the repo build). There is
no other input mode.
"""
import os


def binary(development, explicit=None, env=None):
    """Binary path for one suite run, as a string."""
    scope = os.environ if env is None else env
    return str(explicit or scope.get('MEMVEIL_BIN') or development)
