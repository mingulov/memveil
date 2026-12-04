# SPDX-License-Identifier: GPL-3.0-or-later
"""Development test inputs (D51 teardown scaffolding).

Temporary shim while the seal teardown lands slice by slice:
binary resolution is dev-only, and candidate mode is gone, so
load() always returns None and requested() is always False.
Callers that require a selected candidate must migrate to dev
inputs; this module is deleted once the last importer does.
"""
import os


def binary(development, explicit=None, env=None):
    """Binary path for one suite run, as a string."""
    scope = os.environ if env is None else env
    return str(explicit or scope.get('MEMVEIL_BIN') or development)


def requested():
    """Candidate inputs are removed: always False."""
    return False


def load(required=False):
    """Candidate inputs are removed: always None (or raise)."""
    if required:
        raise ValueError('candidate inputs were removed (D51)')
    return None
