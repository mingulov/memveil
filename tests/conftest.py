# SPDX-License-Identifier: GPL-3.0-or-later
"""Let every test import tests/support."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
