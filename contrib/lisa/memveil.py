# SPDX-License-Identifier: GPL-3.0-or-later
"""MemVeil as a tool of Microsoft LISA: node.tools[MemVeil].

MEMVEIL_URL is the address of the single file of a release, and
MEMVEIL_SHA256 its hash from SHA256SUMS of the same release.
"""

import os

from lisa.base_tools import Wget
from lisa.executable import Tool


class MemVeil(Tool):
    URL = os.environ["MEMVEIL_URL"]
    SHA256 = os.environ["MEMVEIL_SHA256"]

    @property
    def command(self) -> str:
        return str(self.get_tool_path(use_global=True) / "memveil-linux-x86_64-musl")

    @property
    def can_install(self) -> bool:
        return True

    def _install(self) -> bool:
        folder = str(self.get_tool_path(use_global=True))
        name = "memveil-linux-x86_64-musl"
        self.node.tools[Wget].get(self.URL, folder, name, executable=True)
        self.node.execute(f"echo '{self.SHA256}  {self.command}' | sha256sum -c",
                          shell=True, expected_exit_code=0)
        return self._check_exists()
