<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Historical ordinary Linux profile

`linux-x86_64-7.0-reference.json` is the exact file at
`v0.3.0:profiles/linux-x86_64-7.0-reference.json` (tag commit
`e2be8cb421313ecdb552cbaa454d9a9faf741500`). The guest fault and
battery lanes bind these bytes, not a changing release profile:

```text
cc9db3c96dea2c99c7849bd3e979ac54d2e4c3738911846291ccd0ee5dca27c9  linux-x86_64-7.0-reference.json
```

This fixture does not qualify the current product. The packaged profile
under `profiles/` remains free to declare new capabilities.
