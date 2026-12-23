<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Security policy

## Supported versions

Only the newest [release](https://github.com/mingulov/memveil/releases)
is supported. A fix comes in a new release, not in
an older one (see [policy](docs/policy.md)).

## Reporting a vulnerability

Report privately through the
[form on GitHub](https://github.com/mingulov/memveil/security/advisories/new),
or to the maintainer address recorded in the package
metadata (Debian control `Maintainer` field;
currently Denis Mingulov <denis@mingulov.com>). Do
not file public issues for unpatched disclosures.

Each report gets a private fix with a regression
test, a release-notes entry crediting the reporter
unless they decline, and a new release; the
advisory states affected versions and the upgrade
path. Response-time promises start with the first
stable release; until then this route is
best-effort.

## Scope notes

Captures never contain payloads, keys, PINs,
content hashes, raw addresses, full command lines,
or environment dumps ([privacy](docs/privacy.md)),
so a leaked capture directory exposes measurement
metadata, not secrets. Captures contain no secrets,
but do contain a per-boot identifier and
kernel/hardware fingerprints; treat a capture like a
`dmesg` — fine to share deliberately, not anonymous.
The product performs no attestation and renders no
host-access verdicts;
do not report those absences as vulnerabilities.
