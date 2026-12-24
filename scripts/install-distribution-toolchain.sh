#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
set -euo pipefail

# Called only by the hosted portable candidate build.
if ! command -v rustup >/dev/null; then
  tmp=$(mktemp -d)
  trap 'rm -rf -- "$tmp"' EXIT
  base=https://static.rust-lang.org/rustup/dist/x86_64-unknown-linux-gnu/rustup-init
  curl -fsSL --retry 5 --retry-all-errors --connect-timeout 30 --max-time 300 -o "$tmp/rustup-init" "$base"
  curl -fsSL --retry 5 --retry-all-errors --connect-timeout 30 --max-time 300 -o "$tmp/rustup-init.sha256" "$base.sha256"
  (cd "$tmp" && sha256sum --check rustup-init.sha256)
  chmod +x "$tmp/rustup-init"
  "$tmp/rustup-init" -y --profile minimal --default-toolchain none --no-modify-path
fi
export PATH="$HOME/.cargo/bin:$PATH"
if [[ -n ${GITHUB_PATH:-} ]]; then
  echo "$HOME/.cargo/bin" >> "$GITHUB_PATH"
fi
unset RUSTUP_TOOLCHAIN
rustup toolchain install 1.100.0 --profile minimal --target x86_64-unknown-linux-musl
rustup toolchain install nightly-2026-05-20 --profile minimal --component rust-src
cargo +1.100.0 install bpf-linker --version 0.10.4 --locked
cargo fetch --locked
cargo fetch --locked --manifest-path crates/ebpf/Cargo.toml
