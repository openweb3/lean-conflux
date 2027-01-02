#!/bin/bash

set -e

for crate in $(grep -oP '^\s*\K[\w-]+(?=\s*=\s*{ path)' Cargo.toml); do
  printf '\n\033[1;36m    Checking individual crate %s\033[0m\n\n' "$crate"
  cargo check -p "$crate"
  cargo check --tests -p "$crate"
done
cargo check -p cfx-addr --no-default-features --tests
