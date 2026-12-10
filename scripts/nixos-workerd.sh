#!/usr/bin/env bash
# The workerd binary shipped on npm is dynamically linked for generic Linux and will not start on
# NixOS. This copies it to .wrangler/bin and points its interpreter at Nix's glibc.
# Usage: export MINIFLARE_WORKERD_PATH="$(scripts/nixos-workerd.sh)"
set -euo pipefail
cd "$(dirname "$0")/.."
glibc="$(nix build --no-link --print-out-paths 'nixpkgs#glibc.out' | head -1)"
mkdir -p .wrangler/bin
install -m 0755 node_modules/@cloudflare/workerd-linux-64/bin/workerd .wrangler/bin/workerd
nix shell nixpkgs#patchelf -c patchelf --set-interpreter "$glibc/lib/ld-linux-x86-64.so.2" .wrangler/bin/workerd
echo "$PWD/.wrangler/bin/workerd"
