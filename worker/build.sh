#!/usr/bin/env bash
set -euo pipefail

export PATH="$HOME/.cargo/bin:$PATH"

if ! command -v worker-build >/dev/null 2>&1; then
  echo "worker-build is required: cargo install worker-build" >&2
  exit 1
fi

exec worker-build --release
