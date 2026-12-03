#!/usr/bin/env bash
# Kept for backwards compatibility. The launcher is now ./run.sh in the
# project root (it also asks whether to use the real SSH port).
exec "$(cd "$(dirname "$0")/.." && pwd)/run.sh" "$@"
