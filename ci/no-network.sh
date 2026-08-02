#!/usr/bin/env bash
# Run a command with no network access whatsoever.
#
# Plan reference: docs/plans/bip39-offline-mnemonic-tool.md §9.5, layer 3.
#
# Layer 1 (static dependency bans) lives in deny.toml; layer 2 (syscall tracing)
# arrives with the Phase 3 harness. This is layer 3: an unshared network
# namespace in which the only interface is a down loopback, so anything that
# tries to reach the network fails loudly instead of silently succeeding on a
# developer machine that happens to be online.
#
# Usage: ci/no-network.sh cargo build --workspace --frozen --offline
set -euo pipefail

if [ "$#" -eq 0 ]; then
  echo "usage: $0 <command> [args...]" >&2
  exit 2
fi

if ! command -v unshare >/dev/null 2>&1; then
  echo "no-network: 'unshare' unavailable (util-linux); cannot isolate. Refusing" >&2
  echo "            to run the command, because passing without isolation would" >&2
  echo "            report a guarantee this script did not actually verify." >&2
  exit 2
fi

# --map-root-user lets an unprivileged user create the namespace. Loopback is
# left down: nothing, not even 127.0.0.1, is reachable.
exec unshare --net --map-root-user -- "$@"
