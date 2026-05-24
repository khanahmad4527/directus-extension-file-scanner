#!/usr/bin/env bash
# Regenerate the sample test files. Safe to re-run any time.
set -euo pipefail
cd "$(dirname "$0")"

printf 'This is a perfectly harmless plain-text test file.\n' > clean.txt

# Canonical 68-byte EICAR test string (base64-decoded so your editor/host AV
# does not flag the source on save).
echo "WDVPIVAlQEFQWzRcUFpYNTQoUF4pN0NDKTd9JEVJQ0FSLVNUQU5EQVJELUFOVElWSVJVUy1URVNULUZJTEUhJEgrSCo=" \
  | base64 -d > eicar.com.txt

dd if=/dev/zero of=large-2mb.bin bs=1M count=2 status=none

ls -la
