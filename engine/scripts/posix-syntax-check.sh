#!/usr/bin/env bash
# CA-056: syntax-check platform-independent native TUs on Linux (g++ -fsyntax-only).
# gnu++17 (not strict c++17) mirrors what CMake actually compiles — gcc extensions
# mode predefines unix/linux as macros, so strict mode would hide real errors.
# Source list is derived from the tree — not a hand-maintained manifest — so new
# parsers/io modules cannot bypass the gate by omission.
set -euo pipefail

cd "$(dirname "$0")/.."

is_excluded() {
  local f="$1"
  case "$f" in
    src/io/disk_reader_win.cpp) return 0 ;;
    src/smart/smart_monitor.cpp) return 0 ;;
    src/recovery/process_util.cpp) return 0 ;;
    tests/*) return 0 ;;
  esac
  return 1
}

mapfile -t FILES < <(
  find src agent fuzz -name '*.cpp' -type f | sort | while read -r f; do
    is_excluded "$f" && continue
    echo "$f"
  done
)

if ((${#FILES[@]} == 0)); then
  echo "posix-syntax-check: no files matched" >&2
  exit 1
fi

for required in \
  src/smart/trim_probe.cpp \
  fuzz/fuzz_fs_parsers.cpp \
  fuzz/fuzz_preview_containers.cpp \
  fuzz/fuzz_crypto_and_forensics.cpp; do
  if ! printf '%s\n' "${FILES[@]}" | grep -Fxq "$required"; then
    echo "posix-syntax-check: expected TU missing from scan: $required" >&2
    exit 1
  fi
done

echo "posix-syntax-check: ${#FILES[@]} translation units"
for f in "${FILES[@]}"; do
  echo "syntax-check: $f"
  g++ -fsyntax-only -std=gnu++17 \
    -DSQLITE_ENABLE_FTS5 -DSQLITE_THREADSAFE=1 \
    -I include -I fuzz -I third_party -I third_party/zlib \
    -I third_party/lz4 -I third_party/lzokay \
    -I third_party/zstd/lib -I third_party/zstd/lib/common \
    -I third_party/bzip2 \
    -I third_party/mbedtls/include -I third_party/mbedtls/library \
    -I third_party/argon2/include -I third_party/argon2/src \
    "$f"
done

echo "POSIX syntax proof passed: all platform-independent TUs parsed."
