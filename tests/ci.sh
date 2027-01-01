#!/usr/bin/env bash
# Run one suite under a deadline and keep a redacted copy of its output.
# Usage: ci.sh NAME SECONDS COMMAND...   Logs go to $PYLARTES_LOG_DIR.
set -euo pipefail
name=$1 limit=$2
shift 2
: "${PYLARTES_LOG_DIR:?}"
mkdir -p "$PYLARTES_LOG_DIR"
# Fixtures only hold throwaway credentials. Public logs still get neither those
# nor anything shaped like one.
redact() {
    sed -u -E \
        -e 's/(Bearer[[:space:]]+)[^[:space:]"'"'"'\\]+/\1[redacted]/gI' \
        -e 's/(token_sha256[[:space:]]*=[[:space:]]*)"[^"]*"/\1"[redacted]"/g' \
        -e 's/\b[0-9a-fA-F]{64}\b/[digest]/g' \
        -e '/-----BEGIN [A-Z ]*PRIVATE KEY-----/,/-----END [A-Z ]*PRIVATE KEY-----/d'
}
status=0
timeout --kill-after=15 "$limit" "$@" 2>&1 | redact | tee "$PYLARTES_LOG_DIR/$name.txt" || status=$?
# Process logs saved by the lab.
for log in "$PYLARTES_LOG_DIR"/*.log; do
    [ -f "$log" ] || continue
    redact < "$log" > "$log.txt"
    rm -- "$log"
done
[ "$status" != 124 ] || echo "$name exceeded ${limit}s" >&2
exit "$status"
