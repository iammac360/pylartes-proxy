#!/bin/sh
# Build the isolated Phase 2 controls in a fresh directory. Run from repository root.
set -eu
out=${1:?supply a new output directory}
mkdir -m 700 "$out"
out=$(cd "$out" && pwd)
work="$out/work"
mkdir "$work"
cp -R src Cargo.lock Cargo.toml "$work/"
target=${CARGO_TARGET_DIR:-"$out/target"}
features=loopback-lab
if [ "${ALLOC_STATS:-0}" = 1 ]; then features=loopback-lab,alloc-stats; fi
build_variant() {
    cargo rustc --manifest-path "$work/Cargo.toml" --target-dir "$target" --release \
        --locked --features "$features" -- -C "metadata=$1"
    cp "$target/release/pylartes" "$out/$1"
}
apply_trial() {
    patch --batch --fuzz=0 --no-backup-if-mismatch -d "$work" -p1 "$@" < "benches/trials/$trial.patch"
}
build_variant instrumented
trial=no-metrics
apply_trial
build_variant tuned-control
trial=hardened
apply_trial
build_variant hardened
for trial in parallel-probes tls-record relay-32k; do
    apply_trial
    build_variant "$trial"
    apply_trial -R
done
