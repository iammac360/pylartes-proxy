# Focused trials

These Python entry points exercise the actual release proxy through the [loopback harness](../bench/README.md). Run them from the repository root. The historical control patches apply only to the Phase 2 source. The build script modifies a temporary source copy and compiles the lab feature. It requires GNU patch, Rust and a fresh output directory. Each control gets a distinct compiler metadata tag to prevent reuse of stale Cargo outputs. A rebuilt binary can have different byte digests.

```sh
work=$(mktemp -d)
b="$work/bin"
sh benches/build-variants.sh "$b"
python3 benches/profile.py "$b/hardened" > "$work/hardened.json"
python3 benches/profile.py "$b/hardened" "$b/parallel-probes" --small 1000 --large 160 --repeats 4 --cases av:1 av:1024 > "$work/probes.json"
python3 benches/profile.py "$b/hardened" "$b/parallel-probes" --small 500 --large 300 --repeats 4 --cases av:1024 av:1:2 > "$work/recheck.json"
python3 benches/profile.py "$b/hardened" "$b/tls-record" --small 1000 --large 160 --repeats 4 --cases tls:1 tls:1024 > "$work/tls.json"
python3 benches/profile.py "$b/hardened" "$b/relay-32k" --small 1000 --large 160 --repeats 4 --cases tunnel:1 tunnel:1024 > "$work/relay.json"
python3 benches/profile.py "$b/tuned-control" "$b/instrumented" --small 1000 --repeats 4 --cases http:1 yara:1 tls:1 av:1 > "$work/metrics.json"
cargo build --locked --release --features loopback-lab
python3 benches/reload.py > "$work/reload.json"
python3 benches/affinity.py > "$work/affinity.json"
```

Case syntax is MODE:KiB[:CLIENTS]. The two sizes are 1 and 1024 KiB, using a PDF header then repeated x bytes. The primary matrix uses a different repeated synthetic string. Always compare within the same harness. Each repetition alternates which binary goes first, using the same temporary credentials, daemon and origins. The 1 MiB AV follow-up was triggered by inconsistent tails. Each release variant must also pass the security gates. Use the normal public-egress build only for the deny-only integration test.

For paired allocation accounting, use `ALLOC_STATS=1 sh benches/build-variants.sh "$work/alloc"`. Compare hardened and instrumented using `--small 300 --large 60 --repeats 3 --cases http:1 tunnel:1 tunnel:1024 tls:1 tls:1024 yara:1 cached:1 av:1 both:1`. The controls have different telemetry formats. Calibrate each with its own idle sample. Do not use allocator builds for primary latency comparisons.

The reload experiment alternates from one known literal to another while four clients fetch clean PNG-prefixed bytes. The 32-rule case adds 31 inert literals to both generations. A post-activation request must block. Report closures and explicit revocations separately from latency of successful responses. The Linux affinity experiment constrains only the proxy's existing threads after startup. It changes neither production code nor host-wide CPU policy.
