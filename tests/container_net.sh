#!/bin/sh
# Runtime image with a scanner slot on a hermetic network. Linux Docker, cgroup v2.
# Usage: container_net.sh VALIDATION_IMAGE RUNTIME_IMAGE
# The option lists below are split on purpose.
# shellcheck disable=SC2086
set -eu
lab=${1:?} runtime=${2:?}
tag=pylartes-net-$$
address=11.22.33.80
work=$(mktemp -d)
containers=
cleanup() {
    status=$?
    if [ "$status" != 0 ]; then
        for c in $containers; do echo "--- $c"; docker logs "$c" 2>&1 | tail -n 60; done
    fi
    for c in $containers; do docker rm -f "$c" >/dev/null 2>&1 || true; done
    docker volume rm "$tag-proxy" "$tag-slot" "$tag-run" >/dev/null 2>&1 || true
    docker network rm "$tag" >/dev/null 2>&1 || true
    rm -r -- "$work"
}
trap cleanup EXIT
# A signal alone would skip the EXIT trap in dash.
trap 'exit 130' INT
trap 'exit 143' TERM
secure="--read-only --cap-drop ALL --security-opt no-new-privileges"
bounds="--memory 128m --memory-swap 128m --cpus 1 --pids-limit 64"
echo "nameserver $address" > "$work/resolv.conf"
chmod 0644 "$work/resolv.conf"
# No external route exists. The public-looking range never leaves this host.
docker network create --internal --subnet 11.22.33.0/24 "$tag" >/dev/null
for v in proxy slot run; do docker volume create "$tag-$v" >/dev/null; done
docker run --rm --network none --user 0:0 -v "$tag-proxy:/cfg" -v "$tag-slot:/slot" \
    -v "$tag-run:/run/slot" --tmpfs /tmp --entrypoint sh "$lab" -ec '
    python tests/egress.py prepare /cfg /slot
    chown -R 65532:65532 /cfg && chmod 0700 /cfg
    chown -R 65533:65532 /slot /run/slot && chmod 0750 /run/slot && chmod 0500 /slot
'
containers=$tag-fixture
docker run -d --name "$tag-fixture" --network "$tag" --ip $address $secure --tmpfs /tmp \
    -v "$tag-proxy:/cfg:ro" --entrypoint python "$lab" \
    tests/egress.py serve /cfg $address >/dev/null
containers="$containers $tag-slot"
# The service account differs from the proxy. Only the socket directory is shared.
docker run -d --name "$tag-slot" --restart on-failure --network none --user 65533:65532 \
    $secure $bounds --tmpfs /tmp:rw,nosuid,nodev,noexec,size=4m \
    -v "$tag-slot:/slot:ro" -v "$tag-run:/run/slot" "$runtime" --slot /slot/slot.toml >/dev/null
containers="$containers $tag-proxy"
docker run -d --name "$tag-proxy" --network "$tag" $secure $bounds \
    --tmpfs /tmp:rw,nosuid,nodev,noexec,size=4m -v "$work/resolv.conf:/etc/resolv.conf:ro" \
    -v "$tag-proxy:/cfg:ro" -v "$tag-run:/run/slot" "$runtime" /cfg/proxy.toml >/dev/null
logged() {
    for _ in $(seq 40); do
        if docker logs "$1" 2>&1 | grep -q "$2"; then return; fi
        sleep 0.5
    done
    echo "$1 never logged $2" >&2
    return 1
}
logged "$tag-fixture" 'fixture ready'
logged "$tag-slot" 'slot ready'
logged "$tag-proxy" 'ready .*lab=false isolation=Required'
check() {
    docker run --rm --network "container:$tag-proxy" $secure --tmpfs /tmp \
        -v "$tag-proxy:/cfg:ro" --entrypoint python "$lab" tests/egress.py check /cfg "$1"
}
check egress
check scan
# The slot can reach neither the proxy's secrets nor any network.
docker exec "$tag-slot" sh -ec '
    test ! -e /cfg
    test "$(ls /sys/class/net)" = lo
    grep -Eq "^CapEff:[[:space:]]+0+$" /proc/1/status
'
signal_worker() {
    docker exec "$tag-slot" sh -ec '
        for p in /proc/[0-9]*; do
            if tr "\0" " " < "$p/cmdline" | grep -q "^/proc/self/exe --yara-worker"; then
                kill -s "$0" "${p#/proc/}"; exit 0
            fi
        done 2>/dev/null
        exit 1' "$1"
}
for case in STOP:504 KILL:503; do
    signal_worker "${case%:*}"
    check "${case#*:}"
    check 200
    # Supervisor and one worker. Nothing survives a replaced generation.
    test "$(docker top "$tag-slot" -o pid | tail -n +2 | wc -l)" = 2
    echo "PASS slot replaced after SIG${case%:*}"
done
test "$(docker inspect -f '{{.RestartCount}}' "$tag-slot")" = 2
docker stop --time 8 "$tag-slot" >/dev/null
test "$(docker inspect -f '{{.State.ExitCode}}' "$tag-slot")" = 0
check 503
echo "PASS graceful slot stop fails closed"
docker stop --time 8 "$tag-proxy" >/dev/null
test "$(docker inspect -f '{{.State.ExitCode}}' "$tag-proxy")" = 0
docker logs "$tag-proxy" 2>&1 | grep -q '^final '
docker logs "$tag-proxy" > "$work/log" 2>&1
docker logs "$tag-slot" >> "$work/log" 2>&1
if grep -Eq '/clean|PYLARTES-YARA-FIXTURE|Bearer' "$work/log"; then exit 1; fi
echo "PASS clean shutdown and redacted logs"
