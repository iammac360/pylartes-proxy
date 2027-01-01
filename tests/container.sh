#!/bin/sh
# Run from the repository root on a Linux Docker engine.
set -eu
docker version >/dev/null
tag=pylartes-phase2-$$
id=
cleanup() {
    if [ -n "$id" ]; then docker rm -f "$id" >/dev/null; fi
    docker image rm "$tag:validation" "$tag:runtime" >/dev/null 2>&1 || true
}
trap cleanup EXIT
# A signal alone would skip the EXIT trap in dash.
trap 'exit 130' INT
trap 'exit 143' TERM
docker build --target validation -t "$tag:validation" .
# Test images run fixture programs from /tmp, which Docker otherwise mounts noexec.
docker run --rm --network none --read-only --tmpfs /tmp:rw,exec,nosuid,nodev,mode=1777,size=128m \
    --cap-drop ALL --security-opt no-new-privileges "$tag:validation"
docker build -t "$tag:runtime" .
# Use a private config and a throwaway random digest. No external origin is contacted.
id=$(docker run -d --network none --read-only --tmpfs /tmp:rw,nosuid,nodev,mode=1777,size=4m \
    --memory 128m --memory-swap 128m --cpus 1 --pids-limit 64 \
    --cap-drop ALL --security-opt no-new-privileges --entrypoint /bin/sh "$tag:runtime" -ec '
    test "$(id -u)" = 65532
    umask 077
    head -c32 /dev/urandom | sha256sum | cut -c1-64 | tr -d "\n" > /tmp/first
    test "$(wc -c < /tmp/first)" = 64
    digest=$(sha256sum /tmp/first | cut -c1-64)
    cat > /tmp/pylartes.toml <<EOF
listen="127.0.0.1:18080"
[[tenant]]
name="smoke"
token_sha256="$digest"
[[tenant.route]]
host="example.com"
port=80
protocol="http"
class="A"
EOF
    exec /usr/local/bin/pylartes /tmp/pylartes.toml')
for _ in 1 2 3 4 5; do
    if docker logs "$id" 2>&1 | grep -q 'ready .*lab=false'; then break; fi
    sleep 1
done
docker logs "$id" 2>&1 | grep 'ready .*lab=false'
# Require effective kernel controls on the Linux cgroup v2 runner.
docker exec "$id" sh -ec '
    test "$(stat -c %u:%g:%a /tmp/pylartes.toml)" = 65532:65532:600
    grep -Eq "^Uid:[[:space:]]+65532[[:space:]]+65532[[:space:]]" /proc/1/status
    grep -Eq "^Gid:[[:space:]]+65532[[:space:]]+65532[[:space:]]" /proc/1/status
    for cap in CapEff CapPrm CapBnd; do
        grep -Eq "^$cap:[[:space:]]+0+$" /proc/1/status
    done
    grep -Eq "^NoNewPrivs:[[:space:]]+1$" /proc/1/status
    grep -Eq "^[^ ]+ / [^ ]+ ro(,| )" /proc/1/mounts
    test "$(cat /sys/fs/cgroup/memory.max)" = 134217728
    test "$(cat /sys/fs/cgroup/memory.swap.max)" = 0
    test "$(cat /sys/fs/cgroup/pids.max)" = 64
    read -r quota period < /sys/fs/cgroup/cpu.max
    test "$quota" = "$period"
'
# Share only the isolated network namespace. The probe authenticates against
# a denied destination, so no external DNS answer or origin is necessary.
probe() {
    docker exec "$id" cat "/tmp/$1" | docker run --rm -i --network "container:$id" \
        --read-only --cap-drop ALL --security-opt no-new-privileges \
        --entrypoint python "$tag:validation" -c '
import http.client, sys
token = sys.stdin.read()
if len(token) != 64:
    sys.exit("missing test credential")
c = http.client.HTTPConnection("127.0.0.1", 18080, timeout=3)
c.request("GET", "http://denied.invalid/private-probe", headers={
    "Proxy-Authorization": "Bearer " + token, "Host": "denied.invalid"})
r = c.getresponse()
if r.status != int(sys.argv[1]) or r.read():
    sys.exit("unexpected denial")
' "$2"
}
probe first 403
docker exec "$id" sh -ec '
    umask 077
    head -c32 /dev/urandom | sha256sum | cut -c1-64 | tr -d "\n" > /tmp/second
    digest=$(sha256sum /tmp/second | cut -c1-64)
    sed "s/^token_sha256=.*/token_sha256=\"$digest\"/" /tmp/pylartes.toml > /tmp/next
    mv /tmp/next /tmp/pylartes.toml
    kill -HUP 1
'
for _ in 1 2 3 4 5; do
    if docker logs "$id" 2>&1 | grep -q "reload activated"; then break; fi
    sleep 1
done
docker logs "$id" 2>&1 | grep -q "reload activated"
probe first 407
probe second 403
docker logs "$id" 2>&1 | docker exec -i "$id" sh -ec '
    umask 077
    cat > /tmp/log
    grep -q "lab=false" /tmp/log
    if grep -Fq -e private-probe -f /tmp/first -f /tmp/second /tmp/log; then exit 1; else test "$?" = 1; fi
'
docker stop --time 8 "$id" >/dev/null
test "$(docker inspect -f '{{.State.ExitCode}}' "$id")" = 0
docker logs "$id" 2>&1 | grep -q '^final '
sh tests/container_net.sh "$tag:validation" "$tag:runtime"
