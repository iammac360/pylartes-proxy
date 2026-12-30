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
docker build --target validation -t "$tag:validation" .
docker run --rm --network none --read-only --tmpfs /tmp:rw,nosuid,nodev,mode=1777,size=128m \
    --cap-drop ALL --security-opt no-new-privileges "$tag:validation"
docker build -t "$tag:runtime" .
# Use a private config and a throwaway random digest. No external origin is contacted.
id=$(docker run -d --network none --read-only --tmpfs /tmp:rw,nosuid,nodev,mode=1777,size=4m \
    --cap-drop ALL --security-opt no-new-privileges --entrypoint /bin/sh "$tag:runtime" -ec '
    test "$(id -u)" = 65532
    umask 077
    digest=$(head -c32 /dev/urandom | sha256sum | cut -d " " -f1)
    cat > /tmp/pylartes.toml <<EOF
listen="127.0.0.1:0"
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
docker stop --time 8 "$id" >/dev/null
test "$(docker inspect -f '{{.State.ExitCode}}' "$id")" = 0
docker logs "$id" 2>&1 | grep -q '^final '
