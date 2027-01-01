#!/bin/sh
# Only invoked in a fresh, private user/mount/network namespace. Fail closed
# before entering the test binary. Never mount the host state or control socket.
set -eu
filter=$(dirname "$0")/restrict.py
slot=$1
role=$2
shift 2
mount -t tmpfs -o nosuid,nodev,size=4m tmpfs /mnt
cd /mnt
mkdir run tmp lib lib64 bin dev
readonly_bind() {
    mount --bind "$1" "$2"
    mount -o remount,bind,ro,nosuid "$2"
}
mkdir lib/x86_64-linux-gnu
readonly_bind /usr/lib/x86_64-linux-gnu lib/x86_64-linux-gnu
readonly_bind /usr/lib64 lib64
for name in null random urandom; do
    touch "dev/$name"
    readonly_bind "/dev/$name" "dev/$name"
done
touch bin/setpriv bin/pylartes
readonly_bind /usr/bin/setpriv bin/setpriv
readonly_bind "$slot/pylartes" bin/pylartes
mount -t tmpfs -o nosuid,nodev,noexec,size=64m tmpfs tmp
if [ "$role" != --yara-worker ]; then
    mount --bind "$slot/ipc/$1" run
    mount -o remount,bind,nosuid,nodev,noexec run
fi
if [ "$role" = --job-supervisor ]; then
    touch slot.toml
    readonly_bind "$slot/slot.toml" slot.toml
elif [ "$role" = --av-worker ]; then
    export LD_LIBRARY_PATH=/av
    mkdir av
    readonly_bind "$slot/av" av
fi
mount -o remount,bind,ro,nosuid,nodev /mnt
exec /usr/bin/python3 -I "$filter" /mnt /bin/setpriv --no-new-privs --bounding-set=-all \
    --inh-caps=-all --ambient-caps=-all /bin/pylartes "$role" "$@"
