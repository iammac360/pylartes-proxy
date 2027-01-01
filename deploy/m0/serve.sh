#!/bin/sh
# Run the owner with a private tmpfs. Only the mount setup has capabilities,
# and only in its new user namespace. The owner itself gets none.
set -eu
test "$(id -u)" -ne 0
exec /usr/bin/unshare --map-current-user --keep-caps --mount --propagation private \
    /bin/sh -ec '
    /usr/bin/mount -i -t tmpfs -o nosuid,nodev,noexec,mode=700,size=1m,nr_inodes=64 tmpfs "$1/ipc"
    shift
    exec /usr/bin/setpriv --no-new-privs --bounding-set=-all --inh-caps=-all --ambient-caps=-all "$@"
    ' setup "$@"
