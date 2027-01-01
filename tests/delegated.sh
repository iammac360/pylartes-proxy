#!/bin/sh
# Run a command in a leaf below the current delegated cgroup, so that tests can
# create siblings with their own limits.
set -eu
group=/sys/fs/cgroup$(cut -d: -f3 /proc/self/cgroup)
mkdir "$group/main"
echo $$ > "$group/main/cgroup.procs"
echo '+cpu +memory +pids' > "$group/cgroup.subtree_control"
exec "$@"
