#!/bin/sh
# Unpack a fixed clamd for tests into DIR. Maintainer scripts never run and no
# service starts. Ubuntu 24.04 amd64 only. Update versions and digests together.
set -eu
dir=${1:?usage: fetch_clamd.sh DIR}
mkdir "$dir" "$dir/debs"
cd "$dir/debs"
base=https://snapshot.ubuntu.com/ubuntu/20270101T000000Z/pool/main
while read -r digest path; do
    file=${path##*/}
    curl --proto '=https' --tlsv1.2 -fsSL --retry 5 --retry-all-errors --max-time 120 \
        -o "$file" "$base/$path"
    echo "$digest  $file" | sha256sum -c -
    dpkg-deb -x "$file" ..
done <<PACKAGES
66f4fd1f489859a5aa54dd6f60c9862b793d22ad74c4375118c917caee109778 c/clamav/clamav-daemon_1.5.5+dfsg-0ubuntu0.24.04.1_amd64.deb
aea2164ab9c887f1719d22ff9d6a945481e9a7fc92b0e3247c2c75d4d603fbad c/clamav/libclamav12_1.5.5+dfsg-0ubuntu0.24.04.1_amd64.deb
7006693754e8430369195fade53c566eb0a97abe5638f105f8b707c368e56d22 libm/libmspack/libmspack0t64_0.11-1.1ubuntu0.24.04.1_amd64.deb
PACKAGES
cd ..
if LD_LIBRARY_PATH=$PWD/usr/lib/x86_64-linux-gnu ldd usr/sbin/clamd | grep 'not found'; then
    exit 1
fi
LD_LIBRARY_PATH=$PWD/usr/lib/x86_64-linux-gnu usr/sbin/clamd --version -c /dev/null
