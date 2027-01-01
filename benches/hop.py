"""Model one process hop: a stream socket against a sealed memory file.

Includes one pass over the bytes on the receiving side. Diagnostic only.
"""

import fcntl
import json
import mmap
import os
import socket
import statistics
import time

ABSENT = b"\0absent marker\xff"
ROUNDS = 400
# From linux/fcntl.h, which some Python builds do not expose.
ADD_SEALS, ALL_SEALS = 1033, 0b1111


def serve(sock, size, shared):
    buffer = bytearray(size)
    view = memoryview(buffer)
    for _ in range(ROUNDS):
        if shared:
            _, fds, _, _ = socket.recv_fds(sock, 1, 1)
            # Older kernels refuse shared mappings of a write-sealed file.
            with mmap.mmap(
                fds[0], size, flags=mmap.MAP_PRIVATE, prot=mmap.PROT_READ
            ) as data:
                data.find(ABSENT)
            os.close(fds[0])
        else:
            got = 0
            while got < size:
                got += sock.recv_into(view[got:])
            buffer.find(ABSENT)
        sock.sendall(b"k")


def send(sock, data, shared):
    if not shared:
        sock.sendall(data)
        return
    fd = os.memfd_create("hop", os.MFD_ALLOW_SEALING)
    os.write(fd, data)
    fcntl.fcntl(fd, ADD_SEALS, ALL_SEALS)
    socket.send_fds(sock, [b"x"], [fd])
    os.close(fd)


def trial(size, shared):
    ours, theirs = socket.socketpair()
    data = os.urandom(size)
    if (pid := os.fork()) == 0:
        ours.close()
        serve(theirs, size, shared)
        os._exit(0)
    theirs.close()
    times = []
    for _ in range(ROUNDS):
        start = time.perf_counter_ns()
        send(ours, data, shared)
        assert ours.recv(1) == b"k"
        times.append((time.perf_counter_ns() - start) / 1000)
    assert os.waitpid(pid, 0)[1] == 0
    return round(statistics.median(times), 1)


def scan(size):
    data, times = bytearray(os.urandom(size)), []
    for _ in range(ROUNDS):
        start = time.perf_counter_ns()
        data.find(ABSENT)
        times.append((time.perf_counter_ns() - start) / 1000)
    return round(statistics.median(times), 1)


if __name__ == "__main__":
    rows = [
        {
            "bytes": size,
            "scan_only_us": scan(size),
            "socket_us": [trial(size, False) for _ in range(3)],
            "shared_memory_us": [trial(size, True) for _ in range(3)],
        }
        for size in (1024, 1 << 20)
    ]
    print(json.dumps({"rounds": ROUNDS, "rows": rows}, indent=1))
