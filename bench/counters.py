"""Optional Linux x86-64 user-space hardware counters for warmed worker threads."""

import ctypes
import os
import platform
import struct
from pathlib import Path


class Cycles:
    def __init__(self, pid):
        self.tasks = Path(f"/proc/{pid}/task")
        self.fds = {}
        if platform.machine() != "x86_64" or platform.system() != "Linux":
            return
        # perf_event_attr v0, HARDWARE / CPU_CYCLES, EXCLUDE_KERNEL | EXCLUDE_HV.
        # Include enabled/running times and decline multiplexed samples.
        attr = struct.pack("=IIQQQQQ16x", 0, 64, 0, 0, 0, 3, (1 << 5) | (1 << 6))
        libc = ctypes.CDLL(None)
        for task in self.tasks.iterdir():
            fd = libc.syscall(298, attr, int(task.name), -1, -1, 8)
            if fd < 0:
                self.close()
                return
            self.fds[task] = fd

    def read(self):
        if not self.fds or set(self.tasks.iterdir()) != self.fds.keys():
            return None
        total = 0
        for fd in self.fds.values():
            count, enabled, running = struct.unpack("=QQQ", os.read(fd, 24))
            if running != enabled:
                return None
            total += count
        return total

    def close(self):
        for fd in self.fds.values():
            os.close(fd)
        self.fds.clear()
