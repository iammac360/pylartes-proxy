"""Apply the inherited lab process restrictions before entering the chroot."""

import ctypes
import errno
import fcntl
import os
import sys


class Comparison(ctypes.Structure):
    # Native scmp_arg_cmp from libseccomp.
    _fields_ = [
        ("arg", ctypes.c_uint),
        ("op", ctypes.c_int),
        ("mask", ctypes.c_uint64),
        ("value", ctypes.c_uint64),
    ]


def restrict():
    lib = ctypes.CDLL("libseccomp.so.2")
    lib.seccomp_init.restype = ctypes.c_void_p
    ctx = ctypes.c_void_p(lib.seccomp_init(0x7FFF0000))  # SCMP_ACT_ALLOW
    if not ctx:
        raise RuntimeError("seccomp unavailable")
    # libseccomp rejects a foreign ABI by default. Deny direct signaling,
    # asynchronous I/O notification setup, and access to other processes.
    for name in [
        "fork",
        "vfork",
        "keyctl",
        "add_key",
        "request_key",
        "setpriority",
        "ioprio_set",
        "kill",
        "tkill",
        "tgkill",
        "rt_sigqueueinfo",
        "rt_tgsigqueueinfo",
        "pidfd_send_signal",
        "ptrace",
        "process_vm_writev",
        "process_vm_readv",
        "pidfd_getfd",
        "process_madvise",
        "process_mrelease",
        "io_uring_setup",
        "seccomp",
        "setns",
        "unshare",
    ]:
        nr = lib.seccomp_syscall_resolve_name(name.encode("ascii"))
        if nr < 0 or lib.seccomp_rule_add(ctx, 0x50000 | errno.EPERM, nr, 0):
            raise RuntimeError("missing seccomp rule")
    # x86-64 clone takes flags in argument zero. Permit threads only.
    # clone3 hides flags behind a pointer, so request libc's clone fallback.
    clone = lib.seccomp_syscall_resolve_name(b"clone")
    clone3 = lib.seccomp_syscall_resolve_name(b"clone3")
    if (
        clone < 0
        or clone3 < 0
        or lib.seccomp_rule_add(ctx, 0x50000 | errno.ENOSYS, clone3, 0)
    ):
        raise RuntimeError("missing clone3 fallback")
    for mask, value in ((0x8000, 0x8000), (0x10000, 0)):  # CLONE_PARENT, !CLONE_THREAD
        match = Comparison(0, 7, mask, value)
        if lib.seccomp_rule_add_array(
            ctx, 0x50000 | errno.EPERM, clone, 1, ctypes.byref(match)
        ):
            raise RuntimeError("missing process creation filter")
    # These interfaces accept 0 for the caller. No other target is needed.
    for name in (
        b"prlimit64",
        b"sched_setscheduler",
        b"sched_setparam",
        b"sched_setattr",
        b"sched_setaffinity",
    ):
        nr = lib.seccomp_syscall_resolve_name(name)
        other = Comparison(0, 1, 0, 0)  # SCMP_CMP_NE
        if nr < 0 or lib.seccomp_rule_add_array(
            ctx, 0x50000 | errno.EPERM, nr, 1, ctypes.byref(other)
        ):
            raise RuntimeError("missing resource filter")
    # Check the low word because the kernel truncates the command to int.
    for name, commands in (
        (b"fcntl", (fcntl.F_SETOWN, 15, fcntl.F_SETSIG)),  # F_SETOWN_EX
        (b"ioctl", (0x8901, 0x8902, 0x5410)),  # FIOSETOWN, SIOCSPGRP, TIOCSPGRP
    ):
        nr = lib.seccomp_syscall_resolve_name(name)
        for command in commands:
            cmp = Comparison(1, 7, 0xFFFFFFFF, command)  # SCMP_CMP_MASKED_EQ
            if nr < 0 or lib.seccomp_rule_add_array(
                ctx, 0x50000 | errno.EPERM, nr, 1, ctypes.byref(cmp)
            ):
                raise RuntimeError("missing notification filter")
    if lib.seccomp_load(ctx):
        raise RuntimeError("seccomp load failed")
    lib.seccomp_release(ctx)
    try:
        os.kill(os.getpid(), 0)
    except PermissionError:
        return
    raise RuntimeError("signal filter missing")


if __name__ == "__main__":
    restrict()
    os.execv("/usr/sbin/chroot", ["chroot", *sys.argv[1:]])
