"""Live test of deploy/pylartes-slot@.service on a disposable systemd host.

Usage: sudo python3 tests/slot_unit.py --disposable PRODUCTION_BINARY CLAMD_ROOT
Creates accounts, a unit and files under /etc, /usr and /var, then leaves them
behind. Refuses to start if any of them exist. Never run it on a real host.
"""

import contextlib
import grp
import hashlib
import inspect
import json
import os
import pwd
import shutil
import signal
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
UNIT = Path("/etc/systemd/system/pylartes-slot@.service")
CONFIG = Path("/etc/pylartes-slots")
SECRETS = Path("/etc/pylartes")
BINARY = Path("/usr/local/bin/pylartes")
CLAMD = Path("/usr/sbin/clamd")
PDF = b"%PDF-1.7\n"
MARKERS = {"yara": b"PYLARTES-YARA-FIXTURE", "av": b"PYLARTES-CLAM-FIXTURE"}
SCAN_MS = 1500


def run(*args):
    done = subprocess.run(args, check=False, capture_output=True, text=True)
    assert done.returncode == 0, (args, done.stdout, done.stderr)
    return done.stdout.strip()


def passed(*text):
    print("PASS", *text, flush=True)


def wait(check, seconds):
    end = time.monotonic() + seconds
    while not (result := check()):
        assert time.monotonic() < end, "condition not reached"
        time.sleep(0.02)
    return result


class Slot:
    def __init__(self, engine, rules, version):
        self.name = f"ci_{engine}"
        self.unit = f"pylartes-slot@{self.name}.service"
        self.user = f"pylartes-{self.name}"
        self.socket = f"/run/{self.user}/slot"
        self.marker = MARKERS[engine]
        material = json.dumps(["ci", "g1", rules, version], separators=(",", ":"))
        self.key = hashlib.sha256(material.encode()).digest()

    def show(self, name):
        return run("systemctl", "show", "--value", "-p", name, self.unit)

    def group(self):
        return Path("/sys/fs/cgroup") / self.show("ControlGroup").lstrip("/")

    def pids(self):
        try:
            return set(map(int, (self.group() / "cgroup.procs").read_text().split()))
        except (FileNotFoundError, OSError):
            return set()

    def ready(self, old=()):
        """Supervisor and child of a serving unit that shares no process with old."""

        def current():
            main = int(self.show("MainPID"))
            pids = self.pids()
            if (
                main in pids
                and len(pids) == 2
                and not pids & set(old)
                and Path(self.socket).exists()
            ):
                return main, (pids - {main}).pop()

        return wait(current, 30)

    def scan(self, data=PDF, user="pylartes-proxy", ipc=False, sent=None):
        """Status from the exact reply, None for a refusal without one."""
        account = pwd.getpwnam(user)
        groups = {g.gr_gid for g in grp.getgrall() if user in g.gr_mem}
        if ipc:
            groups.add(grp.getgrnam("pylartes-ipc").gr_gid)
        # Passed as text, because the checkout may be unreadable for this account.
        code = "import json, socket, struct, sys\n" + inspect.getsource(client)
        deadline = time.clock_gettime_ns(time.CLOCK_MONOTONIC) + 10**10
        process = subprocess.Popen(
            [sys.executable, "-c", code + "client(*sys.argv[1:])"]
            + [self.socket, self.key.hex(), str(deadline)],
            user=account.pw_uid,
            group=account.pw_gid,
            extra_groups=sorted(groups),
            cwd="/",
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        if sent:
            process.stdin.write(data)
            process.stdin.close()
            process.stdin = None
            sent()
            data = None
        out, error = process.communicate(data, timeout=30)
        assert process.returncode == 0, error
        return json.loads(out)


def client(path, key, deadline):
    data = sys.stdin.buffer.read()
    key = bytes.fromhex(key)
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(20)
        try:
            s.connect(path)
            s.sendall(key + struct.pack(">QQI", 7, int(deadline), len(data)))
            reader = s.makefile("rb")
            if reader.read(32) != key:
                print(json.dumps("refused"))
                return
            s.sendall(data)
            reply = reader.read()
        except OSError as error:
            print(json.dumps(type(error).__name__))
            return
    status = None
    if reply:
        assert len(reply) == 10 and reply[:8] == (7).to_bytes(8, "big"), reply
        status = int.from_bytes(reply[8:], "big")
    print(json.dumps(status))


def install(binary, clamd):
    targets = [UNIT, CONFIG, SECRETS, BINARY, CLAMD]
    assert not any(t.exists() for t in targets), "host is not disposable"
    run("groupadd", "--system", "pylartes-ipc")
    for user in ("pylartes-ci_yara", "pylartes-ci_av", "pylartes-proxy"):
        run("useradd", "--system", "--no-create-home", "-s", "/usr/sbin/nologin", user)
    run("usermod", "-aG", "pylartes-ipc", "pylartes-proxy")
    shutil.copyfile(binary, BINARY)
    BINARY.chmod(0o755)
    shutil.copyfile(ROOT / "deploy/pylartes-slot@.service", UNIT)
    libraries = Path("usr/lib/x86_64-linux-gnu")
    for source in (clamd / libraries).glob("lib*.so*"):
        target = Path("/") / libraries / source.name
        if not target.exists():
            shutil.copy2(source, target, follow_symlinks=False)
    shutil.copyfile(clamd / "usr/sbin/clamd", CLAMD)
    CLAMD.chmod(0o755)
    run("ldconfig")
    SECRETS.mkdir(mode=0o755)
    (SECRETS / "secret").write_text("proxy only")
    (SECRETS / "secret").chmod(0o644)
    CONFIG.mkdir(mode=0o755)
    db = Path("/var/lib/pylartes-ci_av")
    db.mkdir(mode=0o755)
    (db / "fixture.ndb").write_text(f"PylartesFixture:0:*:{MARKERS['av'].hex()}\n")
    private = "/run/pylartes-ci_av/clamd.sock"
    daemon = CONFIG / "ci_av.clamd.conf"
    daemon.write_text(
        f"Foreground yes\nDatabaseDirectory {db}\nCVDCertsDirectory {db}\n"
        f"LocalSocket {private}\nLocalSocketMode 600\nTemporaryDirectory /tmp\n"
        "StreamMaxLength 9M\nMaxFileSize 9M\nMaxScanSize 9M\nMaxThreads 2\n"
        "AlertExceedsMax yes\n"
    )
    version = run(str(CLAMD), "--version", "-c", str(daemon))
    rule = {"id": "fixture", "pattern": MARKERS["yara"].decode(), "severity": 7}
    slots = Slot("yara", [rule], None), Slot("av", [], version)
    inputs = (
        'rule=[{id="fixture",pattern="PYLARTES-YARA-FIXTURE",severity=7}]\n',
        f'clamd_config="{daemon}"\nclam={{socket="{private}",version="{version}"}}\n',
    )
    for slot, text in zip(slots, inputs, strict=True):
        path = CONFIG / f"{slot.name}.toml"
        path.write_text(
            f'socket="{slot.socket}"\nproxy_uid={pwd.getpwnam("pylartes-proxy").pw_uid}\n'
            f'tenant="ci"\ngeneration="g1"\nscan_ms={SCAN_MS}\nbody_bytes=8388608\n{text}'
        )
        path.chmod(0o600)
        shutil.chown(path, slot.user)
    shutil.chown(daemon, slots[1].user)
    daemon.chmod(0o600)
    run("systemctl", "daemon-reload")
    return slots


def sandbox(slot, other):
    """Effective state of the running processes, not the unit text."""
    main, child = slot.ready()
    uid = pwd.getpwnam(slot.user).pw_uid
    for pid in (main, child):
        status = dict(
            line.split(":\t", 1)
            for line in Path(f"/proc/{pid}/status").read_text().splitlines()
            if ":\t" in line
        )
        assert set(status["Uid"].split()) == {str(uid)}, status["Uid"]
        for name in ("CapEff", "CapPrm", "CapInh", "CapBnd", "CapAmb"):
            assert int(status[name], 16) == 0, name
        assert (status["NoNewPrivs"], status["Seccomp"]) == ("1", "2")
        limits = Path(f"/proc/{pid}/limits").read_text().splitlines()
        core = next(line for line in limits if line.startswith("Max core file size"))
        assert core.split()[4:6] == ["0", "0"], core
    group = slot.group()
    for name, value in {
        "memory.max": "1073741824",
        "memory.swap.max": "0",
        "pids.max": "64",
        "cpu.max": "100000 100000",
    }.items():
        assert (group / name).read_text().strip() == value, name
    passed(slot.name, "identity, capabilities, seccomp and cgroup ceilings")
    environ = Path(f"/proc/{child}/environ").read_bytes()
    assert environ == b"TMPDIR=/tmp\0", environ

    def inside(script):
        # The service's own mounts, network and account.
        return subprocess.run(
            ["nsenter", "-t", str(child), "-m", "-n", "setpriv", f"--reuid={uid}"]
            + [f"--regid={grp.getgrnam('pylartes-ipc').gr_gid}", "--clear-groups"]
            + ["sh", "-c", script],
            check=False,
            capture_output=True,
            text=True,
        )

    assert inside("ls /sys/class/net; cat /proc/net/dev").stdout.count(":") == 1
    for path in (f"{SECRETS}/secret", f"{CONFIG}/{other.name}.toml"):
        assert inside(f"test -r {path}").returncode, path
    for path in ("/etc", "/usr/local/bin", "/var/tmp", "/home", "/dev/shm", "/root"):
        assert inside(f"touch {path}/probe").returncode, path
    assert inside("touch /tmp/probe && rm /tmp/probe").returncode == 0
    mounts = Path(f"/proc/{child}/mountinfo").read_text().splitlines()
    tmp = next(line for line in mounts if line.split()[4] == "/tmp")
    assert all(flag in tmp for flag in ("nosuid", "nodev", "noexec", "size=65536k"))
    passed(slot.name, "filesystem, network, secret and environment isolation")


def verdicts(slot, other):
    assert slot.scan() == 200
    assert slot.scan(PDF + slot.marker) == 403
    assert slot.scan(PDF + bytes(4 << 20)) == 200
    # Slots share the socket group. Only the peer identity keeps them apart.
    closed = ("refused", "BrokenPipeError", "ConnectionResetError")
    assert slot.scan(user=other.user, ipc=True) in closed
    assert slot.scan(user=slot.user) in closed
    assert slot.scan(user="nobody") == "PermissionError"
    passed(slot.name, "verdicts and peer checks")


def lifecycle(slot):
    for cause, expected in (("stall", 504), ("crash", 503), ("supervisor", None)):
        old = slot.ready()
        restarts = int(slot.show("NRestarts"))
        os.kill(old[1], signal.SIGSTOP)
        target = {"crash": old[1], "supervisor": old[0]}.get(cause)

        def fault(pid=target):
            if pid:
                time.sleep(0.6)
                os.kill(pid, signal.SIGKILL)

        start = time.monotonic()
        assert slot.scan(sent=fault) == expected, cause
        denied = time.monotonic() - start
        assert denied < SCAN_MS / 1000 + 1.5, denied
        # Refused while down, without waiting for the replacement.
        slot.ready(old)
        recovered = time.monotonic() - start
        assert not any(Path(f"/proc/{pid}").exists() for pid in old), "survivor"
        assert int(slot.show("NRestarts")) == restarts + 1
        assert slot.scan() == 200
        passed(
            f"{slot.name} {cause}: denied after {denied:.2f} s,"
            f" serving after {recovered:.2f} s"
        )
    old = slot.ready()
    os.kill(old[1], signal.SIGSTOP)

    def squeeze():
        time.sleep(0.6)
        run("systemctl", "set-property", "--runtime", slot.unit, "MemoryMax=1")

    assert slot.scan(PDF + bytes(4 << 20), sent=squeeze) in (None, 503, 504)
    wait(lambda: not any(Path(f"/proc/{pid}").exists() for pid in old), 10)
    assert "oom-kill" in run(
        "journalctl", "-u", slot.unit, "--no-pager", "-o", "cat", "-n", "50"
    )
    run("systemctl", "set-property", "--runtime", slot.unit, "MemoryMax=1G")
    slot.ready(old)
    assert slot.scan() == 200
    passed(slot.name, "out of memory: denied, evacuated and restarted")
    old = slot.ready()
    os.kill(old[1], signal.SIGSTOP)
    start = time.monotonic()
    result = slot.scan(
        sent=lambda: (time.sleep(0.6), run("systemctl", "stop", slot.unit))
    )
    assert result is None, result
    assert time.monotonic() - start < 6
    assert slot.show("ActiveState") == "inactive", slot.show("ActiveState")
    assert slot.show("Result") == "success"
    assert not any(Path(f"/proc/{pid}").exists() for pid in old)
    assert not Path(slot.socket).parent.exists(), "runtime directory left behind"
    assert slot.scan() in ("FileNotFoundError", "PermissionError")
    passed(slot.name, "graceful stop during a scan")


def main(binary, clamd):
    slots = install(binary, clamd)
    try:
        for slot in slots:
            run("systemctl", "start", slot.unit)
        for slot, other in (slots, slots[::-1]):
            slot.ready()
            sandbox(slot, other)
            verdicts(slot, other)
        for slot in slots:
            lifecycle(slot)
        # A refused configuration keeps its tenant down and retries slowly.
        broken = CONFIG / "ci_yara.toml"
        broken.write_text(broken.read_text().replace("proxy_uid=", "proxy_uid=0#"))
        run("systemctl", "start", slots[0].unit)
        wait(lambda: int(slots[0].show("NRestarts")) >= 1, 15)
        assert not Path(slots[0].socket).exists()
        passed("invalid configuration never serves")
        journal = run("journalctl", "-u", "pylartes-slot@*", "--no-pager", "-o", "cat")
        for text in (*MARKERS.values(), PDF.strip()):
            assert text.decode() not in journal
        passed("journal without rules or content")
    except BaseException:
        for slot in slots:
            print(run("journalctl", "-u", slot.unit, "--no-pager", "-n", "60"))
        raise
    finally:
        for slot in slots:
            with contextlib.suppress(AssertionError):
                run("systemctl", "stop", slot.unit)


if __name__ == "__main__":
    if not __debug__ or sys.argv[1:2] != ["--disposable"] or len(sys.argv) != 4:
        raise SystemExit(__doc__)
    if os.getuid() or not Path("/run/systemd/system").exists():
        raise SystemExit("requires root and systemd")
    main(Path(sys.argv[2]), Path(sys.argv[3]))
