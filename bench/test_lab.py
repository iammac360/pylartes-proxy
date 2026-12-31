"""Exercise partial construction using owned processes and private Unix sockets."""

import subprocess
import sys
import threading
import unittest
from unittest.mock import patch

import lab


class FixtureTest(unittest.TestCase):
    def test_repeated_close(self):
        for _ in range(2):
            fixture = lab.Lab()
            fixture.close()
            fixture.close()
            self.check_cleanup(fixture)
            self.assertEqual(fixture.fake.fileno(), -1)

    def check_cleanup(self, fixture):
        self.assertFalse(fixture.tmp.exists())
        for server in (fixture.origin, fixture.secure):
            self.assertEqual(server.fileno(), -1)
        if fixture.daemon is not None:
            self.assertIsNotNone(fixture.daemon.returncode)

    def test_server_thread_start_failure(self):
        servers = []
        original = lab.OriginServer

        def capture(*args):
            servers.append(original(*args))
            return servers[-1]

        with (
            patch.object(lab, "OriginServer", side_effect=capture),
            patch.object(
                threading.Thread,
                "start",
                side_effect=RuntimeError("thread unavailable"),
            ),
            self.assertRaisesRegex(RuntimeError, "thread unavailable"),
        ):
            lab.Lab()
        self.assertEqual(servers[0].fileno(), -1)

    def test_partial_daemon_start(self):
        # Real child and real socket, no reliance on an installed scanner.
        program = """
import socket,sys,time
with socket.socket(socket.AF_UNIX) as server:
    server.bind(sys.argv[1])
    server.listen()
    with server.accept()[0] as stream:
        stream.recv(128)
        stream.sendall(b'ClamAV interrupted')
    time.sleep(30)
"""
        spawn = subprocess.Popen
        original = lab.Lab.start_clamd
        for fault in (TimeoutError, KeyboardInterrupt, RuntimeError):
            with self.subTest(fault=fault):
                self.check_partial(fault, spawn, original, program)

    def check_partial(self, fault, spawn, original, program):
        fixtures = []
        logs = []

        def start(fixture):
            fixtures.append(fixture)
            return original(fixture)

        def child(args, **kwargs):
            if args[0] != "clamd":
                return spawn(args, **kwargs)
            logs.append(kwargs["stdout"])
            proc = spawn(
                [sys.executable, "-c", program, fixtures[0].socket_path],
                **kwargs,
            )
            self.addCleanup(lab.stop, proc)
            return proc

        def interrupt(probe):
            if fault is RuntimeError:
                return wait(probe)
            wait(lambda: (fixtures[0].tmp / "clam.sock").exists(), seconds=3)
            raise fault()

        wait = lab.wait_until
        with (
            patch.object(lab.Lab, "start_clamd", start),
            patch.object(subprocess, "check_output", return_value="ClamAV 1.5.5"),
            patch.object(subprocess, "Popen", side_effect=child),
            patch.object(lab, "wait_until", side_effect=interrupt),
            self.assertRaises(fault) as raised,
        ):
            lab.Lab(True)
        if fault is RuntimeError:
            self.assertIn("VERSION", str(raised.exception))
        self.check_cleanup(fixtures[0])
        self.assertTrue(logs[0].closed)
