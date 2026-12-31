"""Focused, alternating release-binary trials. Uses the loopback lab only."""

import argparse
import hashlib
import ssl
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bench"))
import lab
from common import digest, environment
from run import measure, reporting


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", nargs="+", type=Path)
    parser.add_argument(
        "--cases",
        nargs="+",
        default=[
            "http:1",
            "tunnel:1024",
            "tls:1024",
            "yara:1",
            "yara:1024",
            "cached:1",
            "cached:1024",
            "av:1",
            "av:1024",
            "both:1024",
            "tls_yara:1",
            "tls_av:1",
            "tls_both:1",
            "yara:1:8",
        ],
    )
    parser.add_argument("--small", type=int, default=500)
    parser.add_argument("--large", type=int, default=60)
    parser.add_argument("--repeats", type=int, default=3)
    args = parser.parse_args()
    if (
        len({b.name for b in args.binary}) != len(args.binary)
        or min(args.small, args.large, args.repeats) < 1
    ):
        parser.error("use distinct binary names and positive sample counts")
    lab.FILES["/small"] = lab.PDF + b"x" * (1024 - len(lab.PDF))
    lab.FILES["/large"] = lab.PDF + b"x" * ((1 << 20) - len(lab.PDF))
    av = any(s.split(":")[0].endswith(("av", "both")) for s in args.cases)
    result = {
        "environment": environment(),
        "tls": ssl.OPENSSL_VERSION,
        "harness_sha256": digest([Path(__file__), *(ROOT / "bench").glob("*.py")]),
        "binaries": {b.name: digest([b]) for b in args.binary},
        "runs": [],
    }
    if len({hashlib.sha256(b.read_bytes()).digest() for b in args.binary}) != len(
        args.binary
    ):
        parser.error("identical executables cannot establish a comparison")
    with reporting(result), lab.Lab(av) as server:
        server.origin.record = server.secure.record = False
        result["clamd"] = server.av_version if av else None
        for i in range(args.repeats):
            rows = {}
            result["runs"].append(rows)
            for case in args.cases:
                mode, kib, *clients = case.split(":")
                path = {"1": "/small", "1024": "/large"}[kib]
                n = args.small if kib == "1" else args.large
                for binary in args.binary if i % 2 == 0 else reversed(args.binary):
                    lab.BIN = binary.resolve()
                    result["failure"] = {"binary": binary.name, "run": i + 1}
                    rows.setdefault(binary.name, []).append(
                        measure(
                            server,
                            mode,
                            path,
                            n,
                            int(clients[0]) if clients else 1,
                            progress=result["failure"],
                            diagnostic=True,
                        )
                    )
                    if any(
                        result["failure"][k] is None
                        for k in ("scanner_timeouts", "expired")
                    ):
                        result["missing_telemetry"] = True
                    del result["failure"]


if __name__ == "__main__":
    main()
