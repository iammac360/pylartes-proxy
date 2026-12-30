"""Build native libraries, differential-test fixtures, run interleaved batches."""

import argparse
import json
import os
import random
import re
import statistics
import struct
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "bench"))
from common import digest, distribution, environment, version

NAMES = ["header", "hostname", "policy", "classification", "prefilter"]
SIG = b"\x00\xa5\x5a\xff"


def reference(kind, d):
    if kind == 0:
        match = re.fullmatch(rb"[A-Za-z-]+: *([!-~][ -~]*)\r\n", d)
        return len(match[1]) if len(d) <= 8192 and match else 0
    if kind == 1:
        return int(d.lower() == b"origin.test")
    if kind == 2:
        return (
            {b"\x01\x00P": 1, b"\x01\x01\xbb": 2, b"\x02\x01\xbb": 2}.get(d[:3], 0)
            if reference(1, d[3:])
            else 0
        )
    if kind == 3:
        return next(
            (
                n
                for n, prefix in enumerate([b"%PDF-", b"MZ", b"PK"], 1)
                if d.startswith(prefix)
            ),
            0,
        )
    return d.find(SIG) + 1


def corpus(kind):
    rand = random.Random(41 + kind)
    inputs = [
        [
            b"Host: origin.test\r\n",
            b"X: \r\n",
            b"Foo:bad\n",
            b"bad name: value\r\n",
            b"x: a\0b\r\n",
            b"X: " + b"z" * 8188 + b"\r\n",
            b": foo\r\n",
            b"x:\xff\r\n",
        ],
        [
            b"origin.test",
            b"ORIGIN.Test",
            b"sub.origin.test",
            b"origin.test\0",
            b"origin.tesT.",
        ],
        [
            b"\x01\0Porigin.test",
            b"\x01\x01\xbbORIGIN.TEST",
            b"\x02\x01\xbborigin.test",
            b"\x02\0Porigin.test",
        ],
        [b"%PDF", b"%PDF-1.7", b"MZ", b"P", b"PK\x03", b"\0MZ"],
        [SIG, SIG[:-1], b"\0" + SIG, SIG * 2, b"\xff" * 5],
    ][kind] + [b""]
    for i in range(128):
        blob = rand.randbytes(i % 48)
        if kind == 0:
            d = b"X-Example: " + b"A" * (i + 1) + b"\r\n"
        elif kind == 1:
            d = rand.choice(
                [b"origin.test", b"Origin.TeSt", b"0rigin.test", b"origin.test.evil"]
            )
        elif kind == 2:
            d = (
                bytes([1 + i % 3])
                + rand.choice([b"\0P", b"\x01\xbb"])
                + rand.choice([b"origin.test", b"ORIGIN.test", b"evil.test"])
            )
        elif kind == 3:
            d = rand.choice([b"%PDF-", b"PK", b"MZ", b"\x7fELF"]) + blob
        else:
            d = rand.randbytes(1024)
            if i % 2:
                pos = rand.randrange(1021)
                d = d[:pos] + SIG + d[pos + 4 :]
        inputs.extend([d, blob])
    return inputs


def build():
    if not version("blood", "--version").startswith("blood 0.0.26 "):
        raise SystemExit("use the reviewed Blood 0.0.26 compiler")
    Path("out").mkdir(exist_ok=True)
    os.environ["BLOOD_CPU"] = "generic"
    for verb in ("test", "check", "lint"):
        subprocess.run(["blood", verb], check=True, stdout=sys.stderr)
    subprocess.run(
        [
            "blood",
            "build",
            "kernels",
            "--release",
            "--emit",
            "cdylib",
            "--opt",
            "3",
            "--emit-header",
            "out/export.h",
            "-o",
            "out/libblood.so",
        ],
        check=True,
        stdout=sys.stderr,
    )
    subprocess.run(
        [
            "rustc",
            "--edition",
            "2024",
            "-C",
            "opt-level=3",
            "--crate-type=cdylib",
            "kernels.rs",
            "-o",
            "out/librust.so",
        ],
        check=True,
    )
    for exe, flags in (("driver", []), ("count", ["-DCOUNT_ALLOC"])):
        subprocess.run(
            [
                "gcc",
                "-O3",
                "-Wall",
                "-Wextra",
                "-Werror",
                *flags,
                "driver.c",
                "-ldl",
                "-o",
                "out/" + exe,
            ],
            check=True,
        )


def run():
    args = argparse.ArgumentParser()
    args.add_argument("--samples", type=int, default=3000)
    args.add_argument("--repeats", type=int, default=5)
    args.add_argument("--batch", type=int, default=64)
    opt = args.parse_args()
    os.chdir(HERE)
    build()
    result = {
        "environment": environment(),
        "blood": version("blood", "--version"),
        "clang": version("clang", "--version"),
        "gcc": version("gcc", "--version"),
        "options": vars(opt),
        "source_sha256": digest(
            [
                Path(p)
                for p in (
                    "kernels.rs",
                    "kernels.blood",
                    "driver.c",
                    "run.py",
                    "package.blood",
                )
            ]
        ),
        "cases": {},
    }
    for kind, name in enumerate(NAMES):
        inputs = corpus(kind)
        data = b"".join(
            struct.pack("<II", len(d), reference(kind, d) + 1) + d for d in inputs
        )
        for run_id in range(opt.repeats):
            for lang in ["rust", "blood"] if run_id % 2 == 0 else ["blood", "rust"]:
                cmd = [f"out/lib{lang}.so", str(kind), str(opt.samples), str(opt.batch)]
                lines = subprocess.check_output(
                    ["out/driver", *cmd], input=data
                ).splitlines()
                rss, cpu = map(int, lines[0].split())
                ns = [int(v) / opt.batch for v in lines[1:]]
                assert len(ns) == opt.samples
                case = result["cases"].setdefault(
                    f"{name}_{lang}", {"records": len(inputs), "runs": []}
                )
                if run_id == 0:
                    calls = int(
                        subprocess.check_output(["out/count", *cmd], input=data)
                    )
                    case["libc_calls_per_op"] = calls / (opt.samples * opt.batch)
                case["runs"].append(
                    {
                        **distribution(ns),
                        "ops_s": round(1e9 / statistics.mean(ns)),
                        "cpu_ns_op": round(cpu / (opt.samples * opt.batch), 3),
                        "peak_kib": rss,
                        "duration_ms": round(sum(ns) * opt.batch / 1e6, 3),
                    }
                )
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    run()
