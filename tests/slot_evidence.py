"""Offline acceptance traces for the proposed scanner owner. No proxy or OS calls."""

import unittest


def check_trace(events):
    """One physical slot, monotonically increasing epochs, independently observed events.

    Return the epoch still charged, or None. A record is a durable proof of
    termination. A credit is the durable accounting transaction, not a retry.
    The reaper survives an owner restart, but cannot survive host loss.
    """
    current = None
    latest = 0
    proof = set()
    offline = False
    lost = False
    for epoch, event in events:
        if event == "restart":
            offline = True
            continue
        if event == "custody_lost":
            offline = True
            if current is not None and "record" not in proof:
                lost = True
            continue
        if event == "reconcile":
            if not offline or epoch != current:
                raise ValueError("reconciliation disagrees with durable occupancy")
            offline = False
            continue
        if offline or lost:
            raise ValueError("unreconciled or permanently stranded slot")
        if event == "reserve":
            if current is not None or epoch <= latest:
                raise ValueError("overlap or recycled epoch")
            latest = current = epoch
            proof = {"reserve"}
            continue
        if current is None or current != epoch or event in proof:
            raise ValueError("stale, missing or duplicate event")
        # The launch observation identifies all created children. No dispatch
        # is possible for a partial launch, even if the supervisor is alive.
        if event in ("launch", "partial"):
            if proof != {"reserve"}:
                raise ValueError("conflicting or late launch")
            proof.add(event)
            continue
        if event == "never_started":
            if proof != {"reserve", "fence"}:
                raise ValueError("cannot certify absence of children")
            proof.add(event)
            continue
        if event == "record" and "never_started" in proof:
            proof.add(event)
            continue
        requires = {
            "dispatch": {"launch"},
            "fence": {"reserve"},
            "uncreated": {"partial", "fence"},
            "exit": {"partial" if "partial" in proof else "launch"},
            "reap": {"exit"},
            "empty": {"fence", "exit"},
            "record": {"fence", "exit", "reap", "empty"},
            "credit": {"record"},
        }
        if "partial" in proof:
            requires["record"].add("uncreated")
        if event not in requires or not requires[event] <= proof:
            raise ValueError(f"unsubstantiated {event}")
        if event == "dispatch" and ("fence" in proof or "exit" in proof):
            raise ValueError("dispatch after closure")
        proof.add(event)
        if event == "credit":
            current = None
    return current


def cycle(epoch):
    return [
        (epoch, e)
        for e in [
            "reserve",
            "launch",
            "dispatch",
            "fence",
            "exit",
            "reap",
            "empty",
            "record",
            "credit",
        ]
    ]


class Evidence(unittest.TestCase):
    def test_incomplete_launch(self):
        abort = ["reserve", "fence", "never_started", "record", "credit"]
        partial = [
            "reserve",
            "partial",
            "fence",
            "uncreated",
            "exit",
            "reap",
            "empty",
            "record",
            "credit",
        ]
        for case in (abort, partial):
            trace = [(1, event) for event in case]
            self.assertIsNone(check_trace(trace + cycle(2)))
            self.check_crash_boundaries(trace)
            for i in range(len(trace) - 1):
                with (
                    self.subTest(case=case, missing=case[i]),
                    self.assertRaises(ValueError),
                ):
                    check_trace(trace[:i] + trace[i + 1 :])
        for bad in (
            ["reserve", "never_started"],
            ["reserve", "partial", "dispatch"],
            ["reserve", "partial", "launch"],
            ["reserve", "launch", "partial"],
            ["reserve", "partial", "fence", "never_started"],
            ["reserve", "launch", "fence", "never_started"],
            ["reserve", "launch", "fence", "uncreated"],
            ["reserve", "fence", "never_started", "launch"],
        ):
            with self.subTest(case=bad), self.assertRaises(ValueError):
                check_trace([(1, event) for event in bad])

    def test_reuse_and_independent_termination_evidence(self):
        self.assertIsNone(check_trace(cycle(1) + cycle(2)))
        early_exit = cycle(1)
        early_exit[3:6] = [(1, "exit"), (1, "reap"), (1, "fence")]
        self.assertIsNone(check_trace(early_exit))
        for missing in ("exit", "reap", "empty", "fence", "record"):
            with self.subTest(missing=missing), self.assertRaises(ValueError):
                check_trace([e for e in cycle(1) if e[1] != missing])

    def test_bad_order_and_stale_evidence(self):
        c = cycle(1)
        for bad in (
            c[:2] + [(1, "exit"), (1, "reap"), (1, "empty"), (1, "fence")] + c[7:],
            c[:1] + [(None, "restart"), (None, "reconcile")],
            c[:1] + [(1, "reconcile")],
            c[:3] + [(1, "dispatch")],
            c[:1] + [(1, "dispatch")],
            c[:2] + [(1, "exit"), (1, "dispatch")],
            c[:1] + [(1, "exit")],
            c[:2] + [(1, "reap")],
            c[:3] + [(1, "empty")] + c[3:6] + c[7:],
            c[:4] + [(1, "empty")] + c[4:6] + c[7:],
            c[:6] + [(2, "empty")] + c[7:],
            c[:6] + [(1, "removed")] + c[7:],
            c[:1] + [(1, "fence"), (1, "launch")],
            c[:2] + [(1, "fence"), (1, "dispatch")],
            c[:-1] + [(2, "reserve")],
            c + [(1, "credit")],
            c[:5] + [(1, "record"), (1, "credit")],
            c + cycle(1),
            c + cycle(2)[:6] + [(1, "empty")],
        ):
            with self.subTest(trace=bad), self.assertRaises(ValueError):
                check_trace(bad)

    def test_crash_at_each_boundary(self):
        self.check_crash_boundaries(cycle(1))

    def check_crash_boundaries(self, c):
        for i in range(len(c) + 1):
            occupied = 1 if 0 < i < len(c) else None
            before = c[:i] + [(None, "restart")]
            after = c[i:] + cycle(2)
            with self.subTest(path=c[1][1], boundary=i):
                with self.assertRaises(ValueError):
                    check_trace(before + after)
                with self.assertRaises(ValueError):
                    check_trace(before + [(2, "reconcile")])
                synced = before + [(occupied, "reconcile")]
                self.assertEqual(check_trace(synced), occupied)
                self.assertIsNone(check_trace(synced + after))
                lost = c[:i] + [(None, "custody_lost"), (occupied, "reconcile")]
                if occupied and (1, "record") not in c[:i]:
                    self.assertEqual(check_trace(lost), 1)
                    with self.assertRaises(ValueError):
                        check_trace(lost + after)
                else:
                    self.assertIsNone(check_trace(lost + after))


if __name__ == "__main__":
    unittest.main()
