import pathlib
import unittest

from detector import Detector, parse_line

SAMPLE = pathlib.Path(__file__).parent.parent / "samples" / "auth.log"


def run(lines):
    det, out = Detector(), []
    for line in lines:
        ev = parse_line(line, year=2026)
        if ev:
            out += det.process(ev)
    return [(a.rule, a.ip) for a in out]


class DetectorTests(unittest.TestCase):
    def test_sample_log(self):
        self.assertEqual(run(SAMPLE.read_text().splitlines()), [
            ("brute_force", "192.0.2.10"),
            ("success_after_bruteforce", "192.0.2.10"),
            ("multi_user_guessing", "198.51.100.7"),
        ])

    def test_old_timestamp_format(self):
        ev = parse_line("Dec 28 11:15:01 lab sshd[9]: Failed password for root from 192.0.2.1 port 22 ssh2", 2026)
        self.assertEqual((ev.user, ev.ip), ("root", "192.0.2.1"))

    def test_username_cannot_spoof_ip(self):
        ev = parse_line(
            "2026-12-28T10:00:00+01:00 lab sshd[1]: Failed password for invalid user "
            "x from 8.8.8.8 port 1 ssh2 from 192.0.2.66 port 4000 ssh2")
        self.assertEqual(ev.ip, "192.0.2.66")

    def test_slow_failures_ignored(self):
        lines = [f"2026-12-28T1{h}:00:00+01:00 lab sshd[1]: Failed password for a from 192.0.2.2 port 1 ssh2"
                 for h in range(8)]
        self.assertEqual(run(lines), [])

    def test_distributed_spray_across_ips(self):
        # 5 different source IPs, 2 failures each, for the same username: each IP
        # stays under the per-IP threshold, but the username is still being hammered.
        lines = [
            f"2026-12-28T10:00:{i:02d}+01:00 lab sshd[1]: Failed password for admin "
            f"from 198.51.100.{i} port 1 ssh2"
            for i in range(1, 6)
        ]
        self.assertEqual(run(lines), [("distributed_bruteforce", "admin")])

    def test_distributed_spray_stays_quiet_below_threshold(self):
        lines = [
            f"2026-12-28T10:00:{i:02d}+01:00 lab sshd[1]: Failed password for admin "
            f"from 198.51.100.{i} port 1 ssh2"
            for i in range(1, 5)  # only 4 distinct IPs
        ]
        self.assertEqual(run(lines), [])


if __name__ == "__main__":
    unittest.main()
