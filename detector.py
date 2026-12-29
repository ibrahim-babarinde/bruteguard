#!/usr/bin/env python3
"""BruteGuard: detect SSH brute force activity in Linux auth logs."""
import argparse
import json
import os
import re
import sys
import time
import urllib.parse
import urllib.request
from collections import defaultdict, deque
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta

# Ubuntu 24.04+ writes ISO timestamps, older systems write "Dec 28 11:15:01".
# Anchoring the whole line stops a crafted username from faking an event.
LINE = re.compile(
    r"^(?P<ts>\d{4}-\d\d-\d\dT\S+|[A-Z][a-z]{2}\s+\d+ \d\d:\d\d:\d\d) \S+ "
    r"sshd(?:-session)?\[\d+\]: (?P<result>Failed|Accepted) (?:password|publickey) "
    r"for (?:invalid user )?(?P<user>.*) from (?P<ip>[0-9a-fA-F:.]+) port \d+ ssh2(?::.*)?$"
)


@dataclass
class Event:
    time: datetime
    success: bool
    user: str
    ip: str


@dataclass
class Alert:
    severity: str
    rule: str
    mitre: str
    ip: str  # the IP for per-IP rules; the targeted username for distributed_bruteforce
    time: str
    detail: str


def parse_line(line, year=None):
    m = LINE.match(line.rstrip("\n"))
    if not m:
        return None
    ts = m["ts"]
    if ts[0].isdigit():
        when = datetime.fromisoformat(ts.replace("Z", "+00:00")).replace(tzinfo=None)
    else:
        year = year or datetime.now().year
        when = datetime.strptime(f"{year} {ts}", "%Y %b %d %H:%M:%S")
    return Event(when, m["result"] == "Accepted", m["user"], m["ip"])


class Detector:
    def __init__(self, threshold=5, spray_users=4, window=300, distributed_ips=5):
        self.threshold = threshold
        self.spray_users = spray_users
        self.window = timedelta(seconds=window)
        self.distributed_ips = distributed_ips
        self.failures = defaultdict(deque)  # ip -> deque of (time, user)
        self.user_failures = defaultdict(deque)  # user -> deque of (time, ip)
        self.fired = {}  # (rule, key) -> time of last alert

    def process(self, ev):
        recent = self.failures[ev.ip]
        while recent and ev.time - recent[0][0] > self.window:
            recent.popleft()

        if ev.success:
            if len(recent) >= self.threshold:
                return self._alert(
                    "CRITICAL", "success_after_bruteforce", "T1110 / T1078", ev.ip, ev.time,
                    f"Login as '{ev.user}' succeeded after {len(recent)} failures",
                )
            return []

        recent.append((ev.time, ev.user))
        alerts = []
        if len(recent) >= self.threshold:
            alerts += self._alert(
                "HIGH", "brute_force", "T1110.001", ev.ip, ev.time,
                f"{len(recent)} failed logins within {int(self.window.total_seconds())}s",
            )
        users = {u for _, u in recent}
        if len(users) >= self.spray_users:
            # T1110.003 is spraying; logs can't show whether one password was reused.
            alerts += self._alert(
                "HIGH", "multi_user_guessing", "T1110.003", ev.ip, ev.time,
                f"{len(users)} different usernames tried",
            )
        alerts += self._check_distributed(ev)
        return alerts

    def _check_distributed(self, ev):
        # Password spraying spread across many source IPs: each IP stays under the
        # per-IP threshold, but the same username is being hit from everywhere.
        recent_user = self.user_failures[ev.user]
        recent_user.append((ev.time, ev.ip))
        while recent_user and ev.time - recent_user[0][0] > self.window:
            recent_user.popleft()

        distinct_ips = {ip for _, ip in recent_user}
        if len(distinct_ips) >= self.distributed_ips:
            return self._alert(
                "HIGH", "distributed_bruteforce", "T1110", ev.user, ev.time,
                f"{len(distinct_ips)} different source IPs targeted this username "
                f"within {int(self.window.total_seconds())}s",
            )
        return []

    def _alert(self, severity, rule, mitre, key, when, detail):
        # One alert per rule and key (IP, or username for the distributed rule) per window.
        last = self.fired.get((rule, key))
        if last is not None and when - last <= self.window:
            return []
        self.fired[(rule, key)] = when
        return [Alert(severity, rule, mitre, key, when.isoformat(), detail)]


def send_telegram(alert):
    token, chat = os.getenv("TELEGRAM_BOT_TOKEN"), os.getenv("TELEGRAM_CHAT_ID")
    if not (token and chat):
        print("Telegram not configured, skipping", file=sys.stderr)
        return
    text = f"[{alert.severity}] {alert.rule}\nIP: {alert.ip}\n{alert.detail}\n{alert.time}"
    data = urllib.parse.urlencode({"chat_id": chat, "text": text}).encode()
    try:
        urllib.request.urlopen(f"https://api.telegram.org/bot{token}/sendMessage", data, timeout=10)
    except OSError as exc:
        print(f"Telegram send failed: {exc}", file=sys.stderr)


def read_lines(path, follow):
    with open(path, errors="replace") as fh:
        if follow:
            fh.seek(0, os.SEEK_END)
        buf = ""
        while True:
            chunk = fh.readline()
            buf += chunk
            if buf.endswith("\n") or (buf and not follow):
                yield buf
                buf = ""
            elif not chunk:
                if not follow:
                    return
                # Reopen from the start if the log was rotated or truncated.
                try:
                    st = os.stat(path)
                    if st.st_ino != os.fstat(fh.fileno()).st_ino or st.st_size < fh.tell():
                        fh.close()
                        fh = open(path, errors="replace")
                        buf = ""
                except FileNotFoundError:
                    pass
                time.sleep(1)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("logfile")
    p.add_argument("--follow", action="store_true", help="watch for new lines")
    p.add_argument("--threshold", type=int, default=5)
    p.add_argument("--spray-users", type=int, default=4)
    p.add_argument("--distributed-ips", type=int, default=5,
                    help="distinct source IPs targeting one username before alerting")
    p.add_argument("--window", type=int, default=300, help="seconds")
    p.add_argument("--telegram", action="store_true")
    p.add_argument("--json", action="store_true", help="one JSON alert per line")
    args = p.parse_args()

    det = Detector(args.threshold, args.spray_users, args.window, args.distributed_ips)
    try:
        for line in read_lines(args.logfile, args.follow):
            ev = parse_line(line)
            for a in det.process(ev) if ev else []:
                if args.json:
                    print(json.dumps(asdict(a)), flush=True)
                else:
                    print(f"{a.time} [{a.severity}] {a.rule} ({a.mitre}) {a.ip}: {a.detail}", flush=True)
                if args.telegram:
                    send_telegram(a)
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
