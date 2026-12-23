"""Run every check and put the results in one report."""

import os

from . import autostart, devices, preload, processes
from .report import Report
from .system import Host


def accounts(host, report):
    """Root and the people with a login shell."""
    found = []
    try:
        for line in host.text("/etc/passwd", 4 * 1024 * 1024).splitlines():
            parts = line.split(":")
            if len(parts) < 7 or not parts[2].isdigit():
                continue
            uid = int(parts[2])
            if (uid == 0 or 1000 <= uid < 65534) and not parts[6].endswith(("nologin", "false")):
                found.append(autostart.User(parts[0], uid, parts[5]))
    except OSError:
        report.skip("autostart", "/etc/passwd could not be read, so no home folders were checked")
    return found


def scan(host=None, uid=None, session=None, crontab=autostart.own_crontab):
    host = host or Host()
    uid = os.geteuid() if uid is None else uid
    session = os.environ.get("XDG_SESSION_TYPE", "") if session is None else session
    report = Report()

    found = processes.scan(host, report)
    devices.check(host, found, report)
    preload.check(host, found, report)

    everyone = accounts(host, report)
    mine = everyone if uid == 0 else [u for u in everyone if u.uid == uid]
    if everyone and not mine:
        report.skip("autostart", "your account was not found in /etc/passwd")
    others = [u for u in everyone if u not in mine]
    autostart.check(host, mine, others, report, uid == 0, crontab)

    if session == "x11":
        report.notes.append("this is an X11 session: any program in it can read your keys "
                            "without showing up here")
    report.findings.sort(key=lambda f: (-f.score, f.check, f.subject))
    return report
