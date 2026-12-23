"""Findings, what was not checked, and what this tool can never see."""

from dataclasses import asdict, dataclass, field

REVIEW = 30     # this score and up counts as a finding for the exit code
HIGH = 70

CANNOT_SEE = [
    "X11 snooping: in an X11 session a program can read every key through the "
    "display server without opening any device",
    "kernel rootkits and kernel modules that hook the keyboard or hide processes",
    "browser extensions and scripts inside web pages",
    "hardware keyloggers in a cable, port, adapter or keyboard",
    "anything that was not running, or not holding a device, at the moment of the scan, "
    "or a reader that keeps moving between processes",
    "a device kept open outside the file table (io_uring, a file passed through a "
    "socket), raw USB access, eBPF programs and reading from a terminal",
    "other ways to start or to capture: shell start files, ~/.xprofile, cron.hourly "
    "and similar folders, at jobs, packaged units under /usr/lib, LD_AUDIT, debuggers "
    "attached to a program, terminal and input method plugins",
    "commands built from variables, substitutions or encoded text, and accounts that "
    "are not listed in /etc/passwd",
]


def level(score):
    return "high" if score >= HIGH else "review" if score >= REVIEW else "expected"


@dataclass
class Finding:
    check: str          # "device", "preload" or "autostart"
    score: int
    subject: str
    reason: str
    level: str = ""

    def __post_init__(self):
        self.level = level(self.score)


@dataclass
class Report:
    findings: list = field(default_factory=list)
    not_checked: list = field(default_factory=list)
    notes: list = field(default_factory=list)
    cannot_see: list = field(default_factory=lambda: list(CANNOT_SEE))

    def add(self, check, score, subject, reason):
        self.findings.append(Finding(check, score, subject, reason))

    def skip(self, check, why):
        item = {"check": check, "why": why}
        if item not in self.not_checked:
            self.not_checked.append(item)

    @property
    def complete(self):
        return not self.not_checked

    @property
    def score(self):
        return max((f.score for f in self.findings), default=0)

    @property
    def exit_code(self):
        if self.score >= REVIEW:
            return 1
        return 0 if self.complete else 2

    def as_dict(self):
        return {"score": self.score, "complete": self.complete, "exit_code": self.exit_code,
                **asdict(self)}
