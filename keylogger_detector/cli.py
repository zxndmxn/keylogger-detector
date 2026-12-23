"""Command line. Exit codes: 0 nothing found, 1 findings, 2 error or incomplete scan."""

import argparse
import json
import os
import shutil
import sys
import textwrap

from . import __version__
from .report import REVIEW
from .scan import scan

ACCENT = "\x1b[38;5;196m"
GOOD = "\x1b[38;5;84m"
POINTS = "\x1b[38;5;222m"
DIM = "\x1b[38;5;245m"
BOLD = "\x1b[1m"
RESET = "\x1b[0m"


def clean(text, limit=600):
    """Make untrusted text safe to print: no control, format or bidi characters."""
    text = "".join(c if c.isprintable() else "?" for c in str(text))
    if len(text) <= limit:
        return text
    return text[:limit // 2] + "…" + text[-(limit // 2 - 1):]     # keep the file name too


def use_color(stream, no_color):
    if no_color or os.environ.get("NO_COLOR") or os.environ.get("TERM") == "dumb":
        return False
    return stream.isatty()


def wrap(text, width, first="", rest="  "):
    """Lines of first + text, continuation lines indented. No width: one line."""
    if not width:
        return [first + text]
    room = max(width - len(rest), 20) + len(rest)
    return textwrap.wrap(text, room, initial_indent=first, subsequent_indent=rest,
                         break_on_hyphens=False) or [first]


def verdict(report):
    """(words, colour). Never calls a partial scan clean."""
    count = sum(f.score >= REVIEW for f in report.findings)
    if count:
        words = f"{count} finding(s) to look at, highest score {report.score}/100"
        colour = ACCENT
    else:
        words = "Nothing suspicious found"
        colour = GOOD if report.complete else POINTS
        if not report.complete:
            words += " in the part that could be checked"
    if not report.complete:
        words += ". SCAN INCOMPLETE"
    return words, colour


def render(report, color, width=None):
    def paint(code, text):
        return code + text + RESET if color else text

    def block(code, text, first="", rest="  "):
        return [paint(code, line) if code else line for line in wrap(clean(text), width, first, rest)]

    words, colour = verdict(report)
    lines = [paint(ACCENT + BOLD, "keylogger-detector")]
    lines += block(colour + BOLD, words)
    for title, wanted in (("Look at these", True), ("Seen and explained", False)):
        chosen = [f for f in report.findings if (f.score >= REVIEW) is wanted]
        if not chosen:
            continue
        lines += ["", paint(ACCENT, title)]
        groups = {}     # one explanation for every subject that shares it
        for f in chosen:
            groups.setdefault((f.score, f.reason), []).append(f.subject)
        for (score, reason), subjects in groups.items():
            for number, subject in enumerate(subjects):
                lines += block(BOLD, subject, f"  {score:>3}  " if not number else " " * 7, " " * 7)
            lines += block("", reason, " " * 7, " " * 7)
    if report.not_checked:
        lines += ["", paint(ACCENT, "Not checked")]
        for item in report.not_checked:
            lines += block(POINTS, f"{item['check']}: {item['why']}", "  ", "    ")
        lines += block("", "To check the rest, run it again as root.", "  ", "    ")
    if report.notes:
        lines += ["", paint(ACCENT, "Notes")]
        for note in report.notes:
            lines += block(DIM, note, "  ", "    ")
    lines += ["", paint(ACCENT, "This tool cannot see")]
    for item in report.cannot_see:
        lines += block(DIM, item, "  - ", "    ")
    return "\n".join(lines) + "\n"


def emit(stream, text):
    """Write text, escaping what the stream's encoding cannot show."""
    if stream is None:
        raise OSError("no output stream")
    encoding = getattr(stream, "encoding", None) or "utf-8"
    stream.write(text.encode(encoding, "backslashreplace").decode(encoding))


class Parser(argparse.ArgumentParser):
    def error(self, message):
        self.print_usage(sys.stderr)
        self.exit(2, f"{self.prog}: error: {clean(message)}\n")

    def _print_message(self, message, file=None):    # argparse would hide write errors
        if message:
            emit(file or sys.stderr, message)


def build_parser():
    p = Parser(prog="keylogger-detector", allow_abbrev=False,
               description="Look for signs that something on this Linux host is reading the keyboard. "
                           "Read-only.",
               epilog="Exit codes: 0 nothing found, 1 findings (score 30 or more), "
                      "2 error or incomplete scan. A scan with findings exits 1 even if incomplete.")
    p.add_argument("--json", action="store_true", help="print JSON")
    p.add_argument("--no-color", action="store_true", help="never colour the output")
    p.add_argument("--version", action="version", version=f"keylogger-detector {__version__}")
    return p


def run(argv, **options):
    """options reach scan() and are for tests; nothing on argv can set them."""
    args = build_parser().parse_args(argv)
    try:
        report = scan(**options)
    except Exception as error:      # a traceback would exit 1, which means "findings"
        message = f"internal error: {type(error).__name__}"
        if args.json:
            emit(sys.stdout, json.dumps({"error": message}) + "\n")
        else:
            emit(sys.stderr, f"error: {message}\n")
        return 2
    if args.json:
        emit(sys.stdout, json.dumps(report.as_dict(), indent=2) + "\n")
    else:
        width = shutil.get_terminal_size().columns if sys.stdout.isatty() else None
        emit(sys.stdout, render(report, use_color(sys.stdout, args.no_color), width))
    return report.exit_code


def main():
    """Any failure, including one while writing the result, exits 2."""
    try:
        try:
            code = run(sys.argv[1:])
        except SystemExit as stop:          # argparse: --help, --version, bad usage
            code = stop.code
        if sys.stdout is None:
            raise OSError("standard output is closed")
        sys.stdout.flush()
    except BaseException as error:
        code = 2
        try:
            if sys.stderr is not None:
                sys.stderr.write(f"error: could not finish ({type(error).__name__})\n")
                sys.stderr.flush()
        except Exception:
            pass
        os._exit(code)          # a normal exit would retry the failed write and complain
    sys.exit(code)
