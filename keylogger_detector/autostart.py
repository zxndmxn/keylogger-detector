"""Autostart entries that run something from an odd place.

Looks only in the standard autostart, systemd and cron locations. Command lines
are never printed, only the path that makes an entry stand out.
"""

import os
import re
import shlex
import subprocess
from dataclasses import dataclass

from .preload import score as preload_score
from .processes import split_preload
from .system import INTERPRETER, odd_place

OPERATORS = set("();<>|&")
# Commands that run another command: name -> arguments of their own before it.
WRAPPERS = {"env": 0, "nohup": 0, "setsid": 0, "exec": 0, "nice": 0, "ionice": 0,
            "stdbuf": 0, "sudo": 0, "timeout": 1, "flock": 1, "chrt": 1, "then": 0,
            "do": 0, "else": 0, "if": 0, "!": 0}
ASSIGNMENT = re.compile(r"^[A-Za-z_]\w*=")


@dataclass
class User:
    name: str
    uid: int
    home: str


def commands(line, depth=0):
    """(programs and scripts run, LD_PRELOAD libraries) named by a command line."""
    try:
        lexer = shlex.shlex(line, posix=True, punctuation_chars=True)
        lexer.whitespace_split = True
        tokens = list(lexer)
    except ValueError:
        tokens = line.split()
    segments, current, redirect = [], [], False
    for token in tokens:
        if token and set(token) <= OPERATORS:
            redirect = "<" in token or ">" in token
            if not redirect:
                segments.append(current)
                current = []
        elif redirect:
            redirect = False
        else:
            current.append(token)
    segments.append(current)

    paths, libraries = [], []
    for words in segments:
        skip, index = 0, 0
        while index < len(words):
            word = words[index]
            index += 1
            if word.startswith("LD_PRELOAD="):
                libraries += split_preload(word[11:])
            elif ASSIGNMENT.match(word) or word.startswith("-"):
                continue
            elif skip:
                skip -= 1
            elif word.isdigit():       # the value of an option such as nice -n 5
                continue
            elif os.path.basename(word) in WRAPPERS:
                skip = WRAPPERS[os.path.basename(word)]
            else:
                paths.append(word)
                if INTERPRETER.match(os.path.basename(word)):
                    inner_paths, inner_libraries = _argument(words[index:], depth)
                    paths += inner_paths
                    libraries += inner_libraries
                break
    return paths, libraries


def _argument(args, depth):
    """What an interpreter runs: its script, or the string after -c."""
    for number, arg in enumerate(args):
        if re.match(r"^-[a-z]*c$", arg):
            if number + 1 < len(args) and depth < 3:
                return commands(args[number + 1], depth + 1)
            break
        if arg in ("-m", "-e"):
            break
        if not arg.startswith("-"):
            return [arg], []
    return [], []


def desktop_commands(text):
    section, values = "", {}
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("["):
            section = line
        elif section == "[Desktop Entry]" and "=" in line and not line.startswith("#"):
            key, value = line.split("=", 1)
            values[key.strip()] = value.strip()
    if values.get("Hidden", "").lower() == "true" or "Exec" not in values:
        return []
    return [values["Exec"]]


def unit_commands(text):
    """Command lines of a unit file, plus any preload set with Environment=."""
    lines, libraries = [], []
    for line in re.sub(r"\\\n", " ", text).splitlines():
        key, _, value = line.strip().partition("=")
        key, value = key.strip(), value.strip()
        if key.startswith("Exec"):
            lines.append(value.lstrip("-@:+!|"))
        elif key == "Environment":
            try:
                pairs = shlex.split(value)
            except ValueError:
                pairs = value.split()
            for pair in pairs:
                if pair.startswith("LD_PRELOAD="):
                    libraries += split_preload(pair[11:])
    return lines, libraries


def cron_commands(text, has_user):
    lines, libraries = [], []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("LD_PRELOAD="):
            libraries += split_preload(line[11:].strip("\"'"))
        if re.match(r"^[A-Za-z_]\w*\s*=", line):
            continue
        fields = (1 if line.startswith("@") else 5) + (1 if has_user else 0)
        parts = line.split(None, fields)
        if len(parts) > fields:
            lines.append(parts[fields])
    return lines, libraries


def _inspect(host, report, source, lines, libraries, home):
    """Add findings for one entry."""
    seen = {}
    for line in lines:
        paths, found = commands(line)
        libraries = libraries + found
        for path in paths:
            if home:
                path = re.sub(r"^(~(?=/)|\$HOME|\$\{HOME\}|%h)", lambda _: home, path)
            if not path.startswith("/"):
                continue
            path = os.path.normpath(path)
            place = odd_place(path)
            if host.world_writable(path) and not os.path.isdir(host.path(path)):
                seen[path] = 70, "can be rewritten by any user"
            elif place:
                seen[path] = place
    for path, (points, why) in sorted(seen.items()):
        missing = "" if os.path.exists(host.path(path)) else " Nothing is there now."
        report.add("autostart", points, f"{source} runs {path}", f"The target {why}.{missing}")
    for library in sorted(set(libraries)):
        points, reason = preload_score(host, library)
        report.add("preload", points, f"{source} sets LD_PRELOAD {library}", reason)


def _entries(host, report, folder):
    """Files in a folder. A missing folder is fine; an unreadable one is reported."""
    try:
        return [f"{folder}/{name}" for name in host.listdir(folder)]
    except (FileNotFoundError, NotADirectoryError):
        return []
    except OSError as error:
        report.skip("autostart", f"{folder} could not be listed ({error.strerror or error})")
        return []


def _read(host, report, path):
    try:
        if os.path.realpath(host.path(path)) == "/dev/null":    # a masked unit
            return None
        return host.text(path)
    except FileNotFoundError:
        return None
    except OSError as error:
        report.skip("autostart", f"{path} could not be read ({error.strerror or error})")
        return None


def _units(host, report, folder, home):
    for path in _entries(host, report, folder):
        if path.endswith(".d"):
            files = [p for p in _entries(host, report, path) if p.endswith(".conf")]
        else:
            files = [path] if path.endswith((".service", ".timer", ".socket", ".path")) else []
        for name in files:
            text = _read(host, report, name)
            if text is not None:
                _inspect(host, report, name, *unit_commands(text), home)


def own_crontab():
    """The invoking user's crontab, or None if it cannot be read."""
    try:
        result = subprocess.run(["/usr/bin/crontab", "-l"], capture_output=True, timeout=10,
                                env={"LC_ALL": "C"})
    except (OSError, subprocess.SubprocessError):
        return None
    if result.returncode == 0:
        return result.stdout.decode("utf-8", "replace")
    return "" if b"no crontab for" in result.stderr else None


def check(host, users, others, report, is_root, crontab=own_crontab):
    """users: accounts to read. others: accounts that could not be."""
    for path in _entries(host, report, "/etc/xdg/autostart"):
        if path.endswith(".desktop") and (text := _read(host, report, path)) is not None:
            _inspect(host, report, path, desktop_commands(text), [], None)
    for folder in ("/etc/systemd/system", "/etc/systemd/user"):
        _units(host, report, folder, None)
    for path in ["/etc/crontab", "/etc/rc.local", *_entries(host, report, "/etc/cron.d")]:
        text = _read(host, report, path)
        if text is None:
            continue
        if path == "/etc/rc.local":
            lines = [line for line in text.splitlines() if not line.strip().startswith("#")]
            _inspect(host, report, path, lines, [], None)
        else:
            _inspect(host, report, path, *cron_commands(text, has_user=True), None)

    for user in users:
        for path in _entries(host, report, f"{user.home}/.config/autostart"):
            if path.endswith(".desktop") and (text := _read(host, report, path)) is not None:
                _inspect(host, report, path, desktop_commands(text), [], user.home)
        _units(host, report, f"{user.home}/.config/systemd/user", user.home)
        if is_root:
            path = f"/var/spool/cron/crontabs/{user.name}"
            text = _read(host, report, path)
        else:
            path = f"crontab of {user.name}"
            text = crontab()
            if text is None:
                report.skip("autostart", f"the {path} could not be read")
        if text:
            _inspect(host, report, path, *cron_commands(text, has_user=False), user.home)

    if others:
        report.skip("autostart", f"entries of {len(others)} other account(s) need root")
