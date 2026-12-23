"""Autostart entries that run something from an odd place.

Looks only in the standard autostart, systemd and cron locations. Command lines
are never printed: only a path that is an existing file.
"""

import os
import re
import shlex
import stat
import subprocess
from dataclasses import dataclass

from .arguments import INTERPRETER, parse
from .preload import score as preload_score
from .processes import split_preload
from .system import odd_place

OPERATORS = set("();<>|&")
# Commands that run another command:
# name -> (arguments of their own before it, options whose value is the next argument).
WRAPPERS = {
    "env": (0, {"-u", "--unset", "-C", "--chdir"}),
    "sudo": (0, {"-u", "-g", "-h", "-p", "-C", "-T", "-r", "-t", "-U", "-D",
                 "--user", "--group", "--chdir"}),
    "nice": (0, {"-n", "--adjustment"}),
    "ionice": (0, {"-c", "-n", "-p", "--class", "--classdata"}),
    "timeout": (1, {"-s", "-k", "--signal", "--kill-after"}),
    "flock": (1, {"-w", "-E", "--timeout", "--conflict-exit-code"}),
    "stdbuf": (0, {"-i", "-o", "-e"}), "exec": (0, {"-a"}), "chrt": (1, set()),
    **{name: (0, set()) for name in ("nohup", "setsid", "then", "do", "else", "if", "!")},
}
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
        skip, options, index = 0, set(), 0
        while index < len(words):
            word = words[index]
            index += 1
            name = os.path.basename(word)
            if word.startswith("LD_PRELOAD="):
                libraries += split_preload(word[11:])
            elif word in options:
                index += 1
            elif ASSIGNMENT.match(word) or word.startswith("-"):
                continue
            elif skip:
                skip -= 1
            elif word.isdigit():
                continue
            elif name in WRAPPERS:
                skip, options = WRAPPERS[name]
            else:
                paths.append(word)
                if INTERPRETER.match(name):
                    inner_paths, inner_libraries = _interpreter(name, words[index:], depth)
                    paths += inner_paths
                    libraries += inner_libraries
                break
    return paths, libraries


def _interpreter(name, args, depth):
    """Files an interpreter is told to run or load, and preloads in a shell's -c string."""
    run = parse(name, args)
    paths, libraries = list(run.loads), []
    if run.script:
        paths.append(run.script)
    if run.command and depth < 3:
        inner, libraries = commands(run.command, depth + 1)
        paths += inner
    if not run.sure:    # cannot tell which is the script, so look at every argument
        paths += args
    return paths, libraries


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
        if len(parts) > fields:     # what follows an unescaped % is input, not a command
            lines.append(re.split(r"(?<!\\)%", parts[fields])[0])
    return lines, libraries


def _inspect(host, report, source, lines, libraries, home):
    """Add findings for one entry."""
    seen, gone = {}, {}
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
            try:
                mode = os.stat(host.path(path)).st_mode
            except (FileNotFoundError, NotADirectoryError):
                if place:       # it may not be a path at all, so it is not printed
                    gone[place[0]] = "a temporary folder" if place[0] >= 80 else "a hidden folder"
                continue
            except OSError:
                report.skip("autostart", f"something {source} names could not be examined")
                continue
            if stat.S_ISREG(mode):
                if mode & 0o002:
                    seen[path] = 70, "can be rewritten by any user"
                elif place:
                    seen[path] = place
    for path, (points, why) in sorted(seen.items()):
        report.add("autostart", points, f"{source} runs {path}", f"The target {why}.")
    for points, where in sorted(gone.items()):
        report.add("autostart", points, f"{source} names a missing file in {where}",
                   "Nothing is there now. The name is not shown, because it could be part of a "
                   "command: read the entry yourself.")
    for library in sorted(set(libraries)):
        points, reason = preload_score(host, library)
        if library.startswith("/") and host.is_file(library):
            report.add("preload", points, f"{source} sets LD_PRELOAD {library}", reason)
        else:           # the entry is a command line, so the value could be anything
            report.add("preload", max(points, 30), f"{source} sets LD_PRELOAD to something "
                       "that is not a file here", "A missing file or a bare name. It is not shown: "
                       "read the entry yourself.")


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


def check(host, users, uid, report, crontab=own_crontab):
    """Every place an entry can be. Whatever cannot be read goes in the report."""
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

    homes, closed = set(), 0
    for user in users:
        if user.home in homes:
            continue
        homes.add(user.home)
        if user.uid != uid and _closed(host, user.home):
            closed += 1
            continue
        for path in _entries(host, report, f"{user.home}/.config/autostart"):
            if path.endswith(".desktop") and (text := _read(host, report, path)) is not None:
                _inspect(host, report, path, desktop_commands(text), [], user.home)
        _units(host, report, f"{user.home}/.config/systemd/user", user.home)
    if closed:
        report.skip("autostart", f"autostart folders of {closed} other account(s) need root")
    _crontabs(host, users, uid, report, crontab)


def _closed(host, home):
    """True if we are not allowed to look for autostart folders in this home."""
    for folder in (".config/autostart", ".config/systemd/user"):
        try:
            host.listdir(f"{home}/{folder}")
        except PermissionError:
            return True
        except OSError:
            pass
    return False


def _crontabs(host, users, uid, report, crontab):
    """Root reads every file in the spool. Others can only read their own."""
    spool = "/var/spool/cron/crontabs"
    homes = {user.name: user.home for user in users}
    if uid == 0:
        for path in _entries(host, report, spool):
            text = _read(host, report, path)
            if text:
                _inspect(host, report, path, *cron_commands(text, has_user=False),
                         homes.get(os.path.basename(path)))
        return
    mine = next((user for user in users if user.uid == uid), None)
    text = crontab()
    if text is None:
        report.skip("autostart", "your own crontab could not be read")
    elif text and mine:
        _inspect(host, report, f"crontab of {mine.name}",
                 *cron_commands(text, has_user=False), mine.home)
    try:
        others = [name for name in host.listdir(spool) if not mine or name != mine.name]
    except FileNotFoundError:
        return
    except OSError:
        others = True
    if others:
        report.skip("autostart", f"other accounts' crontabs in {spool} need root")
