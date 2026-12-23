"""One pass over /proc: who holds input devices, and who has LD_PRELOAD set.

Only the LD_PRELOAD value is taken from a process environment. Nothing else from
it is kept. Command lines are used only to find the script an interpreter runs,
and an argument is kept only if it is an existing file.
"""

import os
import re
from dataclasses import dataclass, field

from .arguments import INTERPRETER, parse

DEVICE = re.compile(r"^/dev/(input/(event|mouse|js)\d+|input/mice|uinput|hidraw\d+)$")
GONE = (FileNotFoundError, ProcessLookupError)


@dataclass
class Process:
    pid: int
    name: str = "?"
    exe: str = ""               # "" if it could not be read
    exe_verified: bool = False  # the path on disk is the file that is running
    deleted: bool = False
    script: str = ""            # for interpreters
    inline: bool = False        # interpreter whose script cannot be identified
    extra_code: bool = False    # interpreter told to load code besides the script
    script_verified: bool = False   # the process sees the same script file as we do
    sandboxed: bool = False     # sees a different filesystem: container or app sandbox
    devices: set = field(default_factory=set)
    preload: list = field(default_factory=list)

    @property
    def program(self):
        """The file that decides what this process does."""
        return self.script or self.exe


def split_preload(value):
    return [item for item in re.split(r"[:\s]+", value) if item]


def scan(host, report):
    """Processes that hold a device or have LD_PRELOAD set."""
    try:
        pids = [int(p) for p in host.listdir("/proc") if p.isdigit()]
    except OSError as error:
        report.skip("processes", f"/proc could not be read ({error.strerror or error})")
        return []
    if not pids:
        report.skip("processes", "/proc lists no processes")
    _check_hidepid(host, report)

    found, no_fds, no_env = [], 0, 0
    for pid in sorted(pids):
        base = f"/proc/{pid}"
        process = Process(pid)
        try:
            process.devices = _devices(host, base)
        except GONE:
            continue
        except OSError:
            no_fds += 1
        try:
            process.preload = _preload(host, base)
        except GONE:
            continue
        except OSError:
            no_env += 1
        if process.devices or process.preload:
            _identify(host, base, process)
            found.append(process)

    if no_fds:
        report.skip("open input devices",
                    f"{no_fds} of {len(pids)} processes belong to other users or are protected, "
                    "so their open files are unknown")
    if no_env:
        report.skip("LD_PRELOAD in running processes",
                    f"{no_env} of {len(pids)} processes would not show their environment")
    return found


def _check_hidepid(host, report):
    try:
        for line in host.text("/proc/mounts", 4 * 1024 * 1024).splitlines():
            parts = line.split()
            if len(parts) > 3 and parts[1] == "/proc" and "hidepid=" in parts[3] \
                    and not re.search(r"hidepid=(0|off)\b", parts[3]) and os.geteuid() != 0:
                report.skip("processes", "/proc is mounted with hidepid, so other users' processes are hidden")
    except OSError:
        report.skip("processes", "the /proc mount options could not be read")


def _devices(host, base):
    held = set()
    for fd in host.listdir(f"{base}/fd"):
        try:
            target = host.readlink(f"{base}/fd/{fd}")
        except GONE:
            continue
        if DEVICE.match(target):
            held.add(target)
    return held


def _preload(host, base):
    values = host.read(f"{base}/environ", 4 * 1024 * 1024).split(b"\0")
    for value in values:
        if value.startswith(b"LD_PRELOAD="):
            return split_preload(value[11:].decode("utf-8", "replace"))
    return []


def _identify(host, base, process):
    try:
        process.name = host.text(f"{base}/comm").strip() or "?"
    except OSError:
        pass
    try:
        theirs, ours = os.stat(host.path(f"{base}/root")), os.stat(host.path("/"))
        process.sandboxed = (theirs.st_dev, theirs.st_ino) != (ours.st_dev, ours.st_ino)
    except OSError:
        pass
    try:
        exe = host.readlink(f"{base}/exe")
    except OSError:
        return
    if exe.endswith(" (deleted)"):
        exe, process.deleted = exe[:-10], True
    process.exe = exe
    try:
        # A process in its own mount namespace can show any path it likes.
        running, on_disk = os.stat(host.path(f"{base}/exe")), os.stat(host.path(exe))
        process.exe_verified = (running.st_dev, running.st_ino) == (on_disk.st_dev, on_disk.st_ino)
    except OSError:
        pass
    if INTERPRETER.match(os.path.basename(exe)):
        _find_script(host, base, process)


def _find_script(host, base, process):
    try:
        args = host.read(f"{base}/cmdline", 4 * 1024 * 1024).split(b"\0")[1:]
    except OSError:
        process.inline = True
        return
    if args and not args[-1]:
        args.pop()
    run = parse(os.path.basename(process.exe), [a.decode("utf-8", "replace") for a in args])
    process.extra_code = run.extra
    script = run.script
    if script and not script.startswith("/"):
        try:
            script = os.path.join(host.readlink(f"{base}/cwd"), script)
        except OSError:
            script = ""
    if script:
        script = os.path.normpath(script)
    # Never keep an argument that is not a file: it may be a secret.
    if not script or not (host.is_file(f"{base}/root{script}") or host.is_file(script)):
        process.inline = True
        return
    process.script = script
    try:
        theirs, ours = os.stat(host.path(f"{base}/root{script}")), os.stat(host.path(script))
        process.script_verified = (theirs.st_dev, theirs.st_ino) == (ours.st_dev, ours.st_ino)
    except OSError:
        pass
