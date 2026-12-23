"""One pass over /proc: who holds input devices, and who has LD_PRELOAD set.

Only the LD_PRELOAD value is taken from a process environment. Nothing else from
it is kept in the report, apart from the names of variables that load code. Command lines are used only to find the script an interpreter runs,
and an argument is kept only if it is an existing file.
"""

import os
import re
from dataclasses import dataclass, field

from .arguments import INTERPRETER, parse

NAMES = r"(?:event|mouse|js)\d+|mice|uinput|hidraw\d+|usbmon\d+|serio_raw\d+"
DEVICE = re.compile(r"^/dev/(input/((event|mouse|js)\d+|mice)|uinput|hidraw\d+|usbmon\d+|serio_raw\d+)$")
DEVICE_NAME = re.compile(f"^({NAMES})$")
GONE = (FileNotFoundError, ProcessLookupError)
# Variables that make a program load code from somewhere else.
SEARCH_PATHS = ("LD_LIBRARY_PATH", "LD_AUDIT", "PYTHONPATH", "PYTHONHOME", "PERL5LIB",
                "RUBYLIB", "NODE_PATH")
CODE_OPTIONS = ("BASH_ENV", "PERL5OPT", "RUBYOPT", "NODE_OPTIONS")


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
    renamed: bool = False       # opened a device file under an unusual path
    loads_env: dict = field(default_factory=dict)   # variables that load code; never printed whole
    preload: list = field(default_factory=list)

    @property
    def program(self):
        """The file that decides what this process does."""
        return self.script or self.exe


def split_preload(value):
    return [item for item in re.split(r"[:\s]+", value) if item]


def pids_of(host):
    return [int(p) for p in host.listdir("/proc") if p.isdigit()]


def scan(host, report):
    """Processes that hold a device or have LD_PRELOAD set."""
    try:
        pids = pids_of(host)
    except OSError as error:
        report.skip("processes", f"/proc could not be read ({error.strerror or error})")
        return []
    _check_hidepid(host, report)
    _check_namespace(host, report)

    found, counts = [], {"looked": 0, "fds": 0, "env": 0, "unknown": 0}
    for pid in sorted(pids):
        _look(host, pid, found, counts)
    # Catch processes that started while the others were being read.
    try:
        for pid in sorted(set(pids_of(host)) - set(pids)):
            _look(host, pid, found, counts)
    except OSError:
        report.skip("processes", "/proc could not be listed a second time")

    total = counts["looked"]
    if not total:
        report.skip("processes", "/proc lists no processes")
    if counts["fds"]:
        report.skip("open input devices",
                    f"{counts['fds']} of {total} processes belong to other users or are protected, "
                    "so their open files are unknown")
    if counts["env"]:
        report.skip("LD_PRELOAD in running processes",
                    f"{counts['env']} of {total} processes would not show their environment")
    if counts["unknown"]:
        report.skip("open input devices", f"{counts['unknown']} open file(s) could not be identified")
    return found


def _look(host, pid, found, counts):
    """Add the process to `found` if it matters. One that has exited is not counted."""
    base = f"/proc/{pid}"
    process = Process(pid)
    try:
        threads = [f"{base}/task/{t}" for t in host.listdir(f"{base}/task") if t != str(pid)]
    except OSError:
        threads = []

    # A thread can have its own file table, and outlive the main thread.
    readable, denied = False, False
    for where in [base, *threads]:
        if readable and host.same_files(pid, int(where.rsplit("/", 1)[1])):
            continue                    # the table already read, so nothing new in it
        try:
            _devices(host, where, process, counts)
            readable = True
        except GONE:
            pass
        except OSError:
            denied = True
    if not readable and not denied:
        return
    counts["looked"] += 1
    counts["fds"] += denied

    main = base
    for where in [base, *threads]:      # a finished main thread no longer says what it was
        try:
            host.readlink(f"{where}/exe")
            main = where
            break
        except OSError:
            pass
    try:
        _environment(host, main, process)
    except GONE:
        pass
    except OSError:
        counts["env"] += 1
    if process.devices or process.preload:
        _identify(host, main, process)
        found.append(process)


def _check_namespace(host, report):
    """Inside a container, /proc shows only the container."""
    try:
        first = host.text("/proc/2/comm").strip()
    except OSError:
        first = ""
    if first != "kthreadd":
        report.skip("processes", "this looks like a container or separate process namespace, "
                                 "so processes outside it are not visible")


def _check_hidepid(host, report):
    try:
        for line in host.text("/proc/mounts", 4 * 1024 * 1024).splitlines():
            parts = line.split()
            if len(parts) > 3 and parts[1] == "/proc" and "hidepid=" in parts[3] \
                    and not re.search(r"hidepid=(0|off)\b", parts[3]) and os.geteuid() != 0:
                report.skip("processes", "/proc is mounted with hidepid, so other users' processes are hidden")
    except OSError:
        report.skip("processes", "the /proc mount options could not be read")


def _devices(host, base, process, counts):
    for fd in host.listdir(f"{base}/fd"):
        link = f"{base}/fd/{fd}"
        try:
            target = host.readlink(link)    # refused: the whole process counts as protected
        except GONE:
            continue
        path = target.removesuffix(" (deleted)")
        if DEVICE.match(path):
            process.devices.add(path)
        elif target.startswith("/"):
            try:
                _by_number(host, link, process)
            except GONE:
                pass
            except OSError:
                if not _on_nodev(host, target):
                    counts["unknown"] += 1


def _by_number(host, link, process):
    """An input device file can be made under any name; its number gives it away."""
    number = host.device_number(link)
    if not number:
        return
    try:
        name = os.path.basename(host.readlink(f"/sys/dev/char/{number[0]}:{number[1]}"))
    except GONE:
        if number[0] != 13:     # 13 is the input subsystem
            return
        name = f"event{max(number[1] - 64, 0)}"
    if DEVICE_NAME.match(name):
        folder = "/dev/input" if name.startswith(("event", "mouse", "mice", "js")) else "/dev"
        process.devices.add(f"{folder}/{name}")
        process.renamed = True


def _on_nodev(host, path):
    """Device files cannot be opened from a nodev mount, so nothing is hidden there."""
    try:
        for line in host.text("/proc/mounts", 4 * 1024 * 1024).splitlines():
            parts = line.split()
            if len(parts) > 3 and parts[2].startswith("fuse") and "nodev" in parts[3].split(",") \
                    and path.startswith(parts[1] + "/"):
                return True
    except OSError:
        pass
    return False


def _environment(host, base, process):
    for value in host.read(f"{base}/environ", 4 * 1024 * 1024).split(b"\0"):
        name, _, text = value.decode("utf-8", "replace").partition("=")
        if name == "LD_PRELOAD" and not process.preload:
            process.preload = split_preload(text)
        elif name in SEARCH_PATHS + CODE_OPTIONS and text:
            process.loads_env[name] = text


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
