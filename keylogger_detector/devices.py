"""Score the processes that hold input devices."""

import os

from .processes import CODE_OPTIONS
from .system import odd_place, worst_place

# Program file name: what it normally does with input devices.
EXPECTED = {
    "Xorg": "the X display server, which reads all input for the desktop",
    "Xwayland": "the X compatibility server of a Wayland desktop",
    "gnome-shell": "the GNOME desktop", "cinnamon": "the Cinnamon desktop",
    "kwin_wayland": "the KDE desktop", "sway": "the Sway desktop",
    "Hyprland": "the Hyprland desktop", "weston": "the Weston display server",
    "systemd": "the service manager, which holds devices for sessions",
    "systemd-logind": "the login manager, which watches power keys and hands devices to the desktop",
    "systemd-udevd": "the device manager",
    "upowerd": "the power service, which watches lid and power keys",
    "acpid": "the power button service", "thermald": "the temperature service",
    "csd-media-keys": "Cinnamon's media key handler",
    "touchegg": "a touchpad gesture tool", "solaar": "a Logitech device manager",
}
# These read or rewrite every key by design.
REMAPPERS = {"keyd", "kmonad", "kanata", "xremap", "evremap", "udevmon", "intercept",
             "input-remapper-service", "input-remapper-reader-service", "ydotoold", "makima"}

KEY_A = 30


def describe(host, device):
    """(label, kind) from sysfs. kind is keyboard, other, inject or unknown."""
    name = os.path.basename(device)
    if device == "/dev/uinput":
        return "uinput", "inject"
    if device == "/dev/input/mice" or name.startswith(("mouse", "js")):
        return name, "other"
    if name.startswith(("usbmon", "serio_raw")):
        return name, "unknown"
    hidraw = name.startswith("hidraw")
    base = f"/sys/class/{'hidraw' if hidraw else 'input'}/{name}/device"
    try:
        if hidraw:
            for line in host.text(f"{base}/uevent").splitlines():
                if line.startswith("HID_NAME="):
                    return f"{name} ({line[9:]})", "unknown"
            return name, "unknown"
        label = host.text(f"{base}/name").strip()
        words = host.text(f"{base}/capabilities/key").split()
        low = int(words[-1], 16) if words else 0
        return f"{name} ({label})", "keyboard" if low >> KEY_A & 1 else "other"
    except (OSError, ValueError):
        return name, "unknown"


def score(host, process):
    """(score, reason) for one process holding devices."""
    described = sorted(describe(host, d) for d in process.devices)
    kinds = {kind for _, kind in described}
    reads = bool(kinds - {"inject"})
    holds = "holds " + ", ".join(label for label, _ in described)

    if "keyboard" in kinds:
        risk = "It can read every key typed on that keyboard."
    elif "unknown" in kinds:
        risk = "A raw or unidentified input device, which may carry keystrokes."
    elif reads:
        risk = "No keyboard among these, so it is not reading typing through them."
    else:
        risk = "uinput lets a program type and click as you; it does not read keys."

    if process.renamed:
        risk += " It opened a device file under another path."
    if not process.exe:
        return 60, f"{holds}. {risk} The program file could not be read."
    # Judge the file that really runs: a link can carry any name.
    program = host.resolve(process.program)
    name = os.path.basename(program)
    if process.deleted:
        return 90, f"{holds}. {risk} Its program file has been deleted or replaced on disk " \
                   "(an update does this too: restart it and scan again)."
    trusted = process.exe_verified and not process.inline and not process.extra_code \
        and not process.renamed and (not process.script or process.script_verified) \
        and host.system_owned(program) and host.system_owned(process.exe)
    borrowed = _borrowed_code(host, process) if trusted and name in EXPECTED.keys() | REMAPPERS else ""
    if trusted and not borrowed and name in EXPECTED:
        return 5, f"{holds}. Expected: {EXPECTED[name]}."
    if trusted and not borrowed and name in REMAPPERS:
        return 15, f"{holds}. Expected if you installed it: {name} is an input remapper, " \
                   "which reads or rewrites keys by design."

    place = worst_place(host, process.program)
    if process.inline:
        points, why = 60, f"It is {os.path.basename(process.exe)} running a module, inline code " \
                          "or options this tool does not know, so no script file can be checked."
    elif place and place[0] >= 50:
        points, why = 90, f"{process.program} {place[1]}."
    elif process.extra_code:
        points, why = 60, f"{program} is run with an option or startup files that load other code."
    elif borrowed:
        points, why = 60, f"{program} is a known reader, but {borrowed}."
    elif trusted:
        points, why = 40, f"{program} is a system file, but not a known input reader."
    else:
        points, why = 60, f"{program} is not a protected system file, so it could have been " \
                          "added or changed without admin rights."
    if not reads:
        points -= 20 if points < 90 else 30
    elif kinds <= {"other", "inject"}:
        points -= 30
    return points, f"{holds}. {risk} {why}"


def _borrowed_code(host, process):
    """Why a known reader may be running someone else's code, or ""."""
    for variable, value in sorted(process.loads_env.items()):
        if variable in CODE_OPTIONS:
            return f"{variable} is set, which loads other code"
        folders = [item for item in value.split(":") if item]
        if any(not item.startswith("/") or os.path.exists(host.path(item))
               and not host.system_owned(item) for item in folders):
            return f"{variable} points where code can be added without admin rights"
    if process.sandboxed:
        return ""
    try:
        maps = host.text(f"/proc/{process.pid}/maps", 8 * 1024 * 1024)
    except (FileNotFoundError, ProcessLookupError):
        return ""
    except OSError:
        return "the code it has loaded could not be read"
    for line in maps.splitlines():
        parts = line.split(None, 5)
        if len(parts) < 6 or "x" not in parts[1] or not parts[5].startswith("/"):
            continue
        path = parts[5].removesuffix(" (deleted)")
        if path.startswith(("/dev/zero", "/memfd:", "/SYSV", "/[")):
            continue
        place = odd_place(path)
        if place and place[0] >= 50 or os.path.isfile(host.path(path)) and not host.system_owned(path):
            return f"it has loaded code from {path}"
    return ""


def check(host, processes, report):
    groups = {}
    for process in processes:
        if not process.devices:
            continue
        points, reason = score(host, process)
        what = process.program or "program unknown"
        groups.setdefault((points, process.name, what, reason), []).append(process.pid)
    for (points, name, what, reason), pids in groups.items():
        ids = ", ".join(map(str, pids))
        report.add("device", points, f"{name} (pid {ids}) {what}", reason)
