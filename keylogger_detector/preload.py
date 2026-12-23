"""Score LD_PRELOAD entries and /etc/ld.so.preload."""

import os

from .devices import EXPECTED, REMAPPERS
from .processes import split_preload
from .system import worst_place

MOST = 64       # libraries looked at per list; more than that is not a normal setup


def score(host, library, global_file=False, process=None):
    """(score, reason) for one preloaded library, as `process` would see it."""
    base = 60 if global_file else 10
    view = f"/proc/{process.pid}/root" if process and process.sandboxed else ""
    if not library.startswith("/"):
        beside = os.path.join(os.path.dirname(process.exe), library) if process and process.exe else ""
        if beside and (not view or process.exe_verified) and "/" not in library \
                and host.system_owned(beside):
            return max(base, 15), "A bare name. A protected file of that name sits beside the " \
                                  "program, which is how some browsers load their own sandbox."
        return max(base, 40), "A bare or relative name: which file loads depends on the search " \
                              "path or the current folder."
    place = worst_place(host, library)
    if place and place[0] >= 50:
        return 90, f"The library {place[1]}."
    if not os.path.exists(host.path(view + os.path.normpath(library))):
        return max(base, 30), "No file is there now."
    if view:
        return max(base, 20), "Inside a container or app sandbox, which has its own files. Its " \
                              "image decides what this library is: check that you expect to run it."
    if host.world_writable(library):
        return 80, "Any user can rewrite this library."
    if host.system_owned(library):
        if global_file:
            return 60, "A protected system file, but this list forces it into every program. " \
                       "That is rare on a desktop: check which package put it there."
        return 10, "A protected system library. Some desktop and compatibility packages do this."
    extra = " The Steam overlay uses this file name, but a name proves nothing." \
        if os.path.basename(library) == "gameoverlayrenderer.so" else ""
    return max(base, 50), "Not a protected system file, so it could be added or changed " \
                          "without admin rights." + extra


def capped(libraries, report):
    if len(libraries) > MOST:
        report.skip("preload", f"a list names more than {MOST} libraries; the rest were not looked at")
    return libraries[:MOST]


def check(host, processes, report):
    try:
        text = host.text("/etc/ld.so.preload")
    except FileNotFoundError:
        report.notes.append("/etc/ld.so.preload does not exist, which is normal")
    except OSError as error:
        report.skip("/etc/ld.so.preload", f"could not be read ({error.strerror or error})")
    else:
        if len(text.splitlines()) > MOST:
            report.skip("/etc/ld.so.preload", f"only its first {MOST} lines were looked at")
        for line in text.splitlines()[:MOST]:
            for library in capped(split_preload(line.split("#")[0]), report):
                points, reason = score(host, library, global_file=True)
                report.add("preload", points, f"/etc/ld.so.preload: {library}",
                           f"Loaded into every program on this host. {reason}")

    users = {}
    for process in processes:
        for library in capped(process.preload, report):
            points, reason = score(host, library, process=process)
            users.setdefault((library, points, reason), []).append(process)
    for (library, points, reason), loaded in sorted(users.items()):
        readers = sorted({p.name for p in loaded
                          if p.devices or os.path.basename(p.program) in EXPECTED.keys() | REMAPPERS})
        if readers and points >= 30:
            points = max(points, 80)
            reason += f" It is inside a program that handles input: {', '.join(readers)}."
        names = sorted({p.name for p in loaded})
        shown = ", ".join(names[:5]) + (f" and {len(names) - 5} more" if len(names) > 5 else "")
        report.add("preload", points, f"LD_PRELOAD {library}",
                   f"Set for {len(loaded)} process(es): {shown}. {reason}")
