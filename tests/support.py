"""A fake host in a temporary folder. Every file here is inert text."""

import io
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from keylogger_detector import cli
from keylogger_detector.system import Host

ME = 1000
# Not under /tmp: the odd-place rule reads fake paths, but the tree itself
# must be reachable by realpath without surprises.
BASE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "build")


class FakeHost(unittest.TestCase):
    def setUp(self):
        os.makedirs(BASE, exist_ok=True)
        old = os.umask(0o022)
        self.addCleanup(os.umask, old)
        self.root = tempfile.mkdtemp(dir=BASE)
        self.addCleanup(self._remove, self.root)
        self.host = Host(self.root, trusted_uid=os.getuid())
        # The folders above the fake root are not part of the fake system.
        self.host.system_owned = self._system_owned
        self.unprotected = set()
        self.write("/proc/mounts", "proc /proc proc rw 0 0\n")
        self.write("/etc/passwd", "root:x:0:0::/root:/usr/sbin/nologin\n"
                                  f"sam:x:{ME}:{ME}::/home/sam:/bin/bash\n")
        os.makedirs(self.root + "/root")
        self.write("/proc/2/comm", "kthreadd\n")    # the real host's process list

    def _system_owned(self, path):
        real = os.path.realpath(self.root + path)      # follows links, as the real check does
        inside = real[len(self.root):]
        return real.startswith(self.root + "/") and os.path.exists(real) \
            and not inside.startswith(("/home/", "/tmp/")) and inside not in self.unprotected

    def _remove(self, root):
        for folder, names, _ in os.walk(root):
            for name in names:
                path = os.path.join(folder, name)
                if not os.path.islink(path):
                    os.chmod(path, 0o755)
        shutil.rmtree(root)

    def write(self, path, text="", mode=None):
        full = self.root + path
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w") as handle:
            handle.write(text)
        if mode is not None:
            os.chmod(full, mode)

    def link(self, path, target):
        os.makedirs(os.path.dirname(self.root + path), exist_ok=True)
        os.symlink(target, self.root + path)

    def process(self, pid, exe, devices=(), env=(), args=(), name=None, make_exe=True, root=""):
        base = f"/proc/{pid}"
        if make_exe and not os.path.exists(self.root + exe):
            self.write(exe, "inert")
        self.link(f"{base}/exe", self.root + exe)
        self.link(f"{base}/root", self.root + root)
        self.link(f"{base}/cwd", self.root + "/home/sam")
        os.makedirs(self.root + base + "/fd")
        for number, device in enumerate(devices, 3):
            self.link(f"{base}/fd/{number}", device)
        self.write(f"{base}/comm", (name or os.path.basename(exe)) + "\n")
        self.write(f"{base}/environ", "".join(f"{item}\0" for item in env))
        self.write(f"{base}/cmdline", "".join(f"{item}\0" for item in (exe, *args)))

    def keyboard(self, number=0, name="Example Keyboard", keys="fffffffe"):
        base = f"/sys/class/input/event{number}/device"
        self.write(f"{base}/name", name + "\n")
        self.write(f"{base}/capabilities/key", keys + "\n")
        return f"/dev/input/event{number}"

    def options(self, **extra):
        return {"host": self.host, "uid": ME, "session": "wayland", "crontab": lambda: "", **extra}

    def run_cli(self, *argv, **extra):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = cli.run(list(argv), **self.options(**extra))
        return code, out.getvalue(), err.getvalue()
