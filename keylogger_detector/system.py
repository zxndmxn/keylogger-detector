"""Read-only access to the host. `root` is "/" except in tests."""

import ctypes
import os
import platform
import stat

MAX_FILE = 256 * 1024
TEMP = ("/tmp", "/var/tmp", "/dev/shm", "/run/shm")
# Hidden folders where per-user software normally lives.
USUAL_HIDDEN = {".local", ".config", ".cargo", ".npm-global", ".nvm", ".pyenv", ".rustup", ".steam"}


# The kcmp system call number, which differs between processors.
KCMP = {"x86_64": 312, "aarch64": 272, "riscv64": 272}.get(platform.machine())
KCMP_FILES = 2


class Host:
    def __init__(self, root="/", trusted_uid=0):
        self.root = os.path.abspath(root)
        self.trusted_uid = trusted_uid      # who system files must belong to

    def path(self, path):
        return path if self.root == "/" else self.root + path

    def readlink(self, path):
        target = os.readlink(self.path(path))
        if self.root != "/" and target.startswith(self.root + "/"):
            target = target[len(self.root):]
        return target

    def listdir(self, path):
        return sorted(os.listdir(self.path(path)))

    def read(self, path, limit=MAX_FILE):
        """Bytes of a regular file. Never blocks on a pipe or device."""
        # Look before opening: a link could lead to a device, and opening one has effects.
        if not stat.S_ISREG(os.stat(self.path(path)).st_mode):
            raise OSError("not a regular file")
        fd = os.open(self.path(path), os.O_RDONLY | os.O_NONBLOCK | os.O_NOCTTY)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise OSError("not a regular file")
            data = b""
            while len(data) <= limit:
                chunk = os.read(fd, 65536)
                if not chunk:
                    return data
                data += chunk
            raise OSError("file is too large")
        finally:
            os.close(fd)

    def text(self, path, limit=MAX_FILE):
        return self.read(path, limit).decode("utf-8", "replace")

    def resolve(self, path):
        """The path with every link followed."""
        real = os.path.realpath(self.path(path))
        if self.root != "/" and real.startswith(self.root + "/"):
            real = real[len(self.root):]
        return real

    def same_files(self, pid, tid):
        """True only if the kernel says this thread shares the process's open files."""
        if self.root != "/" or KCMP is None or ctypes.sizeof(ctypes.c_void_p) != 8:
            return False
        try:
            call = ctypes.CDLL(None, use_errno=True).syscall
            return call(KCMP, pid, tid, KCMP_FILES, 0, 0) == 0
        except (OSError, AttributeError):
            return False

    def device_number(self, path):
        """(major, minor) if the path leads to a character device, else None."""
        info = os.stat(self.path(path))
        if not stat.S_ISCHR(info.st_mode):
            return None
        return os.major(info.st_rdev), os.minor(info.st_rdev)

    def is_file(self, path):
        return os.path.isfile(self.path(path))

    def system_owned(self, path):
        """True if only the system can change this file or any folder above it."""
        try:
            real = os.path.realpath(self.path(path))
            if self.root != "/" and not real.startswith(self.root + "/"):
                return False
            while real not in ("/", self.root):
                info = os.stat(real)
                if info.st_uid != self.trusted_uid or info.st_mode & 0o022:
                    return False
                real = os.path.dirname(real)
            return True
        except OSError:
            return False

    def world_writable(self, path):
        try:
            return bool(os.stat(self.path(path)).st_mode & 0o002)
        except OSError:
            return False


def odd_place(path):
    """Why a path is an unusual home for a program: (points, words) or None."""
    path = os.path.normpath(path)
    for top in TEMP:
        if path == top or path.startswith(top + "/"):
            return 80, f"is in {top}, which any user can write to and is meant for temporary files"
    hidden = [part for part in path.split("/")[1:] if part.startswith(".")]
    for part in hidden:
        if part not in USUAL_HIDDEN:
            return 55, f"is under the hidden name {part}"
    if hidden:
        return 15, f"is under {hidden[0]}, a hidden folder that per-user software normally uses"
    return None


def worst_place(host, path):
    """odd_place of a path or of what it links to, whichever is stranger."""
    places = [p for p in (odd_place(path), odd_place(host.resolve(path))) if p]
    return max(places, default=None)
