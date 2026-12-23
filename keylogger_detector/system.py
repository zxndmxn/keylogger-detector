"""Read-only access to the host. `root` is "/" except in tests."""

import os
import re
import stat

MAX_FILE = 256 * 1024
TEMP = ("/tmp", "/var/tmp", "/dev/shm", "/run/shm")
# Hidden folders where per-user software normally lives.
USUAL_HIDDEN = {".local", ".config", ".cargo", ".npm-global", ".nvm", ".pyenv", ".rustup", ".steam"}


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
        fd = os.open(self.path(path), os.O_RDONLY | os.O_NONBLOCK)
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


INTERPRETER = re.compile(r"^(python[\d.]*|perl[\d.]*|ruby[\d.]*|node|nodejs|bash|sh|dash|zsh)$")
