#!/usr/bin/env python3
"""Test helper: hold one input device open for 60 seconds, then exit.

It gives the scanner something real to find. It opens the device and nothing
else: no event is ever read, stored or sent. Needs root.
"""

import glob
import os
import sys
import time

SECONDS = 60
KEY_A = 30


def first_keyboard():
    for folder in sorted(glob.glob("/sys/class/input/event*")):
        try:
            with open(f"{folder}/device/capabilities/key") as handle:
                words = handle.read().split()
        except OSError:
            continue
        if words and int(words[-1], 16) >> KEY_A & 1:
            return "/dev/input/" + os.path.basename(folder)
    return None


def main():
    device = first_keyboard()
    if not device:
        sys.exit("no keyboard found")
    try:
        held = os.open(device, os.O_RDONLY | os.O_NONBLOCK)
    except PermissionError:
        sys.exit(f"cannot open {device}: run this with sudo")
    print(f"holding {device} open as pid {os.getpid()} for {SECONDS} seconds, reading nothing. "
          "Scan now.", flush=True)
    try:
        time.sleep(SECONDS)
    except KeyboardInterrupt:
        pass
    finally:
        os.close(held)
    print("closed")


if __name__ == "__main__":
    main()
