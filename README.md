# keylogger-detector

**Asks what on this Linux box is holding your keyboard, and explains every answer.**

<img src="docs/hero.svg" width="480" alt="A program in /tmp holding the keyboard open, scored 90. Made-up example.">

Read-only: it never kills, edits or records anything, never opens an input device and never reads a keystroke.

**Finding nothing does not mean there is no keylogger.** See [What it cannot see](#what-it-cannot-see).

## Try it

A made-up host. The Notes and "This tool cannot see" sections are cut:

```
$ keylogger-detector
keylogger-detector
1 finding(s) to look at, highest score 90/100. SCAN INCOMPLETE

Look at these
   90  reader (pid 20) /tmp/.cache/reader
       holds event0 (Example Keyboard). It can read every key typed on that keyboard. /tmp/.cache/reader is in /tmp, which any user can write to and is meant for temporary files.

Seen and explained
    5  Xorg (pid 10) /usr/lib/xorg/Xorg
       holds event0 (Example Keyboard). Expected: the X display server, which reads all input for the desktop.

Not checked
  open input devices: 1 of 3 processes belong to other users or are protected, so their open files are unknown
  To check the rest, run it again as root.
```

## Install

Linux, Python 3.12+, no third-party packages.

```sh
release=https://github.com/zxndmxn/keylogger-detector/releases/download/v0.1.3
curl -fsSLO "$release/keylogger-detector-0.1.3.tar.gz"
curl -fsSLO "$release/SHA256SUMS"
sha256sum -c SHA256SUMS
pipx install ./keylogger-detector-0.1.3.tar.gz
keylogger-detector --version
```

### Run from a checkout

```
git clone https://github.com/zxndmxn/keylogger-detector
cd keylogger-detector
python3 -m keylogger_detector
```

`pipx install .` adds the `keylogger-detector` command.

## Use

```
keylogger-detector [--json] [--no-color]
```

Without root, other users' processes cannot be inspected, so the scan says it is
incomplete and what it skipped. To check everything, run it from the cloned
folder as root (`-B` stops Python leaving root-owned cache files there):

```
sudo python3 -B -m keylogger_detector
```

## What it cannot see

X11 snooping, kernel rootkits, browser extensions, hardware keyloggers and anything that was not running during the scan.

<details>
<summary><b>The full list</b></summary>

- X11 snooping: in an X11 session a program can read every key through the
  display server without opening any device
- kernel rootkits and kernel modules that hook the keyboard or hide processes
- browser extensions and scripts inside web pages
- hardware keyloggers in a cable, port, adapter or keyboard
- anything that was not running, or not holding a device, at the moment of the
  scan, or a reader that keeps moving between processes
- a device kept open outside the file table (io_uring, a file passed through a
  socket), raw USB access, eBPF programs and reading from a terminal
- other ways to start or to capture: shell start files, ~/.xprofile,
  cron.hourly and similar folders, at jobs, packaged units under /usr/lib,
  LD_AUDIT, debuggers attached to a program, terminal and input method plugins
- commands built from variables, substitutions or encoded text, and accounts
  that are not listed in /etc/passwd

Also:

- It is a snapshot. A program that opens a device later is not caught.
- A known desktop program can be made to misbehave in ways that leave no
  library, variable or option behind, such as a plugin or a script it reads.
- A process can change its own name and command line. For scripts run by an
  interpreter, the script is taken from the command line.
- Container and sandbox libraries are reported, not inspected.
- Anything already running as root can hide from this tool or lie to it.

</details>

<details>
<summary><b>What is checked</b></summary>

| Check | What is looked at |
|-------|-------------------|
| Input devices | Every process and thread holding `/dev/input/*`, `/dev/uinput`, `/dev/hidraw*`, `/dev/usbmon*` or `/dev/serio_raw*`, also under another path (recognized by device number) |
| Known readers | That the file that runs is protected, and that no variable or loaded library brings in code that is not |
| Preloaded libraries | `LD_PRELOAD` of running processes, `/etc/ld.so.preload`, and preloads set by autostart entries, unit environment files and `environment.d` |
| Autostart | XDG autostart, systemd units and drop-ins in the `/etc`, `/run`, `/usr/local` and per-user folders, `/etc/crontab`, `/etc/cron.d`, `/etc/rc.local` and user crontabs, for programs or search paths in `/tmp`, `/dev/shm` and hidden folders, links that lead there, and files anyone can rewrite |

From a process environment, only `LD_PRELOAD` and the variables that load code
(`LD_LIBRARY_PATH`, `LD_AUDIT`, `PYTHONPATH`, `NODE_OPTIONS` and similar) are
looked at, and only their names are reported, apart from preloaded libraries.
Command lines are never printed, only a path that is an existing file. An
autostart entry that names a missing file in a temporary or hidden folder is
reported without the name.

For a script run by Python, a shell, Perl, Ruby or Node, the script is trusted
only if every option before it is understood. Otherwise it counts as inline
code. A link is judged by the file it leads to.

Run as root, it reads every account's autostart folders and every user crontab.
Without root, whatever cannot be read is listed under `Not checked`.

</details>

<details>
<summary><b>Scores</b></summary>

Each finding has its own score from 0 to 100. Under 30 it is listed as seen and
explained. From 30 it counts as a finding, and from 70 it is `high` in JSON.
The scores are fixed weights chosen by judgment, not probabilities.

| Holding an input device | Score with a keyboard |
|---|---:|
| Known desktop reader (X server, login manager, Solaar and so on) | 5 |
| Known input remapper (keyd, input-remapper and so on) | 15 |
| Unknown system program | 40 |
| Unknown program outside protected system files, inline code, or a known reader that loads unprotected code | 60 |
| Program in a temporary or unusual hidden folder, or deleted from disk | 90 |

A device with no keyboard, and `uinput` alone (which types but does not read),
score lower.

| Preload or autostart | Score |
|---|---:|
| Protected system library in `LD_PRELOAD` | 10 |
| Program under a usual per-user folder such as `~/.local` | 15 |
| Library inside a container or app sandbox | 20 |
| Missing library, or one named without a path | 30 to 40 |
| Unprotected library, or a target or search path in an unusual hidden folder | 50 to 55 |
| Any system library listed in `/etc/ld.so.preload` | 60 |
| Target or library in a temporary folder, or writable by anyone | 70 to 90 |

A suspicious preload inside a program that handles input is raised to at least 80.

</details>

<details>
<summary><b>Flags and exit codes</b></summary>

`--json` prints JSON. `--no-color` turns colour off, and `NO_COLOR` is honoured.
`--version` prints the version.

| Exit | Meaning |
|-----:|---------|
| 0 | nothing found, and every check ran |
| 1 | at least one finding scored 30 or more, even if the scan was incomplete |
| 2 | error, or nothing found but the scan was incomplete |

A script that needs to know whether the scan was complete should read
`"complete"` in the JSON.

</details>

<details>
<summary><b>Build and test</b></summary>

```
python3 -m unittest
```

Tests build a fake `/proc` out of inert files. The argument that points the scan
at it is a Python argument: no flag, environment variable or config file sets it.

`tools/hold_device.py` gives the scan something real to find: run with `sudo`,
it holds a keyboard device open for 60 seconds without reading it.

</details>

---

Use it only on systems you own or are authorized to test.

By [zxndmxn](https://github.com/zxndmxn) · [kamas.dev](https://kamas.dev) · [MIT](LICENSE)
