# keylogger-detector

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

(Made-up example. The Notes and "This tool cannot see" sections are cut.)

A command-line tool that asks whether anything on a Linux host is reading the
keyboard, and gives a reason for everything it lists.

**Finding nothing does not mean there is no keylogger.** See
[what it cannot see](#what-it-cannot-see).

It is read-only. It never kills, edits or records anything, never opens an
input device and never reads a keystroke. Use it only on systems you own or are
authorized to check.

## Install

Linux, Python 3.12 or newer, no third-party packages.

```
git clone https://github.com/zxndmxn/keylogger-detector
cd keylogger-detector
python3 -m keylogger_detector
```

`pipx install .` adds the `keylogger-detector` command.

## Usage

```
keylogger-detector [--json] [--no-color]
```

Without root, other users' processes cannot be inspected, so the scan says it
is incomplete and what it skipped. To check everything, run it from the cloned
folder as root (`-B` stops Python leaving root-owned cache files there):

```
sudo python3 -B -m keylogger_detector
```

| Exit | Meaning |
|-----:|---------|
| 0 | nothing found, and every check ran |
| 1 | at least one finding scored 30 or more, even if the scan was incomplete |
| 2 | error, or nothing found but the scan was incomplete |

A script that needs to know whether the scan was complete should read
`"complete"` in the `--json` output.

## What is checked

| Check | What is looked at |
|-------|-------------------|
| Input devices | Processes holding `/dev/input/*`, `/dev/uinput` or `/dev/hidraw*` open |
| Preloaded libraries | `LD_PRELOAD` of running processes, `/etc/ld.so.preload`, and preloads set by autostart entries |
| Autostart | XDG autostart, systemd units in `/etc/systemd` and `~/.config/systemd/user`, `/etc/crontab`, `/etc/cron.d`, `/etc/rc.local` and user crontabs, for programs in `/tmp`, `/dev/shm`, hidden folders or files anyone can rewrite |

From a process environment only the `LD_PRELOAD` value is kept. Command lines
are never printed, only a path that is an existing file. An autostart entry that
names a missing file in a temporary or hidden folder is reported without the
name.

For a script run by Python, a shell, Perl, Ruby or Node, the script is trusted
only if every option before it is understood. Otherwise it counts as inline
code.

Run as root, it reads every account's autostart folders and every file in
`/var/spool/cron/crontabs`. Without root, whatever cannot be read is listed
under `Not checked`.

## Scores

Each finding has its own score from 0 to 100. Under 30 it is listed as seen and
explained. From 30 it counts as a finding, and from 70 it is `high` in JSON.
The scores are fixed weights chosen by judgment, not probabilities.

| Holding an input device | Score with a keyboard |
|---|---:|
| Known desktop reader (X server, login manager, Solaar and so on) | 5 |
| Known input remapper (keyd, input-remapper and so on) | 15 |
| Unknown system program | 40 |
| Unknown program outside protected system files, or inline code | 60 |
| Program in a temporary or unusual hidden folder, or deleted from disk | 90 |

A device with no keyboard, and `uinput` alone (which types but does not read),
score lower. A name is trusted only when the file that is running is the one on
disk and only root can change it.

| Preload or autostart | Score |
|---|---:|
| Protected system library in `LD_PRELOAD` | 10 |
| Program under a usual per-user folder such as `~/.local` | 15 |
| Library inside a container or app sandbox | 20 |
| Missing library, or one named without a path | 30 to 40 |
| Unprotected library, or autostart target in an unusual hidden folder | 50 to 55 |
| Any system library listed in `/etc/ld.so.preload` | 60 |
| Target or library in a temporary folder, or writable by anyone | 70 to 90 |

A suspicious preload inside a program that handles input is raised to at least 80.

## What it cannot see

- X11 snooping: in an X11 session a program can read every key through the
  display server without opening any device
- kernel rootkits and kernel modules that hook the keyboard or hide processes
- browser extensions and scripts inside web pages
- hardware keyloggers in a cable, port, adapter or keyboard
- anything that was not running, or not holding a device, at the moment of the
  scan
- other ways to start or to capture: shell start files, ~/.xprofile,
  cron.hourly and similar folders, at jobs, packaged units under /usr/lib,
  LD_AUDIT, debuggers attached to a program, terminal and input method plugins

## Other limits

- It is a snapshot. A program that opens a device later is not caught.
- Input devices are recognized by their usual names under `/dev`. A device file
  created under another path (this needs root) is not recognized.
- Environment variables that make an interpreter load other code, such as
  `PYTHONPATH` or `NODE_OPTIONS`, are not checked.
- A known desktop program that has been made to misbehave from the inside, for
  example by a plugin or a script it loads, still shows as expected.
- A process can change its own name and command line. For scripts run by an
  interpreter, the script is taken from the command line.
- Container and sandbox libraries are reported, not inspected.
- Anything already running as root can hide from this tool or lie to it.

## Development

```
python3 -m unittest
```

Tests build a fake `/proc` out of inert files. They contain no keylogger. The
argument that points the scan at it is a Python argument: no flag, environment
variable or config file sets it.

## Rules

- Small, single-purpose, works end to end before it grows.
- Tests for the core logic. No telemetry.

---

Use it only on systems you own or are authorized to test.

By [zxndmxn](https://github.com/zxndmxn) · [kamas.dev](https://kamas.dev) · [MIT](LICENSE)
