# keylogger-detector

Detect likely keyloggers on a Linux host.

**Language:** Python · **Interface:** CLI only · **Status:** planned

## MVP (v0.1)
- Check processes reading /dev/input, suspicious LD_PRELOAD, X11/uinput hooks, unknown autostarts
- Score + explain each finding
- Read-only, no changes to the system

## Rules
- Small, single-purpose, works end to end before it grows.
- Tests for the core logic. No telemetry.
- Use only on systems you own or are authorized to test.
