"""Attempts to hide from the tool, or to make it say something untrue.

Everything here is a fake host built from inert files.
"""

import ast
import json
import os
import unittest
from pathlib import Path

from keylogger_detector.scan import scan

from .support import ME, FakeHost

SECRET = "hunter2-secret"
ROOT = Path(__file__).resolve().parent.parent


class Base(FakeHost):
    def report(self, **extra):
        return scan(**self.options(**extra))

    def flagged(self, **extra):
        report = self.report(**extra)
        self.assertEqual(report.exit_code, 1, (report.findings, report.not_checked))
        return [f for f in report.findings if f.score >= 30]

    def text(self):
        return " ".join(f"{f.subject} {f.reason}" for f in self.report().findings)


class Devices(Base):
    def test_held_by_one_thread_only(self):
        self.process(10, "/tmp/r")
        device = self.keyboard()
        os.makedirs(self.root + "/proc/10/task/10/fd")
        self.link("/proc/10/task/11/fd/3", device)
        self.assertIn("event0", self.flagged()[0].reason)

    def test_main_thread_gone_other_thread_reading(self):
        device = self.keyboard()
        self.process(10, "/tmp/r")
        os.rmdir(self.root + "/proc/10/fd")
        os.unlink(self.root + "/proc/10/environ")
        self.link("/proc/10/task/11/fd/3", device)
        self.flagged()

    def test_a_thread_with_shared_files_is_read_once_only(self):
        self.process(10, "/tmp/r")
        self.link("/proc/10/task/11/fd/3", self.keyboard())
        self.host.same_files = lambda pid, tid: False
        self.flagged()
        self.host.same_files = lambda pid, tid: True
        self.assertEqual(self.report().findings, [])

    def test_protected_links_count_the_process_not_the_files(self):
        self.process(10, "/usr/bin/app", ["/a", "/b"])
        readlink = self.host.readlink

        def refuse(path):
            if "/fd/" in path:
                raise PermissionError(13, "no")
            return readlink(path)

        self.host.readlink = refuse
        report = self.report()
        self.assertEqual(len(report.not_checked), 1)
        self.assertIn("1 of 1 processes", report.not_checked[0]["why"])

    def renamed(self, target, number, sys_name):
        self.process(10, "/tmp/r", [target])
        self.link(f"/sys/dev/char/{number[0]}:{number[1]}", f"../../devices/x/{sys_name}")
        self.host.device_number = lambda link: number if self.host.readlink(link) == target else None

    def test_input_device_under_another_path(self):
        self.keyboard()
        self.renamed("/home/sam/kbd", (13, 64), "event0")
        self.assertIn("another path", self.flagged()[0].reason)

    def test_hidraw_and_uinput_under_another_path(self):
        for number, name in (((238, 0), "hidraw0"), ((10, 223), "uinput")):
            with self.subTest(name):
                self.setUp()
                self.renamed("/dev/shm/node", number, name)
                self.assertIn(name, self.flagged()[0].reason)

    def test_usb_monitor(self):
        self.process(10, "/tmp/r", ["/dev/usbmon0"])
        self.flagged()

    def test_raw_serial_input(self):
        self.process(10, "/tmp/r", ["/dev/serio_raw0"])
        self.flagged()

    def test_unplugged_device_still_held(self):
        self.process(10, "/tmp/r", ["/dev/input/event0 (deleted)"])
        self.flagged()

    def test_exit_while_reading_environment_keeps_the_device(self):
        self.process(10, "/tmp/r", [self.keyboard()])
        os.unlink(self.root + "/proc/10/environ")
        self.flagged()

    def test_process_that_starts_during_the_scan(self):
        self.process(10, "/usr/bin/app")
        device = self.keyboard()
        listdir, seen = self.host.listdir, []

        def late(path):
            names = listdir(path)
            if path == "/proc" and not seen:
                seen.append(True)
                self.process(20, "/tmp/r", [device])
            return names

        self.host.listdir = late
        self.flagged()

    def test_process_that_exits_during_the_scan(self):
        self.process(10, "/tmp/r", [self.keyboard()])
        os.unlink(self.root + "/proc/10/exe")
        self.flagged()

    def test_familiar_link_to_another_system_program(self):
        self.write("/usr/lib/python3/pdb.py", "inert")
        self.link("/home/sam/solaar", self.root + "/usr/lib/python3/pdb.py")
        self.write("/home/sam/other", "inert")
        self.process(10, "/usr/bin/python3", [self.keyboard()], args=["/home/sam/solaar", "/home/sam/other"])
        self.flagged()

    def test_familiar_comm_on_the_wrong_program(self):
        self.process(10, "/home/sam/x", [self.keyboard()], name="Xorg")
        self.flagged()

    def test_expected_reader_with_a_search_path_in_home(self):
        os.makedirs(self.root + "/home/sam/lib")
        self.write("/usr/bin/solaar", "inert")
        self.process(10, "/usr/bin/python3", [self.keyboard()], args=["/usr/bin/solaar"],
                     env=["PYTHONPATH=/home/sam/lib"])
        self.assertIn("PYTHONPATH", self.flagged()[0].reason)

    def test_expected_reader_that_loaded_code_from_home(self):
        self.write("/home/sam/hook.so", "inert")
        self.process(10, "/usr/lib/xorg/Xorg", [self.keyboard()])
        self.write("/proc/10/maps", "1000-2000 r-xp 0 08:01 5  /home/sam/hook.so\n")
        self.assertIn("/home/sam/hook.so", self.flagged()[0].reason)

    def test_control_characters_and_long_names(self):
        path = "/home/sam/" + "a/" * 500 + "\x1b[32m\u202eevil-end"
        self.write(path, "inert")
        self.process(10, path, [self.keyboard()], name="x\x1b[2J", make_exe=False)
        out = self.run_cli()[1]
        self.assertNotIn("\x1b", out)
        self.assertNotIn("\u202e", out)
        self.assertIn("evil-end", out)

    def test_container_sees_only_itself(self):
        self.process(10, "/usr/bin/app")
        os.unlink(self.root + "/proc/2/comm")
        report = self.report()
        self.assertFalse(report.complete)
        self.assertIn("namespace", report.not_checked[0]["why"])


class Autostart(Base):
    def setUp(self):
        super().setUp()
        self.write("/tmp/s", "inert", mode=0o755)

    def unit(self, body, name="a.service", folder="/home/sam/.config/systemd/user"):
        self.write(f"{folder}/{name}", "[Service]\n" + body + "\n")

    def desktop(self, body):
        self.write("/home/sam/.config/autostart/a.desktop", "[Desktop Entry]\n" + body + "\n")

    def test_link_from_a_normal_folder(self):
        self.link("/home/sam/.local/bin/x", self.root + "/tmp/s")
        self.unit("ExecStart=%h/.local/bin/x")
        self.flagged()

    def test_entry_file_is_a_link_into_tmp(self):
        self.write("/tmp/e.desktop", "[Desktop Entry]\nExec=/usr/bin/app\n")
        self.link("/home/sam/.config/autostart/a.desktop", self.root + "/tmp/e.desktop")
        self.flagged()

    def test_drop_in_and_other_unit_folders(self):
        for folder in ("/home/sam/.local/share/systemd/user", "/usr/local/lib/systemd/system",
                       "/run/systemd/system", "/home/sam/.config/systemd/user/a.service.d"):
            with self.subTest(folder):
                self.setUp()
                self.unit("ExecStart=/tmp/s", "a.conf" if folder.endswith(".d") else "a.service", folder)
                self.flagged()

    def test_odd_quoting(self):
        for body in ("ExecStart=/tm\\x70/s", "ExecStart=/t\\155p/s", 'ExecStart="/tmp/s"',
                     "ExecStart=/bin/sh \\\n# note\n /tmp/s", "ExecStart=/usr/bin/env A=# /tmp/s",
                     "ExecStart=/bin/sh -c 'cd /tmp && ./s'", "ExecStart=/usr/bin/xargs -a /x /tmp/s",
                     "ExecStart=/usr/bin/su sam -c '/tmp/s run'",
                     "WorkingDirectory=/tmp\nExecStart=/usr/bin/python3 s"):
            with self.subTest(body):
                self.setUp()
                self.unit(body)
                self.flagged()

    def test_hidden_must_be_exactly_true(self):
        self.desktop("Hidden=TRUE\nExec=/tmp/s")
        self.flagged()

    def test_byte_order_mark(self):
        self.write("/home/sam/.config/autostart/a.desktop", "\ufeff[Desktop Entry]\nExec=/tmp/s\n")
        self.flagged()

    def test_path_that_looks_in_tmp_first(self):
        self.write("/etc/cron.d/x", "PATH=/tmp/bin:/usr/bin\n@reboot root updater\n")
        self.flagged()

    def test_units_made_at_run_time_and_control_folders(self):
        for folder in (f"/run/user/{ME}/systemd/transient", "/etc/systemd/system.control",
                       "/home/sam/.config/systemd/user.control"):
            with self.subTest(folder):
                self.setUp()
                self.unit("ExecStart=/tmp/s", folder=folder)
                self.flagged()

    def test_a_url_is_not_a_search_path(self):
        self.write("/etc/cron.d/x", "@daily root /usr/bin/sync host:/srv/.snapshots/a\n")
        self.assertEqual(self.report().findings, [])

    def test_environment_file_sets_preload(self):
        self.write("/tmp/h.so", "inert")
        self.write("/etc/default/x", f"# c\nexport LD_PRELOAD='/tmp/h.so'\nKEY={SECRET}\n")
        self.unit("EnvironmentFile=-/etc/default/x\nExecStart=/usr/bin/app")
        self.assertIn("/tmp/h.so", self.flagged()[0].subject)
        self.assertNotIn(SECRET, self.run_cli("--json")[1])

    def test_session_environment_files(self):
        self.write("/tmp/h.so", "inert")
        for path in ("/etc/environment", "/home/sam/.config/environment.d/a.conf"):
            with self.subTest(path):
                self.setUp()
                self.write("/tmp/h.so", "inert")
                self.write(path, "LD_PRELOAD=/tmp/h.so\n")
                self.flagged()

    def test_nul_byte_does_not_stop_the_scan(self):
        self.desktop("Exec=/usr/bin/a\x00b")
        self.unit("ExecStart=/tmp/s")
        self.flagged()

    def test_entry_linked_to_a_device_is_never_opened(self):
        os.makedirs(self.root + "/home/sam/.config/autostart")
        os.mkfifo(self.root + "/home/sam/pipe")
        self.link("/home/sam/.config/autostart/a.desktop", self.root + "/home/sam/pipe")
        opened, real = [], os.open

        def watch(path, *args, **kwargs):
            opened.append(str(path))
            return real(path, *args, **kwargs)

        os.open = watch
        try:
            self.assertFalse(self.report().complete)
        finally:
            os.open = real
        self.assertFalse([p for p in opened if p.endswith("a.desktop")])

    def test_other_distributions_keep_crontabs_elsewhere(self):
        self.write("/var/spool/cron/sam", "@reboot /tmp/s\n")
        self.assertEqual(self.report(uid=0).exit_code, 1)

    def test_thousands_of_preloads_are_capped_and_said_so(self):
        self.process(10, "/usr/bin/app", env=["LD_PRELOAD=" + " ".join(f"l{n}" for n in range(5000))])
        report = self.report()
        self.assertLess(len(report.findings), 100)
        self.assertFalse(report.complete)


class Helper(unittest.TestCase):
    def test_hold_device_never_reads(self):
        tree = ast.parse((ROOT / "tools" / "hold_device.py").read_text())
        calls = {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)
                 and isinstance(n.value, ast.Name) and n.value.id == "os"}
        self.assertEqual(calls, {"open", "close", "getpid", "path", "O_RDONLY", "O_NONBLOCK"})
        uses = [n for n in ast.walk(tree) if isinstance(n, ast.Name) and n.id == "held"]
        self.assertEqual(len(uses), 2)      # stored once, closed once


if __name__ == "__main__":
    unittest.main()
