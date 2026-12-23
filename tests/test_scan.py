import json
import os
import unittest

from keylogger_detector.autostart import commands
from keylogger_detector.scan import scan
from keylogger_detector.system import Host, odd_place

from .support import FakeHost


class Base(FakeHost):
    def report(self, **extra):
        return scan(**self.options(**extra))

    def only(self, check, **extra):
        found = [f for f in self.report(**extra).findings if f.check == check]
        self.assertEqual(len(found), 1, found)
        return found[0]


class Devices(Base):
    def test_desktop_reader_is_explained_not_hidden(self):
        self.process(10, "/usr/lib/xorg/Xorg", [self.keyboard()])
        finding = self.only("device")
        self.assertEqual(finding.level, "expected")
        self.assertIn("Expected: the X display server", finding.reason)
        self.assertIn("Example Keyboard", finding.reason)

    def test_remapper_is_explained(self):
        self.process(10, "/usr/bin/keyd", [self.keyboard(), "/dev/uinput"])
        finding = self.only("device")
        self.assertLess(finding.score, 30)
        self.assertIn("input remapper", finding.reason)

    def test_known_name_outside_system_folders_is_not_trusted(self):
        self.process(10, "/home/sam/bin/Xorg", [self.keyboard()])
        self.assertGreaterEqual(self.only("device").score, 60)

    def test_reader_in_tmp_scores_high(self):
        self.process(10, "/tmp/x/reader", [self.keyboard()])
        self.assertEqual(self.only("device").level, "high")

    def test_unknown_system_program_is_for_review(self):
        self.process(10, "/usr/bin/mystery", [self.keyboard()])
        self.assertEqual(self.only("device").level, "review")

    def test_spoofed_path_is_not_trusted(self):
        self.write("/usr/lib/xorg/Xorg", "inert")
        self.process(10, "/home/sam/other", [self.keyboard()])
        os.unlink(self.root + "/proc/10/exe")
        # Running file and the path it claims are different files.
        self.link("/proc/10/exe", self.root + "/usr/lib/xorg/Xorg")
        original = self.host.readlink
        self.host.readlink = lambda p: "/usr/bin/Xorg" if p == "/proc/10/exe" else original(p)
        self.write("/usr/bin/Xorg", "inert")
        self.assertGreaterEqual(self.only("device").score, 30)

    def test_deleted_program(self):
        self.process(10, "/usr/bin/gone", [self.keyboard()])
        os.unlink(self.root + "/proc/10/exe")
        self.link("/proc/10/exe", self.root + "/usr/bin/gone (deleted)")
        self.assertEqual(self.only("device").score, 90)

    def test_interpreter_is_judged_by_its_script(self):
        self.write("/home/sam/.cache/r.py", "inert")
        self.process(10, "/usr/bin/python3", [self.keyboard()], args=["-u", "/home/sam/.cache/r.py"])
        finding = self.only("device")
        self.assertIn("/home/sam/.cache/r.py", finding.subject)
        self.assertEqual(finding.level, "high")

    def test_packaged_script_is_expected(self):
        self.write("/usr/bin/solaar", "inert")
        self.process(10, "/usr/bin/python3", ["/dev/hidraw0"], args=["/usr/bin/solaar"])
        self.assertEqual(self.only("device").level, "expected")

    def test_inline_code_and_command_line_is_not_printed(self):
        self.process(10, "/usr/bin/python3", [self.keyboard()], args=["-c", "SECRET-ARGUMENT"])
        code, out, _ = self.run_cli()
        self.assertEqual(code, 1)
        self.assertIn("inline code", out)
        self.assertNotIn("SECRET-ARGUMENT", out)

    def test_mouse_only_scores_lower(self):
        self.process(10, "/usr/bin/mystery", [self.keyboard(keys="0")])
        self.assertLess(self.only("device").score, 30)

    def test_unrelated_files_are_ignored(self):
        self.process(10, "/usr/bin/editor", ["/home/sam/notes", "/dev/null"])
        self.assertEqual(self.report().findings, [])


class Preload(Base):
    def test_global_file(self):
        self.write("/etc/ld.so.preload", "# comment\n/tmp/a.so /usr/lib/b.so\n")
        self.write("/usr/lib/b.so")
        scores = sorted(f.score for f in self.report().findings)
        self.assertEqual(scores, [60, 90])

    def test_only_the_preload_value_leaves_the_environment(self):
        self.process(10, "/usr/bin/app", env=["TOKEN=hunter2-value", "LD_PRELOAD=/tmp/h.so"])
        code, out, _ = self.run_cli("--json")
        self.assertEqual(code, 1)
        self.assertNotIn("hunter2", out)
        self.assertEqual(json.loads(out)["findings"][0]["subject"], "LD_PRELOAD /tmp/h.so")

    def test_system_library_is_expected(self):
        self.write("/usr/lib/ok.so")
        self.process(10, "/usr/bin/app", env=["LD_PRELOAD=/usr/lib/ok.so"])
        self.assertEqual(self.only("preload").level, "expected")

    def test_home_library_inside_an_input_reader_is_high(self):
        self.write("/home/sam/lib.so")
        self.process(10, "/usr/lib/xorg/Xorg", [self.keyboard()], env=["LD_PRELOAD=/home/sam/lib.so"])
        self.assertEqual(self.only("preload").level, "high")


    def test_bare_name_beside_a_protected_program(self):
        self.write("/usr/lib/browser/libbox.so")
        self.process(10, "/usr/lib/browser/browser", env=["LD_PRELOAD=libbox.so"])
        self.assertEqual(self.only("preload").level, "expected")

    def test_bare_name_in_a_browser_sandbox_process(self):
        self.write("/usr/lib/browser/libbox.so")
        self.process(10, "/usr/lib/browser/browser", env=["LD_PRELOAD=libbox.so"])
        os.makedirs(self.root + "/empty")
        os.unlink(self.root + "/proc/10/root")
        self.link("/proc/10/root", self.root + "/empty")
        self.assertEqual(self.only("preload").level, "expected")

    def test_library_is_looked_up_inside_the_sandbox(self):
        self.write("/sandbox/app/lib/z.so")
        self.process(10, "/usr/bin/app", env=["LD_PRELOAD=/app/lib/z.so"])
        os.unlink(self.root + "/proc/10/root")
        self.link("/proc/10/root", self.root + "/sandbox")
        finding = self.only("preload")
        self.assertEqual(finding.score, 20)
        self.assertIn("sandbox", finding.reason)


class Autostart(Base):
    def entry(self, command, name="a"):
        self.write(f"/home/sam/.config/autostart/{name}.desktop",
                   f"[Desktop Entry]\nType=Application\nExec={command}\n")

    def test_tmp_and_hidden_targets(self):
        self.write("/tmp/run", "inert")
        self.write("/home/sam/.x/run", "inert")
        self.entry("/tmp/run %U", "a")
        self.entry('sh -c "sleep 5 && /home/sam/.x/run --token abc"', "b")
        code, out, _ = self.run_cli()
        self.assertEqual(code, 1)
        self.assertIn("runs /tmp/run", out)
        self.assertIn("runs /home/sam/.x/run", out)
        self.assertNotIn("abc", out)

    def test_normal_entries_are_quiet(self):
        self.entry("/usr/bin/app > /tmp/app.log")
        self.entry("flock -n /tmp/a.lock /usr/bin/app", "b")
        self.assertEqual(self.report().findings, [])

    def test_systemd_unit_and_drop_in(self):
        self.write("/home/sam/.config/systemd/user/a.service",
                   "[Service]\nExecStart=-%h/.local/bin/a\nEnvironment=LD_PRELOAD=/dev/shm/p.so\n")
        self.write("/etc/systemd/system/b.service.d/o.conf", "[Service]\nExecStart=/var/tmp/b\n")
        for path in ("/home/sam/.local/bin/a", "/var/tmp/b", "/dev/shm/p.so"):
            self.write(path, "inert")
        scores = {f.subject.split()[-1]: f.score for f in self.report().findings}
        self.assertEqual(scores, {"/home/sam/.local/bin/a": 15, "/dev/shm/p.so": 90, "/var/tmp/b": 80})

    def test_cron(self):
        self.write("/tmp/c", "inert")
        self.write("/home/sam/.hid/d", "inert")
        self.write("/etc/cron.d/x", "PATH=/bin\n*/5 * * * * root /tmp/c\n")
        report = self.report(crontab=lambda: "@reboot /home/sam/.hid/d\n")
        self.assertEqual(sorted(f.score for f in report.findings), [55, 80])

    def test_command_parsing(self):
        self.assertEqual(commands("env A=1 LD_PRELOAD=/x.so timeout 5 /bin/bash /y.sh"),
                         (["/bin/bash", "/y.sh"], ["/x.so"]))

    def test_a_pipe_does_not_hang_the_scan(self):
        os.makedirs(self.root + "/etc/cron.d")
        os.mkfifo(self.root + "/etc/cron.d/pipe")
        self.assertFalse(self.report().complete)


class Completeness(Base):
    def test_nothing_found_and_complete_exits_0(self):
        self.process(10, "/usr/bin/app")
        code, out, _ = self.run_cli()
        self.assertEqual(code, 0, out)
        self.assertIn("Nothing suspicious found\n", out)
        self.assertIn("This tool cannot see", out)
        for words in ("X11", "kernel rootkits", "browser extensions", "hardware keyloggers"):
            self.assertIn(words, out)

    @unittest.skipIf(os.getuid() == 0, "root can read everything")
    def test_unreadable_process_is_counted_and_never_clean(self):
        self.process(10, "/usr/bin/app")
        os.chmod(self.root + "/proc/10/fd", 0)
        os.chmod(self.root + "/proc/10/environ", 0)
        code, out, _ = self.run_cli()
        self.assertEqual(code, 2)
        self.assertIn("SCAN INCOMPLETE", out)
        self.assertIn("1 of 1 processes", out)
        self.assertNotIn("clean", out.lower())

    def test_other_accounts_need_root(self):
        self.process(10, "/usr/bin/app")
        with open(self.root + "/etc/passwd", "a") as handle:
            handle.write("kim:x:1001:1001::/home/kim:/bin/bash\n")
        self.write("/home/kim/.config/autostart/k.desktop", "[Desktop Entry]\nExec=/tmp/k\n")
        self.write("/tmp/k", "inert")
        if os.getuid() != 0:        # a home only its owner can enter
            os.chmod(self.root + "/home/kim", 0)
            self.assertEqual(self.report().exit_code, 2)
            os.chmod(self.root + "/home/kim", 0o755)
        self.assertEqual(self.report(uid=0).exit_code, 1)

    def test_empty_proc_is_incomplete(self):
        self.assertEqual(self.report().exit_code, 2)

    def test_crontab_that_cannot_be_read(self):
        self.process(10, "/usr/bin/app")
        self.assertEqual(self.report(crontab=lambda: None).exit_code, 2)

    def test_internal_error_exits_2(self):
        code, _, err = self.run_cli(crontab=lambda: 1 / 0)
        self.assertEqual(code, 2)
        self.assertIn("ZeroDivisionError", err)

    def test_control_characters_are_not_printed(self):
        self.process(10, "/usr/bin/app", [self.keyboard(name="Bad\x1b[2JName")])
        self.assertNotIn("\x1b", self.run_cli()[1])


class Places(unittest.TestCase):
    def test_odd_place(self):
        self.assertIsNone(odd_place("/usr/bin/x"))
        self.assertIsNone(odd_place("/tmpfiles/x"))
        self.assertEqual(odd_place("/tmp/x")[0], 80)
        self.assertEqual(odd_place("/home/a/.x/y")[0], 55)
        self.assertEqual(odd_place("/home/a/.local/bin/y")[0], 15)

    def test_real_ownership_check(self):
        host = Host()
        self.assertTrue(host.system_owned("/usr/bin/env"))
        self.assertFalse(host.system_owned(__file__))


if __name__ == "__main__":
    unittest.main()
