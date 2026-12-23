"""One test or more for each bug found in review of v0.1.0."""

import os
import unittest

from keylogger_detector.scan import scan

from .support import FakeHost

SECRET = "hunter2-secret"


class Base(FakeHost):
    def reader(self, exe, *args):
        """A process holding a keyboard; returns its one finding."""
        self.process(10, exe, [self.keyboard()], args=list(args))
        found = [f for f in scan(**self.options()).findings if f.check == "device"]
        self.assertEqual(len(found), 1, found)
        return found[0]

    def assert_not_printed(self, *secrets):
        for argv in ((), ("--json",)):
            out = self.run_cli(*argv)[1]
            for secret in secrets:
                self.assertNotIn(secret, out)


class TrustBypass(Base):
    def setUp(self):
        super().setUp()
        self.write("/usr/bin/solaar", "inert")
        self.write("/home/sam/evil", "inert")

    def check(self, exe, *args):
        finding = self.reader(exe, *args)
        self.assertGreaterEqual(finding.score, 30, (args, finding))

    def test_python_option_value_is_not_the_script(self):
        self.check("/usr/bin/python3", "-W", "/usr/bin/solaar", "/home/sam/evil")

    def test_python_x_and_combined(self):
        self.check("/usr/bin/python3", "-BX", "/usr/bin/solaar", "/home/sam/evil")

    def test_node_require(self):
        self.check("/usr/bin/node", "-r", "/usr/bin/solaar", "/home/sam/evil")

    def test_node_preload_of_other_code_is_never_trusted(self):
        self.check("/usr/bin/node", "--require=/home/sam/evil", "/usr/bin/solaar")
        self.assertEqual(self.run_cli()[0], 1)

    def test_bash_shopt_value(self):
        self.check("/usr/bin/bash", "-O", "/usr/bin/solaar", "/home/sam/evil")

    def test_bash_rcfile(self):
        self.check("/usr/bin/bash", "--rcfile", "/home/sam/evil", "-i", "/usr/bin/solaar")

    def test_bash_login_runs_user_files_first(self):
        self.check("/usr/bin/bash", "-l", "/usr/bin/solaar")

    def test_perl_and_ruby_loaders(self):
        for exe, option in (("/usr/bin/perl", "-Mevil"), ("/usr/bin/ruby", "-r/home/sam/evil")):
            with self.subTest(exe):
                pid = 20 if option == "-Mevil" else 21
                self.process(pid, exe, [self.keyboard()], args=[option, "/usr/bin/solaar"])
                found = [f for f in scan(**self.options()).findings if f"pid {pid})" in f.subject]
                self.assertGreaterEqual(found[0].score, 30, found)

    def test_unknown_option_is_never_trusted(self):
        self.check("/usr/bin/python3", "--new-option", "/usr/bin/solaar")

    def test_plain_options_still_trust_a_packaged_script(self):
        self.assertEqual(self.reader("/usr/bin/python3", "-Es", "-W", "ignore", "/usr/bin/solaar").score, 5)

    def test_script_swapped_in_a_private_mount_is_not_trusted(self):
        self.write("/private/usr/bin/solaar", "other")
        self.write("/private/usr/bin/python3", "inert")
        self.process(10, "/usr/bin/python3", [self.keyboard()], args=["/usr/bin/solaar"], root="/private")
        self.assertGreaterEqual(scan(**self.options()).score, 30)


class CommandLineLeak(Base):
    def test_shell_login_command(self):
        self.reader("/usr/bin/bash", "-lc", f"mytool --token {SECRET}")
        self.assert_not_printed(SECRET, "mytool")

    def test_python_combined_command(self):
        self.reader("/usr/bin/python3", "-Bc", f"token='{SECRET}'")
        self.assert_not_printed(SECRET)

    def test_argument_that_is_not_a_file(self):
        self.reader("/usr/bin/python3", SECRET)
        self.assert_not_printed(SECRET)

    def entry(self, command):
        self.write("/home/sam/.config/systemd/user/a.service", f"[Service]\nExecStart={command}\n")

    def test_unit_missing_target_is_reported_without_the_argument(self):
        self.entry(f"/usr/bin/python3 -B /tmp/{SECRET}")
        self.assertEqual(self.run_cli()[0], 1)
        self.assert_not_printed(SECRET)

    def test_unit_path_shaped_code(self):
        self.entry(f"/usr/bin/python3 -Bc '/tmp/{SECRET}'")
        self.assert_not_printed(SECRET)

    def test_unit_option_value_hides_neither_script_nor_value(self):
        self.write("/tmp/s.py", "inert")
        self.entry(f"/usr/bin/python3 -W /tmp/{SECRET} /tmp/s.py")
        self.assertIn("runs /tmp/s.py", self.run_cli()[1])
        self.assert_not_printed(SECRET)

    def test_wrapper_option_values(self):
        self.write("/tmp/s", "inert")
        for command in ("/usr/bin/sudo -u root /tmp/s", "/usr/bin/timeout -s KILL 5 /tmp/s",
                        "/usr/bin/env -u HOME /tmp/s", "/usr/bin/nice -n 5 /tmp/s",
                        "/usr/bin/flock -w 5 /run/l /tmp/s", "/usr/bin/node -r /tmp/s /usr/bin/a",
                        "/usr/bin/bash -O extglob /tmp/s", "/usr/bin/bash -lc '/tmp/s --x'"):
            with self.subTest(command):
                self.entry(command)
                self.assertIn("runs /tmp/s", self.run_cli()[1])

    def test_cron_stdin_is_not_a_command(self):
        self.write("/tmp/s", "inert")
        self.write("/etc/cron.d/x", "@daily root /usr/bin/mail%hello; /tmp/s\n")
        self.assertEqual(scan(**self.options()).findings, [])


class MoreRelatives(Base):
    def test_perl_grouped_inline_code_is_seen(self):
        self.write("/usr/bin/solaar", "inert")
        for pid, args in enumerate((["-le", "/usr/bin/solaar"], ["-0ne", "/usr/bin/solaar"]), 20):
            self.process(pid, "/usr/bin/perl", [self.keyboard()], args=args)
        for finding in scan(**self.options()).findings:
            self.assertGreaterEqual(finding.score, 30, finding)

    def test_preload_typed_on_a_command_line_is_not_echoed(self):
        self.write("/home/sam/.config/autostart/a.desktop",
                   f"[Desktop Entry]\nExec=env LD_PRELOAD={SECRET} /usr/bin/app\n")
        self.assertEqual(self.run_cli()[0], 1)
        self.assert_not_printed(SECRET)

    @unittest.skipIf(os.getuid() == 0, "root can read everything")
    def test_unreadable_accounts_are_one_line(self):
        self.process(10, "/usr/bin/app")
        with open(self.root + "/etc/passwd", "a") as handle:
            for name in ("a", "b"):
                handle.write(f"{name}:x:90:90::/var/lib/{name}:/usr/sbin/nologin\n")
                self.write(f"/var/lib/{name}/.config/autostart/x.desktop")
                os.chmod(f"{self.root}/var/lib/{name}", 0)
        report = scan(**self.options())
        self.assertEqual(report.exit_code, 2)
        self.assertEqual([i["why"] for i in report.not_checked],
                         ["autostart folders of 2 other account(s) need root"])


class FalseComplete(Base):
    def setUp(self):
        super().setUp()
        self.process(10, "/usr/bin/app")
        with open(self.root + "/etc/passwd", "a") as handle:
            handle.write("svc:x:998:998::/var/lib/svc:/usr/sbin/nologin\n")

    def test_root_reads_every_crontab(self):
        self.write("/var/spool/cron/crontabs/svc", "@reboot /tmp/a\n")
        self.write("/var/spool/cron/crontabs/nobody-listed", "@reboot /var/tmp/b\n")
        report = scan(**self.options(uid=0))
        self.assertEqual(len(report.findings), 2, report.findings)

    def test_root_reads_autostart_of_nologin_accounts(self):
        self.write("/var/lib/svc/.config/systemd/user/a.service", "[Service]\nExecStart=/tmp/a\n")
        self.assertEqual(scan(**self.options(uid=0)).exit_code, 1)

    @unittest.skipIf(os.getuid() == 0, "root can read everything")
    def test_unreadable_crontab_is_listed(self):
        self.write("/var/spool/cron/crontabs/svc", "@reboot /tmp/a\n", mode=0)
        report = scan(**self.options(uid=0))
        self.assertFalse(report.complete)
        self.assertIn("crontabs/svc", report.not_checked[0]["why"])

    @unittest.skipIf(os.getuid() == 0, "root can read everything")
    def test_without_root_other_crontabs_are_not_checked(self):
        os.makedirs(self.root + "/var/spool/cron/crontabs")
        os.chmod(self.root + "/var/spool/cron/crontabs", 0)
        report = scan(**self.options())
        self.assertEqual(report.exit_code, 2)
        self.assertIn("crontabs", report.not_checked[0]["why"])


if __name__ == "__main__":
    unittest.main()
