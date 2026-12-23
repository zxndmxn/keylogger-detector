import os
import re
import unittest
from pathlib import Path

from keylogger_detector.report import CANNOT_SEE

from .support import FakeHost

README = (Path(__file__).resolve().parent.parent / "README.md").read_text(encoding="utf-8")


class Readme(FakeHost):
    @unittest.skipIf(os.getuid() == 0, "root can read everything")
    def test_the_example_is_real_output(self):
        self.process(10, "/usr/lib/xorg/Xorg", [self.keyboard()])
        self.process(20, "/tmp/.cache/reader", [self.keyboard()])
        self.process(30, "/usr/bin/other")
        os.chmod(self.root + "/proc/30/fd", 0)
        code, out, _ = self.run_cli()
        self.assertEqual(code, 1)
        block = re.search(r"```\n\$ keylogger-detector\n(.*?)```", README, re.S).group(1)
        self.assertEqual(out.split("\nNotes\n")[0], block)

    def test_every_blind_spot_is_in_the_readme(self):
        flat = " ".join(README.split())
        for item in CANNOT_SEE:
            self.assertIn(item, flat)
