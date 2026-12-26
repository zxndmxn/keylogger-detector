import time
import unittest

from keylogger_detector.autostart import unit_commands


class BlankLines(unittest.TestCase):
    def test_a_unit_of_blank_lines_does_not_stall_the_scan(self):
        start = time.monotonic()
        lines = unit_commands("  # note\nExecStart=/bin/true\n" + "\n" * 100_000)[0]
        self.assertLess(time.monotonic() - start, 5)
        self.assertEqual(lines, ["/bin/true"])
