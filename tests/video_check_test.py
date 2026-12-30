import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "gui"))
from video_check import Progress


class VideoProgressTest(unittest.TestCase):
    def test_requires_full_interval(self):
        monitor = Progress()
        self.assertEqual(monitor.update(4, 45), 0)
        for t in range(1, 61):
            self.assertEqual(monitor.update(4 + t, 45 + t), t)

    def test_jump_pause_reset_or_missing_data_breaks_the_interval(self):
        for pos in (90, 45, 0, None):
            with self.subTest(pos=pos):
                monitor = Progress()
                monitor.update(0, 0)
                self.assertEqual(monitor.update(45, 45), 45)
                self.assertEqual(monitor.update(46, pos), 0)
                self.assertLess(monitor.update(61, 61), 60)
