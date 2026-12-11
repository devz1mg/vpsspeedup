import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


class ProfileTests(unittest.TestCase):
    def test_auto_is_adaptive_not_a_fixed_sysctl_dump(self):
        self.assertTrue(
            (ROOT / "vpsspeedup.py").is_file(), "adaptive optimizer missing"
        )
        import vpsspeedup as v

        changes, notes = v.policy(
            "cubic",
            {"cubic", "reno", "bbr"},
            False,
            "0",
            "1",
            bbr=True,
            pmtu=True,
            tfo=False,
        )
        self.assertEqual(changes, {v.CC: "bbr", v.PMTU: "1"})
        self.assertNotIn(v.TFO, changes)
        changes, _ = v.policy(
            "dctcp", {"bbr", "dctcp"}, False, "2", "1", bbr=True, pmtu=True, tfo=False
        )
        self.assertEqual(changes, {})
        changes, _ = v.policy(
            "cubic", {"cubic"}, False, "1", "1", bbr=True, pmtu=True, tfo=True
        )
        self.assertEqual(changes, {v.TFO: "3"})
        for mask in [0x400, 0x200, 0x8000]:
            self.assertNotIn(
                v.TFO,
                v.policy(
                    "bbr", {"bbr"}, False, "2", str(mask), bbr=True, pmtu=True, tfo=True
                )[0],
            )
