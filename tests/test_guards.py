import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import vpsspeedup as v


class Guards(unittest.TestCase):
    def test_missing_optional_keys_do_not_break_other_tuning(self):
        result, _ = v.policy(
            None, set(), False, "0", None, bbr=True, pmtu=True, tfo=True
        )
        self.assertEqual(result, {v.PMTU: "1"})

    def test_restore_only_known_implicit_cc_policy(self):
        self.assertTrue(
            hasattr(v, "check_cc_policy"), "missing kernel side-effect drift guard"
        )
        state = {"cc_policy": ["reno", "cubic"], "before": {v.CC: "cubic"}}
        with mock.patch.object(v, "allowed_cc", return_value=["reno", "cubic", "bbr"]):
            v.check_cc_policy(state)
        with (
            mock.patch.object(v, "allowed_cc", return_value=["reno", "cubic", "dctcp"]),
            self.assertRaises(v.Error),
        ):
            v.check_cc_policy(state)

    def test_exclusive_dropins_do_not_replace_racing_writers(self):
        from tempfile import TemporaryDirectory

        with TemporaryDirectory() as td, mock.patch.object(v, "trusted_tree"):
            p = Path(td) / "mine"
            p.write_bytes(b"foreign")
            self.assertTrue(hasattr(v, "new_file"), "exclusive create missing")
            with self.assertRaises((v.Error, FileExistsError)):
                v.new_file(p, b"ours")
            self.assertEqual(p.read_bytes(), b"foreign")
