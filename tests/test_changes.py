import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import vpsspeedup as v


class DNSTests(unittest.TestCase):
    def test_only_confirmed_stub_and_effective_cache(self):
        self.assertTrue(hasattr(v, "resolved_mode"), "missing resolver discovery")
        self.assertTrue(
            v.stub_only("# generated\nnameserver 127.0.0.53\nsearch example.test")
        )
        self.assertFalse(v.stub_only("nameserver 127.0.0.53\nnameserver 192.0.2.53"))
        self.assertFalse(v.stub_only("nameserver 127.0.0.54"))
        self.assertEqual(
            v.resolved_mode("[Resolve]\nCache=no\n[Other]\nCache=yes\n"), "no"
        )
        self.assertEqual(
            v.resolved_mode("[Resolve]\nCache=no\nCache=no-negative\n"), "no-negative"
        )
        self.assertEqual(v.resolved_mode("# no setting\n"), "yes")
        self.assertIsNone(v.resolved_mode("[Resolve]\nCache=maybe"))


class TransactionTests(unittest.TestCase):
    def test_apply_restore_idempotence_and_drift(self):
        self.assertTrue(hasattr(v, "apply_plan"), "missing transactional apply")
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            cur = {v.CC: "cubic", v.PMTU: "0"}
            opts = {"persist": True}
            pl = {
                "current": dict(cur),
                "sysctl": {v.CC: "bbr", v.PMTU: "1"},
                "dns_action": None,
                "module": False,
                "notes": [],
            }
            with (
                mock.patch.object(
                    v,
                    "trusted_tree",
                    side_effect=lambda d: d.mkdir(parents=True, exist_ok=True),
                ),
                mock.patch.multiple(
                    v,
                    STATE=p,
                    SYSCONF=p / "mine.conf",
                    DNS_RUN=p / "rd.conf",
                    DNS_ETC=p / "ed.conf",
                ),
                mock.patch.object(v, "boot", return_value="test-boot"),
                mock.patch.object(v, "namespace", return_value="ns1"),
                mock.patch.object(v, "kval", side_effect=cur.__getitem__),
                mock.patch.object(v, "setval", side_effect=cur.__setitem__),
            ):
                v.apply_plan(pl, opts)
                self.assertEqual(cur, pl["sysctl"])
                self.assertTrue(v.SYSCONF.is_file())
                self.assertEqual(v.apply_plan(pl, opts), "already-applied")
                cur[v.CC] = "dctcp"
                with self.assertRaises(v.Error):
                    v.undo()
                self.assertEqual(cur[v.CC], "dctcp")
                cur[v.CC] = "bbr"
                v.undo()
                self.assertEqual(cur, pl["current"])
                self.assertFalse(v.SYSCONF.exists())

                def fail(k, x):
                    if k == v.PMTU and x == "1":
                        raise v.Error("fixture failure")
                    cur[k] = x

                with (
                    mock.patch.object(v, "setval", side_effect=fail),
                    self.assertRaisesRegex(v.Error, "fixture failure"),
                ):
                    v.apply_plan(pl, opts)
                self.assertEqual(cur, pl["current"])
                self.assertFalse(v.SYSCONF.exists())
                self.assertFalse((p / "state.json").exists())
