import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import vpsspeedup as v


class ResolverSamples(unittest.TestCase):
    def test_rank_only_valid_responses_keep_failures_visible(self):
        self.assertTrue(
            hasattr(v, "dns_servers"), "missing explicit-upstream measurement"
        )

        def fake(argv, **kwargs):
            if "@192.0.2.1" in argv:
                b = b";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 123\n;; flags: qr rd ra; QUERY: 1, ANSWER: 1, AUTHORITY: 0\n;; Query time: 4 msec\n"
            else:
                b = b";; ->>HEADER<<- opcode: QUERY, status: SERVFAIL, id: 123\n;; Query time: 1 msec\n"
            return subprocess.CompletedProcess(argv, 0, b, b"")

        with (
            mock.patch.object(v, "cmd", side_effect=fake),
            mock.patch("shutil.which", return_value="dig"),
        ):
            r = v.dns_servers("bench.example.test", 2, ["192.0.2.1", "192.0.2.2"])
        self.assertEqual(r["servers"]["192.0.2.1"]["p50_ms"], 4)
        self.assertIsNone(r["servers"]["192.0.2.2"]["p50_ms"])
        self.assertEqual(r["failed"], 2)

    def test_requires_explicit_numeric_unicast(self):
        self.assertTrue(
            hasattr(v, "dns_servers"), "missing explicit-upstream measurement"
        )
        for hosts in [
            [],
            ["224.0.0.1"],
            ["bad-server.example"],
            ["0.0.0.0"],
            ["192.0.2.1"] * 4,
        ]:
            with self.subTest(hosts=hosts), self.assertRaises(v.Error):
                v.dns_servers("one.example.test", 2, hosts)
