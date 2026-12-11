import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import vpsspeedup as v


class RouteDecisions(unittest.TestCase):
    def test_comparison_refuses_different_targets_and_different_direct_peer(self):
        self.assertTrue(
            hasattr(v, "client_compare"), "missing guarded before/after comparison"
        )
        a = {
            "schema": "vpsspeedup.client/1",
            "test_id": "aa",
            "mode": "direct-no-application-proxy",
            "paths": {"4": {"pinned_ip": "192.0.2.1", "status": "ok"}},
        }
        with self.assertRaises(v.Error):
            v.client_compare(a, {**a, "test_id": "bb"})
        r = v.client_compare(
            a, {**a, "paths": {"4": {"pinned_ip": "192.0.2.2", "status": "ok"}}}
        )
        self.assertEqual(r["paths"]["4"]["status"], "different_peer")

    def test_an_unreachable_after_run_is_not_reported_as_a_peer_change(self):
        before = {
            "schema": "vpsspeedup.client/1",
            "mode": "direct-no-application-proxy",
            "test_id": "same",
            "paths": {
                "4": {"pinned_ip": "192.0.2.1", "idle": {"probes": 5}, "status": "ok"}
            },
        }
        after = {
            **before,
            "paths": {
                "4": {
                    "status": "unreachable",
                    "idle": None,
                    "discovery_error": "timeout",
                }
            },
        }
        row = v.client_compare(before, after)["paths"]["4"]
        self.assertEqual(
            (row["status"], row["after"]),
            ("unreachable_in_at_least_one_run", "timeout"),
        )

    def test_save_never_clobbers_an_existing_report(self):
        self.assertTrue(hasattr(v, "save_report"), "missing portable report output")
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "a.json"
            v.save_report(p, {"payload": "данные"})
            data = p.read_bytes()
            self.assertIn("данные".encode(), data)
            with self.assertRaises((OSError, v.Error)):
                v.save_report(p, {"other": True})
            self.assertEqual(p.read_bytes(), data)

    def test_kernel_samples_only_match_same_socket_and_egress(self):
        self.assertTrue(hasattr(v, "ss_sockets"), "missing live socket readout")
        sample = "0 0 192.0.2.1:443 192.0.2.2:1234 ino:1 sk:ac01 <->\t bbr wscale:7,7 rtt:24.3/1.1 bytes_acked:1000 bytes_retrans:20\n"
        a = v.ss_sockets(sample, {"reno", "bbr"})
        b = v.ss_sockets(
            sample.replace("acked:1000", "acked:2000").replace(
                "retrans:20", "retrans:30"
            ),
            {"reno", "bbr"},
        )
        c = v.ss_sockets(sample.replace("sk:ac01", "sk:aabb"), {"reno", "bbr"})
        r = v.socket_deltas([a, b, c], 2)
        self.assertEqual(
            (
                r["acked_bytes_observed"],
                r["retransmitted_bytes_observed"],
                r["sending_sockets"],
            ),
            (1000, 10, 1),
        )
        self.assertEqual(r["sender_rtt_ms"]["p50"], 24.3)
        self.assertEqual(r["congestion_algorithms"], ["bbr"])
        self.assertNotIn("ac01", str(r))
        self.assertIsNone(v.socket_deltas([a, c], 1)["sender_rtt_ms"])
