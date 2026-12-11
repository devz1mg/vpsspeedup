import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import vpsspeedup as v


class MeasurementTests(unittest.TestCase):
    def test_new_vs_reused_is_detected_not_assumed(self):
        self.assertTrue(hasattr(v, "summarize_pairs"), "missing handshake measurement")
        a = {
            "connects": 1,
            "dns": 1.0,
            "connect": 11.0,
            "app": 26.0,
            "first": 38.0,
            "total": 39.0,
            "status": 200,
            "http": "2",
        }
        b = {
            **a,
            "connects": 0,
            "connect": 0.0,
            "app": 0.0,
            "first": 9.0,
            "total": 10.0,
        }
        m = v.summarize_pairs([(a, b), (a, a)], 0)
        self.assertEqual(m["new_requests"]["tls_ms"]["p50"], 15.0)
        self.assertEqual(m["repeat_reused"], 1)
        self.assertEqual(m["repeat_reconnected"], 1)
        self.assertEqual(m["reused_requests"]["ttfb_ms"]["p50"], 9.0)
        self.assertNotIn("tls_ms", m["reused_requests"])

    def test_packet_ceiling_must_be_confirmed_by_an_echo(self):
        self.assertTrue(hasattr(v, "packet_search"), "missing bounded MTU probe")

        def size(n):
            return "reply" if n <= 1382 else "too-big"

        m = v.packet_search(1500, size)
        self.assertEqual(m["largest_confirmed_ip_bytes"], 1382)
        self.assertLessEqual(m["probes"], 16)
        m = v.packet_search(1500, lambda n: "timeout")
        self.assertIsNone(m["largest_confirmed_ip_bytes"])
        self.assertEqual(m["status"], "inconclusive")
        m = v.packet_search(1492, lambda n: "reply")
        self.assertEqual(m["status"], "at-probe-ceiling")
        self.assertEqual(m["largest_confirmed_ip_bytes"], 1492)

    def test_measure_disallows_secrets_and_unsafe_curl_urls(self):
        self.assertTrue(hasattr(v, "https_target"), "missing URL validation")
        for u in [
            "http://example.test",
            "https://a:b@example.test/",
            "https://example.test/?token=abc",
            "https://example.test/{a,b}",
            "https://example.test/#foo",
            "https://example.test/\nX",
        ]:
            with self.subTest(u=u), self.assertRaises(v.Error):
                v.https_target(u)
