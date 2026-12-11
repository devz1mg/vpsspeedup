import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import vpsspeedup as v


class ClientTests(unittest.TestCase):
    def test_only_overlapping_probes_and_no_fake_proxy_rtt(self):
        self.assertTrue(
            hasattr(v, "client_phase"), "missing RF client-path measurement"
        )

        def row(start, stop, ok=True):
            return {
                "start": start,
                "stop": stop,
                "error": None if ok else "timeout",
                "tcp_ms": 12,
                "ttfb_ms": 30,
            }

        events = [
            row(0, 2),
            row(1, 2),
            row(2, 3, False),
            row(3, 4),
            row(4, 6),
            row(6, 7),
        ]
        x = v.client_phase(events, False, (1, 5))
        self.assertEqual((x["probes"], x["failed"]), (3, 1))
        self.assertEqual(x["tcp_connect_ms"]["p50"], 12)
        x = v.client_phase(events, True, (1, 5))
        self.assertIsNone(x["tcp_connect_ms"])
        self.assertEqual(x["https_ttfb_ms"]["p50"], 30)
        x = v.client_phase(events, False, (8, 9))
        self.assertEqual(x["probes"], 0)
        self.assertIsNone(x["tcp_connect_ms"])

    def test_download_requires_real_bounded_file_not_a_landing_page(self):
        self.assertTrue(hasattr(v, "check_object"), "missing object validation")
        size = 4 * 1024 * 1024
        h = {
            "content-length": str(size),
            "content-range": f"bytes 0-{size - 1}/{size * 2}",
            "content-type": "application/octet-stream",
        }
        v.check_object(206, h, size)
        v.check_object(200, {"content-length": str(size)}, size)
        for status, headers in [
            (200, {"content-length": "32"}),
            (302, h),
            (200, {**h, "content-type": "text/html"}),
            (206, {**h, "content-encoding": "gzip"}),
            (206, {**h, "content-range": "bytes 1-10/11"}),
            (200, {}),
        ]:
            with (
                self.subTest(status=status, headers=headers),
                self.assertRaises(v.Error),
            ):
                v.check_object(status, headers, size)

    def test_proxy_is_explicit_loopback_no_secrets(self):
        self.assertTrue(hasattr(v, "local_socks"), "missing local proxy validation")
        for ok in ["127.0.0.1:10808", "[::1]:1080"]:
            self.assertEqual(v.local_socks(ok), "socks5h://" + ok)
        for bad in [
            "user:pass@127.0.0.1:1080",
            "192.0.2.1:1080",
            "localhost:1080",
            "127.0.0.1:0",
            "127.0.0.1:1080/a",
            "127.0.0.1:1080?x",
        ]:
            with self.subTest(bad=bad), self.assertRaises(v.Error):
                v.local_socks(bad)

    def test_download_path_is_same_origin_and_has_no_token(self):
        self.assertTrue(hasattr(v, "object_url"), "missing same-origin guard")
        self.assertEqual(
            v.object_url("https://vps.example.org:8443/health", "/bench/data.bin"),
            "https://vps.example.org:8443/bench/data.bin",
        )
        for bad in [
            "//other.example/a",
            "/a?key=x",
            "/../a",
            "/a#b",
            "https://other.example/a",
            "/a%2Fb",
        ]:
            with self.subTest(bad=bad), self.assertRaises(v.Error):
                v.object_url("https://vps.example.org/", bad)
