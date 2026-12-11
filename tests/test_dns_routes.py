import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import vpsspeedup as v


class DNSRoutingTests(unittest.TestCase):
    @staticmethod
    def snapshot(status):
        with mock.patch.object(
            v, "out", side_effect=lambda a: status if a[-1] == "default-route" else ""
        ):
            return v.dns_snapshot()[0]

    def test_restart_removes_current_server_until_first_lookup_not_configured_servers(
        self,
    ):
        before = "Global\nCurrent DNS Server: 192.0.2.53\nDNS Servers: 192.0.2.53 192.0.2.54\nDNS Domain: ~.\nLink 2 (eth0): no"
        after = before.replace("Current DNS Server: 192.0.2.53\n", "")
        self.assertEqual(self.snapshot(before), self.snapshot(after))
        self.assertNotEqual(
            self.snapshot(after),
            self.snapshot(
                after.replace("192.0.2.53 192.0.2.54", "192.0.2.54 192.0.2.53")
            ),
        )

    def test_swapping_policy_between_links_is_not_equivalent(self):
        a = "Link 2 (eth0)\nDNS Servers: 192.0.2.1\nLink 3 (wg0)\nDNS Servers: 192.0.2.2"
        b = "Link 2 (eth0)\nDNS Servers: 192.0.2.2\nLink 3 (wg0)\nDNS Servers: 192.0.2.1"
        self.assertNotEqual(self.snapshot(a), self.snapshot(b))
