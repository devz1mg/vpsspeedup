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

    def test_tuning_policy_is_ram_adaptive_and_non_destructive(self):
        import vpsspeedup as v

        defaults = {
            v.SS_IDLE: "1",
            v.NOTSENT: "4294967295",
            v.RMEM_MAX: "212992",
            v.WMEM_MAX: "212992",
            v.TCP_RMEM: "4096 131072 6291456",
            v.TCP_WMEM: "4096 16384 4194304",
            v.DEF_QDISC: "pfifo_fast",
            v.SOMAXCONN: "512",
            v.SYN_BACKLOG: "512",
            v.NETDEV_BACKLOG: "1000",
            v.KA_TIME: "7200",
            v.KA_INTVL: "75",
            v.KA_PROBES: "9",
            v.FIN_TIMEOUT: "60",
        }
        ch_2g, _ = v.tuning_policy(defaults, 2048)
        self.assertEqual(ch_2g[v.SS_IDLE], "0")
        self.assertEqual(ch_2g[v.NOTSENT], "131072")
        self.assertEqual(ch_2g[v.RMEM_MAX], "16777216")
        self.assertEqual(ch_2g[v.WMEM_MAX], "16777216")
        self.assertEqual(ch_2g[v.TCP_RMEM], "4096 131072 16777216")
        self.assertEqual(ch_2g[v.TCP_WMEM], "4096 65536 16777216")
        self.assertEqual(ch_2g[v.DEF_QDISC], "fq")
        self.assertEqual(ch_2g[v.SOMAXCONN], "4096")
        self.assertEqual(ch_2g[v.KA_TIME], "600")
        self.assertEqual(ch_2g[v.FIN_TIMEOUT], "30")

        ch_1g, _ = v.tuning_policy(defaults, 1024)
        self.assertEqual(ch_1g[v.RMEM_MAX], "8388608")
        self.assertEqual(ch_1g[v.TCP_RMEM], "4096 131072 8388608")

        ch_512m, _ = v.tuning_policy(defaults, 512)
        self.assertEqual(ch_512m[v.RMEM_MAX], "4194304")
        self.assertNotIn(v.TCP_RMEM, ch_512m)
        self.assertNotIn(v.TCP_WMEM, ch_512m)

        already_tuned = {
            v.SS_IDLE: "0",
            v.NOTSENT: "65536",
            v.RMEM_MAX: "33554432",
            v.WMEM_MAX: "33554432",
            v.TCP_RMEM: "4096 262144 33554432",
            v.TCP_WMEM: "4096 131072 33554432",
            v.DEF_QDISC: "fq_codel",
            v.SOMAXCONN: "8192",
            v.SYN_BACKLOG: "8192",
            v.NETDEV_BACKLOG: "8192",
            v.KA_TIME: "300",
            v.KA_INTVL: "15",
            v.KA_PROBES: "3",
            v.FIN_TIMEOUT: "15",
        }
        self.assertEqual(v.tuning_policy(already_tuned, 4096)[0], {})
