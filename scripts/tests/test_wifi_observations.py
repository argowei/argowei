import copy
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts import wifi_observations as wifi


FIXTURES = Path(__file__).resolve().parents[2] / "docs" / "evidence"
MONITORED = "Synthetic Research WLAN"


class WifiObservationsTest(unittest.TestCase):
    def setUp(self):
        self.policy = wifi.policies(wifi.load(FIXTURES / "wifi.synthetic-policy.json"))
        self.recording = wifi.load(FIXTURES / "wifi.synthetic-replay.json")
        self.reference = wifi.load(FIXTURES / "wifi.synthetic-reference.json")

    def test_synthetic_replay_distinguishes_mesh_downgrade_uncertainty_and_gaps(self):
        report = wifi.replay(self.policy, self.recording, self.reference)
        self.assertEqual(report, wifi.load(FIXTURES / "wifi.synthetic-report.json"))
        self.assertEqual(report["coverage"]["observed_ms"], 13_000)
        self.assertEqual(report["coverage"]["gap_ms"], 2_000)
        self.assertEqual(report["coverage"]["undeclared_ms"], 500)
        entries = [ap["advertisements"][0] for ap in report["access_points"]]
        self.assertEqual(
            [entry["assessment"] for entry in entries],
            ["expected", "notice", "warning", "inconclusive"],
        )
        self.assertEqual(entries[2]["observations"], 2)
        self.assertEqual(entries[2]["reasons"], [
            "unexpected_akm", "pmf_not_required", "unapproved_bssid",
        ])
        self.assertEqual(report["evaluation"]["detected"], 1)
        self.assertEqual(report["evaluation"]["episodes"][2]["latency_ms"], 200)
        self.assertEqual(report["evaluation"]["unobserved"], 1)
        self.assertEqual(report["evaluation"]["missed"], 0)
        self.assertNotIn("Outside the monitored scope", str(report))

    def test_counts_false_alarm_against_independent_benign_exposure(self):
        self.reference["episodes"][2]["label"] = "benign"
        metrics = wifi.replay(self.policy, self.recording, self.reference)["evaluation"]
        self.assertEqual(metrics["false_alarms"], 1)
        self.assertEqual(metrics["benign_ap_observation_ms"], 10_400)
        self.assertAlmostEqual(metrics["false_alarms_per_benign_ap_hour"], 346.153846)

    def test_rejects_bad_time_frequency_and_gap(self):
        invalid_rows = [
            {"at_ms": 5_000},
            {"frequency_mhz": 2412},
            {"window": "gap", "at_ms": 5_100},
        ]
        for change in invalid_rows:
            with self.subTest(change=change):
                recording = copy.deepcopy(self.recording)
                recording["observations"][0].update(change)
                with self.assertRaisesRegex(ValueError, "outside its observed window"):
                    wifi.replay(self.policy, recording)

    def test_cache_decodes_security_and_omits_old_unscoped_or_invalid_rows(self):
        lines = """
BSS 02:00:00:00:10:01(wlan0)
  freq: 5180
  last seen: 17 ms ago
  capability: ESS Privacy (0x0011)
  SSID: Synthetic Research WLAN
  RSN:  * Version: 1
        * Authentication suites: SAE FT/SAE
        * Capabilities: 1-PTKSA-RC MFP-required MFP-capable (0x00c0)
BSS 02:00:00:00:10:02(wlan0)
  freq: 2412
  last seen: 31500 ms ago
  capability: ESS (0x0001)
  SSID: Synthetic Research WLAN
BSS 02:00:00:00:10:03(wlan0)
  freq: 2412
  last seen: 2 ms ago
  capability: ESS (0x0001)
  SSID: Outside scope
BSS 01:00:00:00:10:04(wlan0)
  freq: 2412
  last seen: 2 ms ago
  capability: ESS (0x0001)
  SSID: Synthetic Research WLAN
""".splitlines()
        rows = list(wifi.cache_rows(lines, self.policy, 100_000, 30_000))
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["at_ms"], 99_983)
        self.assertEqual(rows[0]["security"], {
            "protocols": ["rsn"], "akms": ["FT/SAE", "SAE"], "pmf": "required", "complete": True,
        })

    def test_incomplete_rsn_is_inconclusive_and_escaped_ssid_is_scoped(self):
        lines = r"""
BSS 02:00:00:00:10:01(wlan0)
  freq: 5180
  last seen: 17 ms ago
  SSID: Synthetic\x20Research WLAN
  RSN:  * Version: 1
        * Authentication suites: SAE 00-0f-ac:99
        * Capabilities: MFP-required (0x0040)
""".splitlines()
        row, = wifi.cache_rows(lines, self.policy, 100_000, 30_000)
        self.assertEqual(row["ssid"], MONITORED)
        security = wifi.validate_security(row["security"])
        verdict, _ = wifi.assess(self.policy[MONITORED], row["bssid"], security)
        self.assertEqual(verdict, "inconclusive")

    def test_cache_reads_current_iw_format_and_counts_dropped_entries(self):
        # Layout of iw 6.17: kHz-suffixed frequency, boot-time and relative age.
        lines = """
BSS 02:00:00:00:10:01(on wlan0) -- associated
\tlast seen: 26384.363s [boottime]
\tfreq: 5500.0
\tcapability: ESS Privacy SpectrumMgmt RadioMeasure (0x1111)
\tlast seen: 120 ms ago
\tInformation elements from Probe Response frame:
\tSSID: Synthetic Research WLAN
\tRSN:\t * Version: 1
\t\t * Authentication suites: PSK
\t\t * Capabilities: 16-PTKSA-RC 1-GTKSA-RC (0x000c)
BSS 02:00:00:00:10:02(on wlan0)
\tfreq: 2412.0
\tcapability: ESS Privacy (0x0011)
\tlast seen: 45000 ms ago
\tSSID: Synthetic Research WLAN
BSS 02:00:00:00:10:03(on wlan0)
\tfreq: 902.5
\tcapability: ESS (0x0001)
\tlast seen: 5 ms ago
\tSSID: Synthetic Research WLAN
BSS 02:00:00:00:10:04(on wlan0)
\tfreq: 2412.0
\tcapability: ESS (0x0001)
\tlast seen: 5 ms ago
\tSSID: Outside scope
""".splitlines()
        skipped = {}
        row, = wifi.cache_rows(lines, self.policy, 100_000, 30_000, skipped)
        self.assertEqual(row["frequency_mhz"], 5500)
        self.assertEqual(row["at_ms"], 99_880)
        self.assertEqual(row["security"], {
            "protocols": ["rsn"], "akms": ["PSK"], "pmf": "disabled", "complete": True,
        })
        self.assertEqual(skipped, {"stale": 1, "unparsed": 1})
        verdict, reasons = wifi.assess(
            self.policy[MONITORED], row["bssid"], wifi.validate_security(row["security"]),
        )
        self.assertEqual((verdict, reasons), ("warning", ["unexpected_akm", "pmf_not_required"]))

    def test_privacy_only_is_flagged_without_claiming_wep_and_default_suites_are_decoded(self):
        privacy_only = wifi.iw_security(["\tcapability: ESS Privacy (0x0011)"])
        self.assertEqual(privacy_only, {
            "protocols": ["legacy_privacy"], "akms": [], "pmf": "unknown", "complete": False,
        })
        verdict = wifi.assess(
            self.policy[MONITORED], "02:00:00:00:10:01", wifi.validate_security(privacy_only),
        )
        self.assertEqual(verdict, ("warning", ["privacy_without_recognized_security"]))
        wapi = wifi.iw_security(["\tcapability: ESS Privacy (0x0011)", "\tWAPI:"])
        self.assertEqual(wapi["protocols"], ["unknown"])
        implied = wifi.iw_security([
            "\tRSN:\t * Version: 1",
            "\t\t * Authentication suites: IEEE 802.1X (default)",
        ])
        self.assertEqual(implied["akms"], ["IEEE 802.1X"])
        self.assertTrue(implied["complete"])

    def test_cache_tolerates_duplicate_ssid_and_counts_conflicting_scoped_names(self):
        block = [
            "BSS 02:00:00:00:10:01(on wlan0)", "  freq: 2412.0", "  last seen: 1 ms ago",
            f"  SSID: {MONITORED}", f"  SSID: {MONITORED}",
        ]
        rows = list(wifi.cache_rows(block, self.policy, 100, 30))
        self.assertEqual(len(rows), 1)
        skipped = {}
        rows = list(wifi.cache_rows(block + ["  SSID: Outside scope"], self.policy, 100, 30, skipped))
        self.assertEqual(rows, [])
        self.assertEqual(skipped, {"unparsed": 1})

    def test_cache_only_invokes_the_read_only_dump(self):
        with patch.object(wifi.subprocess, "run") as run:
            report = wifi.read_cache(self.policy, "wlan-lab", 30_000)
            self.assertEqual(run.call_args.args[0], ["iw", "dev", "wlan-lab", "scan", "dump"])
            self.assertTrue(run.call_args.kwargs["check"])
            self.assertEqual(report["source"], "kernel_scan_cache")
            self.assertIsNone(report["coverage"])
            self.assertEqual(report["cache"], {"max_age_ms": 30_000, "skipped_stale": 0, "skipped_unparsed": 0})
        with self.assertRaisesRegex(ValueError, "invalid Linux interface name"):
            wifi.read_cache(self.policy, "--help", 30_000)


if __name__ == "__main__":
    unittest.main()
