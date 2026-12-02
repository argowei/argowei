import shutil
import struct
import tempfile
import unittest
from pathlib import Path

from scripts import neighbor_probe_summary as summary


class NeighborProbeSummaryTests(unittest.TestCase):
    def test_counts_only_unambiguous_frames(self):
        report = summary.summarize(["1\t\n", "2\t\n", "\t135\n", "\t136\n", "\t135,136\n", "1\t135\n"])
        self.assertEqual(
            report,
            {
                "schema_version": 1,
                "arp_requests": 1,
                "arp_replies": 1,
                "ndp_solicitations": 1,
                "ndp_advertisements": 1,
                "ambiguous_frames": 2,
            },
        )

    def test_rejects_non_capture_before_starting_decoder(self):
        with tempfile.TemporaryDirectory() as directory:
            capture = Path(directory) / "not-a-capture"
            capture.write_bytes(b"not capture data")
            with self.assertRaisesRegex(ValueError, "uncompressed PCAP"):
                summary.analyze(capture)

    @unittest.skipUnless(shutil.which("tshark"), "requires TShark")
    def test_decodes_an_offline_arp_request(self):
        # One synthetic broadcast ARP request for a documentation address.
        frame = bytes.fromhex(
            "ffffffffffff0200000000010806"
            "0001080006040001020000000001c0000201"
            "000000000000c0000202"
        )
        pcap_header = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
        record_header = struct.pack("<IIII", 1, 0, len(frame), len(frame))
        with tempfile.TemporaryDirectory() as directory:
            capture = Path(directory) / "arp-request.pcap"
            capture.write_bytes(pcap_header + record_header + frame)
            report = summary.analyze(capture)
        self.assertEqual(report["arp_requests"], 1)
        self.assertEqual(report["ambiguous_frames"], 0)


if __name__ == "__main__":
    unittest.main()
