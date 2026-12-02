"""Count neighbor-discovery frames in an existing, approved lab capture."""

import argparse
import json
import stat
import subprocess
import sys
import tempfile
from pathlib import Path


MAX_CAPTURE_BYTES = 64 * 1024 * 1024
CAPTURE_MAGIC = {
    bytes.fromhex(value)
    for value in ("a1b2c3d4", "d4c3b2a1", "a1b23c4d", "4d3cb2a1", "0a0d0d0a")
}
COUNTERS = {
    ("1", ""): "arp_requests",
    ("2", ""): "arp_replies",
    ("", "135"): "ndp_solicitations",
    ("", "136"): "ndp_advertisements",
}
DISPLAY_FILTER = "(arp.opcode == 1 || arp.opcode == 2 || icmpv6.type == 135 || icmpv6.type == 136)"


def summarize(rows):
    counts = dict.fromkeys(COUNTERS.values(), 0)
    counts["ambiguous_frames"] = 0
    for row in rows:
        fields = tuple(row.rstrip("\r\n").split("\t"))
        if len(fields) != 2:
            raise ValueError("unexpected TShark field output")
        counts[COUNTERS.get(fields, "ambiguous_frames")] += 1
    return {"schema_version": 1, **counts}


def analyze(capture):
    metadata = capture.stat()
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > MAX_CAPTURE_BYTES:
        raise ValueError("capture must be a regular file of at most 64 MiB")
    with capture.open("rb") as source:
        if source.read(4) not in CAPTURE_MAGIC:
            raise ValueError("expected an uncompressed PCAP or PCAPNG file")

    # Retain decoder field output on disk while running. Only aggregate
    # counters leave this function, even on a large capture.
    with tempfile.TemporaryFile(mode="w+t", encoding="utf-8") as fields:
        subprocess.run(
            [
                "tshark", "-n", "-r", str(capture.resolve()), "-Y", DISPLAY_FILTER,
                "-T", "fields", "-E", "separator=/t", "-E", "occurrence=a",
                "-e", "arp.opcode", "-e", "icmpv6.type",
            ],
            stdout=fields,
            check=True,
            timeout=60,
        )
        fields.seek(0)
        return summarize(fields)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", type=Path, help="existing uncompressed PCAP or PCAPNG")
    arguments = parser.parse_args()
    try:
        report = analyze(arguments.capture)
    except FileNotFoundError as error:
        print(f"neighbor_probe_summary: missing capture or TShark: {error}", file=sys.stderr)
        return 1
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(f"neighbor_probe_summary: {error}", file=sys.stderr)
        return 1
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
