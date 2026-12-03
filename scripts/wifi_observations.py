"""Review Wi-Fi security advertisements from a replay or an existing Linux cache."""

import argparse
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import time
from bisect import bisect_left, bisect_right
from pathlib import Path


MAX_INPUT = 8 * 1024 * 1024
BSSID = re.compile(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", re.IGNORECASE | re.ASCII)
BSS_LINE = re.compile(r"^BSS ([0-9a-f:]{17})(?=\s|\(|$)", re.IGNORECASE | re.ASCII)
SSID_ESCAPE = re.compile(rb"\\x([0-9a-fA-F]{2})")
INTERFACE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}")
# iw 5.9 and later append the kHz offset ("freq: 5180.0"); older releases print whole MHz.
FREQUENCY = re.compile(r"^\s*freq: (\d+)(?:\.0)?\s*$", re.MULTILINE | re.ASCII)
LAST_SEEN = re.compile(r"^\s*last seen: (\d+) ms ago\s*$", re.MULTILINE | re.ASCII)
AKMS = {
    "IEEE 802.1X",
    "PSK",
    "FT/IEEE 802.1X",
    "FT/PSK",
    "IEEE 802.1X/SHA-256",
    "PSK/SHA-256",
    "TDLS/TPK",
    "SAE",
    "FT/SAE",
    "IEEE 802.1X/SUITE-B",
    "IEEE 802.1X/SUITE-B-192",
    "FT/IEEE 802.1X/SHA-384",
    "FILS/SHA-256",
    "FILS/SHA-384",
    "FT/FILS/SHA-256",
    "FT/FILS/SHA-384",
    "OWE",
    "FT/PSK/SHA-384",
    "PSK/SHA-384",
    "SAE-EXT-KEY",
    "FT/SAE-EXT-KEY",
    "OSEN",
    "DPP",
}
AKM_LIST = re.compile(
    "|".join(re.escape(suite) for suite in sorted(AKMS, key=lambda suite: (-len(suite), suite)))
)


def integer(value, *, minimum=0, maximum=None):
    if type(value) is not int or value < minimum or (maximum is not None and value > maximum):
        raise ValueError("invalid integer")
    return value


def array(value):
    if not isinstance(value, list):
        raise ValueError("expected an array")
    return value


def object_value(value):
    if not isinstance(value, dict):
        raise ValueError("expected an object")
    return value


def load(path):
    if not stat.S_ISREG(path.stat().st_mode):
        raise ValueError("input must be a regular file")
    with path.open("rb") as stream:
        raw = stream.read(MAX_INPUT + 1)
    if len(raw) > MAX_INPUT:
        raise ValueError("input exceeds 8 MiB")
    data = object_value(json.loads(raw))
    if type(data.get("schema_version")) is not int or data["schema_version"] != 1:
        raise ValueError("expected schema_version 1")
    return data


def bssid(value):
    if not isinstance(value, str) or not BSSID.fullmatch(value):
        raise ValueError("invalid BSSID")
    value = value.lower()
    if int(value[:2], 16) & 1 or value == "00:00:00:00:00:00":
        raise ValueError("BSSID must be a nonzero individual address")
    return value


def ssid(value):
    if not isinstance(value, str) or not 1 <= len(value.encode("utf-8")) <= 32:
        raise ValueError("SSID must have 1–32 UTF-8 bytes")
    return value


def suites(values):
    result = set()
    for value in array(values):
        if not isinstance(value, str) or value not in AKMS:
            raise ValueError("unrecognized authentication suite")
        result.add(value)
    return result


def policies(document):
    configured = {}
    for value in array(document["networks"]):
        network = object_value(value)
        name = ssid(network["ssid"])
        approved = {bssid(address) for address in array(network["approved_bssids"])}
        allowed = suites(network["allowed_akms"])
        require_pmf = network["require_pmf"]
        if name in configured or not approved or not allowed or type(require_pmf) is not bool:
            raise ValueError("each policy needs a unique SSID, approved BSSIDs, allowed AKMs and a PMF setting")
        configured[name] = (approved, allowed, require_pmf)
    if not configured:
        raise ValueError("configure at least one monitored SSID")
    return configured


def validate_security(value):
    value = object_value(value)
    protocols = set(array(value["protocols"]))
    advertised = suites(value["akms"])
    pmf = value["pmf"]
    complete = value["complete"]
    standalone = {"open", "wep", "legacy_privacy", "unknown"}
    if not protocols or protocols - (standalone | {"rsn", "wpa"}):
        raise ValueError("invalid advertisement protocol")
    if len(protocols) > 1 and protocols & standalone:
        raise ValueError("a standalone security protocol must appear alone")
    if pmf not in {"required", "capable", "disabled", "unknown"} or type(complete) is not bool:
        raise ValueError("invalid security evidence")
    if protocols & standalone and (advertised or pmf != "unknown"):
        raise ValueError("standalone protocols cannot contain RSN security evidence")
    if complete and (protocols & {"unknown", "legacy_privacy"} or ("rsn" in protocols and not advertised)):
        raise ValueError("a complete observation must identify its advertised security")
    return protocols, advertised, pmf, complete


def assess(policy, address, security):
    approved, allowed, require_pmf = policy
    protocols, advertised, pmf, complete = security
    weakened = []
    if "open" in protocols:
        weakened.append("open_network")
    if "wep" in protocols:
        weakened.append("legacy_wep")
    if "legacy_privacy" in protocols:
        weakened.append("privacy_without_recognized_security")
    if "wpa" in protocols:
        weakened.append("legacy_wpa")
    if advertised - allowed:
        weakened.append("unexpected_akm")
    if "rsn" in protocols and require_pmf and pmf in {"capable", "disabled"}:
        weakened.append("pmf_not_required")

    if weakened:
        severity = "warning"
        reasons = weakened
    elif not complete or (require_pmf and pmf == "unknown"):
        severity = "inconclusive"
        reasons = ["incomplete_security_evidence"]
    else:
        severity = "expected"
        reasons = []
    if address not in approved:
        reasons.append("unapproved_bssid")
        if severity == "expected":
            severity = "notice"
    return severity, reasons


def monitoring_plan(document):
    windows = {}
    previous_end = 0
    missing = 0
    totals = {"observed_ms": 0, "gap_ms": 0}
    by_frequency = {}
    # Offsets are relative to one recording and intervals are half-open.
    for value in array(document["windows"]):
        entry = object_value(value)
        name = entry["id"]
        start = integer(entry["start_ms"])
        end = integer(entry["end_ms"], minimum=start + 1)
        frequency = integer(entry["frequency_mhz"], minimum=1, maximum=100000)
        state = entry["state"]
        if not isinstance(name, str) or not name or name in windows or start < previous_end:
            raise ValueError("windows must have unique IDs and ascending, nonoverlapping intervals")
        if state not in {"observed", "gap"}:
            raise ValueError("windows need an observed or gap state")
        windows[name] = (start, end, frequency, state)
        counter = "observed_ms" if state == "observed" else "gap_ms"
        elapsed = end - start
        totals[counter] += elapsed
        by_frequency.setdefault(frequency, {"observed_ms": 0, "gap_ms": 0})[counter] += elapsed
        missing += start - previous_end
        previous_end = end
    if not windows:
        raise ValueError("replay needs at least one observation window")
    return windows, {
        **totals,
        "undeclared_ms": missing,
        "frequencies": [
            {"frequency_mhz": frequency, **durations}
            for frequency, durations in sorted(by_frequency.items())
        ],
    }


def summarize(configured, rows, *, source, coverage, warning_times=None):
    inventory = {}
    for value in rows:
        row = object_value(value)
        name = ssid(row["ssid"])
        if name not in configured:
            continue
        address = bssid(row["bssid"])
        frequency = integer(row["frequency_mhz"], minimum=1, maximum=100000)
        at = integer(row["at_ms"])
        security = validate_security(row["security"])
        protocols, akms, pmf, complete = security
        severity, reasons = assess(configured[name], address, security)
        if warning_times is not None and severity == "warning":
            warning_times.setdefault((name, address, frequency), []).append(at)
        # Repeated advertisements keep their count and range. Different
        # security advertisements from the same AP remain distinct.
        key = (tuple(sorted(protocols)), tuple(sorted(akms)), pmf, complete)
        variants = inventory.setdefault((name, address), {})
        evidence = variants.setdefault(key, {
            "security": {"protocols": sorted(protocols), "akms": sorted(akms), "pmf": pmf, "complete": complete},
            "first_seen_ms": at,
            "last_seen_ms": at,
            "frequencies_mhz": set(),
            "observations": 0,
            "assessment": severity,
            "reasons": reasons,
        })
        evidence["first_seen_ms"] = min(evidence["first_seen_ms"], at)
        evidence["last_seen_ms"] = max(evidence["last_seen_ms"], at)
        evidence["frequencies_mhz"].add(frequency)
        evidence["observations"] += 1

    access_points = []
    for (name, address), variants in sorted(inventory.items()):
        observed = [
            {**entry, "frequencies_mhz": sorted(entry["frequencies_mhz"])}
            for _, entry in sorted(variants.items())
        ]
        access_points.append({
            "ssid": name,
            "bssid": address,
            "approved": address in configured[name][0],
            "advertisements": observed,
        })
    advertisements = [entry for ap in access_points for entry in ap["advertisements"]]
    return {
        "schema_version": 1,
        "source": source,
        "coverage": coverage,
        "summary": {
            "access_points": len(access_points),
            "warning_advertisements": sum(row["assessment"] == "warning" for row in advertisements),
            "inconclusive_advertisements": sum(row["assessment"] == "inconclusive" for row in advertisements),
        },
        "access_points": access_points,
    }


def replay(configured, document, reference=None):
    windows, coverage = monitoring_plan(document)
    rows = []
    for value in array(document["observations"]):
        row = object_value(value)
        at = integer(row["at_ms"])
        frequency = integer(row["frequency_mhz"], minimum=1, maximum=100000)
        window = windows.get(row["window"])
        if window is None:
            raise ValueError("observation references an undeclared window")
        start, end, planned_frequency, state = window
        if at < start or at >= end or frequency != planned_frequency or state != "observed":
            raise ValueError("observation falls outside its observed window")
        rows.append(row)
    warning_times = {} if reference is not None else None
    report = summarize(
        configured, rows, source="replay", coverage=coverage, warning_times=warning_times,
    )
    if reference is not None:
        report["evaluation"] = evaluate_reference(configured, windows, warning_times, reference)
    return report


def evaluate_reference(configured, windows, warning_times, reference):
    covered = {}
    for start, end, frequency, state in windows.values():
        if state == "observed":
            starts, ends = covered.setdefault(frequency, ([], []))
            starts.append(start)
            ends.append(end)
    for times in warning_times.values():
        times.sort()

    results = []
    metrics = {"detected": 0, "missed": 0, "false_alarms": 0, "clear": 0, "unobserved": 0}
    exposure = 0
    previous_ends = {}
    for value in array(reference["episodes"]):
        row = object_value(value)
        name = ssid(row["ssid"])
        address = bssid(row["bssid"])
        frequency = integer(row["frequency_mhz"], minimum=1, maximum=100000)
        start = integer(row["start_ms"])
        end = integer(row["end_ms"], minimum=start + 1)
        label = row["label"]
        key = (name, address, frequency)
        if name not in configured or label not in {"benign", "weakened"} or start < previous_ends.get(key, 0):
            raise ValueError("episodes need a monitored SSID, a valid label and ordered, nonoverlapping intervals")
        previous_ends[key] = end

        starts, ends = covered.get(frequency, ([], []))
        left = bisect_right(ends, start)
        right = bisect_left(starts, end)
        observed = sum(min(end, ends[i]) - max(start, starts[i]) for i in range(left, right))
        times = warning_times.get(key, [])
        first = bisect_left(times, start)
        warned = first < len(times) and times[first] < end
        latency = None
        if not observed:
            outcome = "unobserved"
        elif label == "benign":
            exposure += observed
            outcome = "false_alarms" if warned else "clear"
        else:
            outcome = "detected" if warned else "missed"
            if warned:
                latency = times[first] - start
        metrics[outcome] += 1
        results.append({
            "ssid": name, "bssid": address, "frequency_mhz": frequency,
            "start_ms": start, "end_ms": end, "label": label,
            "observed_ms": observed, "outcome": outcome, "latency_ms": latency,
        })
    return {
        **metrics,
        "benign_ap_observation_ms": exposure,
        "false_alarms_per_benign_ap_hour": (
            round(metrics["false_alarms"] * 3_600_000 / exposure, 6) if exposure else None
        ),
        "episodes": results,
    }


def iw_blocks(lines):
    block = None
    for line in lines:
        if line.startswith("BSS "):
            if block is not None:
                yield block
            match = BSS_LINE.match(line)
            block = (match[1], []) if match else None
        elif block is not None:
            block[1].append(line.rstrip("\r\n"))
    if block is not None:
        yield block


def parse_akms(text):
    text = text.upper().strip()
    # iw names the implied suite of an RSN or WPA element that omits its list.
    if text.endswith(" (DEFAULT)"):
        text = text[: -len(" (DEFAULT)")]
    found = set()
    while text:
        match = AKM_LIST.match(text)
        if not match or (match.end() < len(text) and not text[match.end()].isspace()):
            return found, False
        found.add(match[0])
        text = text[match.end():].lstrip()
    return found, bool(found)


def iw_security(lines):
    protocols = set()
    advertised = set()
    pmf = "unknown"
    parsed = {}
    section = None
    ambiguous = False
    for raw in lines:
        line = raw.strip()
        if line.startswith(("RSN:", "WPA:")):
            section = line.split(":", 1)[0].lower()
            protocols.add(section)
        elif not line.startswith("*"):
            section = None
        elif section and line.startswith("* Authentication suites:"):
            current, complete = parse_akms(line.split(":", 1)[1])
            advertised.update(current)
            parsed[section] = parsed.get(section, True) and complete
        elif section == "rsn" and line.startswith("* Capabilities:"):
            bits = re.search(r"\(0x([0-9a-f]+)\)", line, re.IGNORECASE)
            if bits:
                flags = int(bits[1], 16)
                if flags & 0x40 and not flags & 0x80:
                    ambiguous = True
                    continue
                observed = "required" if flags & 0x40 else "capable" if flags & 0x80 else "disabled"
                if pmf != "unknown" and observed != pmf:
                    ambiguous = True
                pmf = observed
    if not protocols:
        capabilities = [line for line in lines if line.lstrip().startswith("capability:")]
        bits = re.search(r"\(0x([0-9a-f]+)\)", capabilities[0], re.IGNORECASE) if len(capabilities) == 1 else None
        alternate_security = any(line.lstrip().startswith(("OSEN:", "WAPI:")) for line in lines)
        if bits and not alternate_security:
            # Privacy without a decoded security element is compatible with WEP.
            # The cache text alone cannot rule out other formats or missing elements.
            protocols = {"legacy_privacy"} if int(bits[1], 16) & 0x10 else {"open"}
        else:
            protocols = {"unknown"}
    if ambiguous:
        pmf = "unknown"
    return {
        "protocols": sorted(protocols),
        "akms": sorted(advertised),
        "pmf": pmf,
        "complete": protocols == {"open"} or (
            not ambiguous and all(parsed.get(kind) for kind in protocols)
        ),
    }


def cache_rows(lines, configured, checked_at_ms, max_age_ms, skipped=None):
    """Yield fresh, scoped cache entries; count scoped entries that are left out."""
    if skipped is None:
        skipped = {}
    for address, block in iw_blocks(lines):
        names = set()
        for line in block:
            text = line.lstrip()
            if not text.startswith("SSID: "):
                continue
            try:
                raw = SSID_ESCAPE.sub(
                    lambda match: bytes.fromhex(match[1].decode("ascii")), text[6:].encode("utf-8")
                )
                names.add(raw.decode("utf-8"))
            except UnicodeError:
                continue
        if not names.intersection(configured):
            continue
        if len(names) != 1:
            skipped["unparsed"] = skipped.get("unparsed", 0) + 1
            continue
        name = next(iter(names))
        metadata = "\n".join(block)
        frequency = FREQUENCY.search(metadata)
        age = LAST_SEEN.search(metadata)
        try:
            address = bssid(address)
            if not frequency or not age:
                raise ValueError("missing frequency or age")
            integer(int(frequency[1]), minimum=1, maximum=100000)
        except ValueError:
            skipped["unparsed"] = skipped.get("unparsed", 0) + 1
            continue
        if int(age[1]) > max_age_ms:
            skipped["stale"] = skipped.get("stale", 0) + 1
            continue
        yield {
            "ssid": name, "bssid": address, "frequency_mhz": int(frequency[1]),
            "at_ms": checked_at_ms - int(age[1]), "security": iw_security(block),
        }


def read_cache(configured, interface, max_age_ms):
    if not INTERFACE.fullmatch(interface):
        raise ValueError("invalid Linux interface name")
    with tempfile.TemporaryFile() as output:
        subprocess.run(
            ["iw", "dev", interface, "scan", "dump"],
            stdout=output, stderr=subprocess.PIPE, timeout=5, check=True,
            env={**os.environ, "LC_ALL": "C"},
        )
        output.seek(0)
        data = output.read(MAX_INPUT + 1)
    if len(data) > MAX_INPUT:
        raise ValueError("cache exceeds 8 MiB")
    skipped = {}
    rows = cache_rows(
        data.decode("utf-8", errors="surrogateescape").splitlines(),
        configured,
        time.time_ns() // 1_000_000,
        max_age_ms,
        skipped,
    )
    report = summarize(configured, rows, source="kernel_scan_cache", coverage=None)
    # An empty report must not look like an absent network when entries were dropped.
    report["cache"] = {
        "max_age_ms": max_age_ms,
        "skipped_stale": skipped.get("stale", 0),
        "skipped_unparsed": skipped.get("unparsed", 0),
    }
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_subparsers(dest="mode", required=True)
    file_mode = mode.add_parser("replay", help="summarize recorded observation windows")
    file_mode.add_argument("baseline", type=Path)
    file_mode.add_argument("observations", type=Path)
    file_mode.add_argument("--reference", type=Path, help="independently labeled replay episodes")
    cache_mode = mode.add_parser("cache", help="read the current Linux Wi-Fi cache")
    cache_mode.add_argument("baseline", type=Path)
    cache_mode.add_argument("--interface", required=True)
    cache_mode.add_argument("--max-age-ms", type=int, default=30_000)
    args = parser.parse_args()
    try:
        baseline = policies(load(args.baseline))
        if args.mode == "replay":
            reference = load(args.reference) if args.reference else None
            report = replay(baseline, load(args.observations), reference)
        else:
            report = read_cache(baseline, args.interface, integer(args.max_age_ms, minimum=1, maximum=300_000))
    except subprocess.CalledProcessError:
        parser.exit(1, "wifi_observations: the selected interface's Wi-Fi cache could not be read\n")
    except (OSError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired) as error:
        parser.exit(1, f"wifi_observations: {error}\n")
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
