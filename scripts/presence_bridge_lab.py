"""Capture an independently labeled presence trace on a disposable Docker LAN."""

import argparse
import hashlib
import json
import os
import socket
import subprocess
import tempfile
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path


def run(*args):
    return subprocess.check_output(args, text=True).strip()


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


def now_ms():
    return time.time_ns() // 1_000_000


def iso(timestamp_ms):
    seconds, milliseconds = divmod(timestamp_ms, 1000)
    return datetime.fromtimestamp(seconds, tz=timezone.utc).replace(
        microsecond=milliseconds * 1000
    ).isoformat(timespec="milliseconds")


def example(name, source, destination, env=None):
    with destination.open("w", encoding="utf-8") as output:
        subprocess.run(
            ["cargo", "run", "--locked", "-q", "-p", "argowei-api", "--example", name, "--", str(source)],
            check=True, env=env, stdout=output,
        )


def record_state(target, state, change=False):
    before = now_ms()
    if change:
        run("docker", "exec", target, "ip", "link", "set", "dev", "eth0",
            "up" if state == "online" else "down")
    flags = run("docker", "exec", target, "cat", "/sys/class/net/eth0/flags")
    after = now_ms()
    if after < before or bool(int(flags, 16) & 1) != (state == "online"):
        raise RuntimeError(f"Could not confirm interface state {state}")
    return {"before_ms": before, "after_ms": after, "state": state}


def make_reference(start, end, events, log):
    return {
        "schema_version": 1, "kind": "lab", "device_id": "bridge-target",
        "start": iso(start), "end": iso(end),
        "source": {
            "description": "Administrative link flags read in the target container",
            "raw_log_sha256": hashlib.sha256(log.read_bytes()).hexdigest(),
            "state_definition": "The target veth interface has the administrative UP flag",
            "completeness": "All link commands and confirmations bracketed on the same host",
        },
        "clock": {
            "offset_ms": 0, "uncertainty_ms": 1,
            "evidence": "Docker target and scanner use the same host CLOCK_REALTIME; brackets include timestamp rounding",
        },
        "events": [
            {
                "id": f"link-{index}",
                "recorded_at": iso((event["before_ms"] + event["after_ms"]) // 2),
                "uncertainty_ms": (event["after_ms"] - event["before_ms"] + 1) // 2 + 1,
                "state": event["state"],
            }
            for index, event in enumerate(events)
        ],
    }


def capture(output, image):
    prefix = "argowei-bridge-lab-" + uuid.uuid4().hex[:10]
    db, target, scanner = (f"{prefix}-{role}" for role in ("db", "target", "scanner"))
    image_id = run("docker", "image", "inspect", "--format", "{{.Id}}", image)
    image_config = json.loads(run("docker", "image", "inspect", image_id))[0]["Config"]
    run("docker", "network", "create", "--internal", "--subnet", "198.18.42.0/29", prefix)
    try:
        run("docker", "run", "-d", "--name", db, "--network", prefix, "--network-alias", "lab-db",
            "-e", "POSTGRES_USER=argowei",
            "-e", "POSTGRES_PASSWORD=bridge-lab", "-e", "POSTGRES_DB=argowei", "postgres:17-alpine")
        for _ in range(30):
            ready = subprocess.run(
                ["docker", "exec", db, "pg_isready", "-h", "127.0.0.1", "-U", "argowei"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            if ready.returncode == 0:
                break
            time.sleep(1)
        else:
            raise RuntimeError("Lab database did not become ready")
        db_network = json.loads(run("docker", "inspect", db))[0]["NetworkSettings"]["Networks"]
        db_address = db_network[prefix]["IPAddress"]
        with socket.create_connection((db_address, 5432), timeout=3):
            pass
        run("docker", "run", "-d", "--name", target, "--network", prefix, "--ip", "198.18.42.4",
            "--cap-drop", "ALL", "--cap-add", "NET_ADMIN", "busybox:1.37", "sleep", "600")
        metadata = json.loads(run("docker", "inspect", target))[0]["NetworkSettings"]["Networks"]
        mac = metadata[prefix]["MacAddress"]
        events = [record_state(target, "online")]
        time.sleep(1)  # Keep the initial reference bracket entirely before the study.

        start = now_ms()
        monotonic_start = time.monotonic()
        run("docker", "run", "-d", "--name", scanner, "--network", prefix, "--cap-drop", "ALL",
            "--cap-add", "NET_RAW", "--security-opt", "no-new-privileges",
            "-e", "POSTGRES_HOST=lab-db", "-e", "POSTGRES_PASSWORD=bridge-lab",
            "-e", "ARGOWEI_DISCOVERY_INTERFACES=eth0", "-e", "ARGOWEI_DISCOVERY_INTERVAL_SECS=30",
            "-e", "ARGOWEI_DISCOVERY_TIMEOUT_SECS=1", "-e", "ARGOWEI_HOSTNAME_SOURCES=",
            "-e", "ARGOWEI_OFFLINE_AFTER_MISSED_SCANS=3", "-e", "ARGOWEI_OFFLINE_AFTER_SECS=90",
            image_id)
        for offset, state in [(45, "offline"), (150, "online")]:
            time.sleep(max(0, monotonic_start + offset - time.monotonic()))
            events.append(record_state(target, state, change=True))
        time.sleep(max(0, monotonic_start + 210 - time.monotonic()))
        end = now_ms()
        if abs((end - start) / 1000 - (time.monotonic() - monotonic_start)) > 0.05:
            raise RuntimeError("Host clock stepped during the study")
        run("docker", "stop", "-t", "3", scanner)

        log = output / "reference-events.json"
        write_json(log, events)
        reference = output / "reference-input.json"
        write_json(reference, make_reference(start, end, events, log))
        labels = output / "reference-labels.json"
        example("presence_reference", reference, labels)
        reference_artifact = json.loads(labels.read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory(prefix="argowei-private-study-") as private:
            study = Path(private) / "study.json"
            write_json(study, {
                "schema_version": 2,
                "dataset": {
                    "id": "docker-bridge-veth-1", "kind": "lab",
                    "description": "One BusyBox container on an isolated Docker bridge",
                    "ground_truth_source": "Independent administrative link checks; see reference-labels.json",
                },
                "policy": {"offline_after_missed_scans": 3, "offline_after_secs": 90},
                "traces": [{
                    "device_id": "bridge-target", "mac_address": mac, "interface": "eth0",
                    "start": iso(start), "end": iso(end),
                    "ground_truth": reference_artifact["ground_truth"],
                    "departure_windows": reference_artifact.get("departure_windows", []),
                }],
            })
            env = dict(os.environ, DATABASE_URL=f"postgres://argowei:bridge-lab@{db_address}:5432/argowei")
            example("presence_export", study, output / "replay-input.json", env)
        example("presence_replay", output / "replay-input.json", output / "replay-report.json")
        write_json(output / "capture.json", {
            "api_image_id": image_id,
            "api_image_revision_label": (image_config.get("Labels") or {}).get(
                "org.opencontainers.image.revision"
            ),
            "postgres_image_id": run("docker", "inspect", "--format", "{{.Image}}", db),
            "target_image_id": run("docker", "inspect", "--format", "{{.Image}}", target),
            "docker_version": run("docker", "version", "--format", "{{.Server.Version}}"),
            "kernel_release": os.uname().release,
            "recorder_checkout_revision": run("git", "rev-parse", "HEAD"),
            "scan_interval_secs": 30, "scan_timeout_secs": 1,
            "states_at_planned_seconds": [[0, "online"], [45, "offline"], [150, "online"]],
            "window_secs": 210,
        })
    finally:
        for resource in (scanner, target, db):
            subprocess.run(["docker", "rm", "-fv", resource], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(["docker", "network", "rm", prefix], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="A new directory for pseudonymous study artifacts")
    parser.add_argument("image", help="Locally built Argowei API image for this checkout")
    arguments = parser.parse_args()
    arguments.output.mkdir()
    capture(arguments.output, arguments.image)


if __name__ == "__main__":
    main()
