# Controlled Docker bridge presence experiment

This integration experiment measured production ARP discovery on one virtual
Linux endpoint. The reference is the target container's administrative link
state, obtained inside that container independently of the scanner. The
experiment exercises the observation, persistence, export, and replay path.
Its scope is one virtual Ethernet interface on one Linux host.

## Protocol

- Start PostgreSQL, the production API image, and a BusyBox target on a new
  internal Docker bridge. The scanner uses only its bridge interface.
- Confirm that the target interface has the `UP` flag, start the observation
  window, bring the target interface down at 45 seconds and up at 150 seconds,
  and end the window at 210 seconds.
- Run discovery at 30-second intervals with a one-second response window.
  Configure the policy to require three misses and 90 seconds of silence.
- Record the host time immediately before each reference command and after
  reading the flags. Use the midpoint with a conservative uncertainty that
  covers the entire bracket and timestamp quantization. The event recorder and
  API share the host realtime clock. The script compares wall and monotonic
  elapsed time before export to screen for a net clock step.
- Stop the scanner, convert reference brackets to known/unknown intervals,
  and run the database exporter and replay. Keep the MAC lookup in a private,
  temporary study file. The published observations use a pseudonymous ID.

[Capture metadata](evidence/presence-bridge-capture.json) records the recorder
checkout, local image IDs, kernel, Docker version, and planned schedule. The
API image was built from application commit `502ce848f80a35cd8823fd6a0dd44923a3beeb0a`.
That build had no source-revision label. The recorder records any supplied OCI
revision label separately from its own checkout.
[Reference events](evidence/presence-bridge-reference-events.json) and
[converter input](evidence/presence-bridge-reference-input.json) retain the
measured brackets. The converter emits
[reference labels](evidence/presence-bridge-reference-labels.json), and the
exporter records [scan outcomes](evidence/presence-bridge-replay-input.json).

## Observed result

On 2026-11-28, seven scans completed over 210 seconds. The target replied
twice before the down interval, missed three completed scans during it, and
replied twice after the interface came up. The reference brackets left
0.450 seconds unlabeled. Before the first reply, the prediction was unknown
for 1.858 seconds of known online time.

| Policy | Online but predicted offline | Offline but predicted online | Bounded delay to confirmed offline prediction |
| --- | ---: | ---: | ---: |
| Three misses and 90 seconds | 1.536 s | 76.513 s | 76.513–76.749 s |
| 90 seconds only | 1.536 s | 76.513 s | 76.513–76.749 s |
| Three misses only | 1.536 s | 76.513 s | 76.513–76.749 s |
| One miss | 1.536 s | 16.508 s | 16.508–16.744 s |

The three stricter policies triggered at the same scan in this trace. The
[replay report](evidence/presence-bridge-replay-report.json) includes the full
confusion durations. The independent down command brackets one departure
between 44.997 and 45.233 seconds after study start. The delay bounds use
that complete window and the first offline prediction at or after its end.
Each method has one bounded outcome, and the exact-delay quantiles have no
observations. A virtual link toggle measures administrative link state for
this setup. Sleeping Wi-Fi behavior, physical-device presence and field
accuracy require separate evidence.

## Reproduce

Replay the committed observation without Docker or a test LAN:

```bash
cargo run --locked -q -p argowei-api --example presence_reference -- \
  docs/evidence/presence-bridge-reference-input.json \
  | diff -u docs/evidence/presence-bridge-reference-labels.json -
cargo run --locked -q -p argowei-api --example presence_replay -- \
  docs/evidence/presence-bridge-replay-input.json \
  | diff -u docs/evidence/presence-bridge-replay-report.json -
```

On a Linux host with a local Docker daemon, Python 3, and Rust/Cargo, record a
new trial from the repository root:

```bash
docker build -f crates/argowei-api/Dockerfile -t argowei-bridge-study \
  --label "org.opencontainers.image.revision=$(git rev-parse HEAD)" .
python3 scripts/presence_bridge_lab.py /tmp/argowei-bridge-study argowei-bridge-study
```

The recorder creates an internal `198.18.42.0/29` bridge and removes its three
containers and bridge after export. Pick a free test host if the subnet is
already allocated. PostgreSQL has no published port; the host exporter uses
the database container's temporary bridge address. Capture times and image
digests are specific to the run.
