# Passive Wi-Fi observations

This local prototype compares advertised Wi-Fi security with an explicit
per-SSID baseline. It reads a recording or existing Linux BSS cache entries.
The report groups repeated observations by access point and security profile.
The same access point can advertise different profiles during a recording.

## Run the synthetic replay

From the repository root:

```sh
python3 scripts/wifi_observations.py replay \
  docs/evidence/wifi.synthetic-policy.json \
  docs/evidence/wifi.synthetic-replay.json \
  --reference docs/evidence/wifi.synthetic-reference.json
```

The [expected report](evidence/wifi.synthetic-report.json) separates all four
cases. The known AP matches the baseline. A previously unknown AP with the
same allowed security receives a notice. A third AP advertises an unapproved
authentication suite and optional Protected Management Frames (PMF), which
produce a warning. A fourth has insufficient security metadata. The replay
also includes a declared outage and an undeclared interval.

## Read a Linux Wi-Fi cache

Provide a private policy file for your own SSIDs. Put it outside the checkout
if it contains real network identifiers. Supply the intended observation
adapter explicitly:

```sh
python3 scripts/wifi_observations.py cache /path/to/private-policy.json \
  --interface wlan-lab
```

This runs `iw dev <interface> scan dump`, which reads the kernel's existing
BSS cache. The default freshness limit is 30 seconds. The command does not
trigger a scan, change modes or channels, or send frames. Cache records may
come from work done independently by the operating system. An empty cache,
missing timestamps and inaccessible drivers can leave the result empty or
unavailable. The cache cannot establish the amount of time a frequency was
monitored, so the report returns `coverage: null`. Its `cache` field instead
counts monitored-SSID entries left out because they exceeded the freshness
limit (`skipped_stale`) or lacked a usable BSSID, frequency or age
(`skipped_unparsed`). An empty report with nonzero counts means the network was
present but not assessed. The parser accepts both whole-MHz `freq` lines and
the kHz-suffixed form printed by iw 5.9 and later. It was checked read-only
against iw 6.17 on one associated WPA2 network.

The input schema is versioned. The policy lists monitored UTF-8 SSIDs, their
approved BSSIDs, permitted authentication suites and whether PMF is required.
The replay supplies relative millisecond timestamps, one frequency per
nonoverlapping observation window, and the decoded security advertisement for
each scoped observation. The report uses epoch milliseconds for cache
observations and relative milliseconds for replay. Unlisted SSIDs, raw
frames and Wi-Fi client identifiers are absent from its output.

## Evidence and evaluation

The warning concerns the *advertised security policy*. It can be raised by an
open advertisement, explicit WEP evidence in a replay, legacy WPA, a decoded
authentication suite outside the
allowed set or an explicitly weaker PMF configuration. A BSSID absent from the
baseline yields a notice when the other evidence matches. Missing or
unrecognized security fields yield an inconclusive result unless an observed
field independently establishes a downgrade. AP ownership and client
association require separate evidence.

For cache input, the Privacy bit without a recognizable RSN, WPA, OSEN or
WAPI element is reported as `privacy_without_recognized_security`. This is
consistent with WEP. The cache text can also omit elements or fail to decode
an alternative security format. The parser accepts whole MHz frequencies,
including the current `.0` display format. A fractional MHz entry is counted
as unparsed.

Reference episodes can label one BSSID and frequency as benign or weakened
over a time interval. The evaluator counts at most one false alarm per benign
episode. Its denominator is the sum of benign AP observation time, intersected
with the reported observation windows on those frequencies. Weakening episodes
with coverage are scored for detection. An episode without coverage is
unobserved. Detection delay in the replay is the interval from the reference
onset to the first qualifying observation. It excludes processing and delivery
latency. The synthetic fixture exercises these definitions and provides no
estimate of field performance.

Run the regression checks with:

```sh
python3 -m unittest scripts.tests.test_wifi_observations
```
