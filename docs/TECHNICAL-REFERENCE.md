# Technical reference

Implementation details, configuration, and development commands for Argowei. For choosing a deployment, see [Deployment](DEPLOYMENT.md).

## Local development

Follow [Deployment](DEPLOYMENT.md) to choose a setup. The API applies pending
database migrations at startup. The dashboard is available at
<http://localhost:4200> and the API at <http://localhost:8000/api>.

To run the API locally, start Postgres and then the backend:

```bash
docker compose up -d db
cargo run -p argowei-api
```

Then start the frontend in a separate terminal:

```bash
cd frontend
npm install
npm start
```

After sign-in, the first keyboard stop on a fresh page is **Skip to main content**.
Opening another view moves focus to the main content at the top. In-place
filter changes preserve focus. Back and Forward use the previous scroll offset
once the view loads. Changing data or viewport size can shift items at that offset.
Tab titles identify the view without including device names or search terms.

When a refresh reorders the inventory, keyboard focus follows the device
link. If that device leaves the results, focus moves to the next surviving
link in the previous order, then falls back to a preceding link. If no
previous link remains, focus returns to **Search** or the mobile **Filters**
button. A refresh leaves a newly focused control alone.

The dashboard lists devices at `/devices` (search, filter by status, trust and
group, sortable columns, refreshed every 10 seconds) and shows a device's
profile at `/devices/<id>`. The editor tracks changes to the label, notes, group,
device type and trust level. Switching to **Scans** or **Risk** keeps the draft in memory.
Leaving the profile while signed in asks whether to keep editing or discard the
changes. A pending save delays navigation until it succeeds. If the save fails,
the editor stays open with the draft.

The dashboard requests the browser's standard reload or close warning while
edits are pending. Browsers can suppress this warning, especially on mobile.
Sign-out and session expiry clear the editor without a prompt. Argowei does
not store drafts in browser storage or send them to the server before **Save**.

Frontend tests run with Vitest:

```bash
cd frontend
npm test -- --watch=false
```

Run the CLI:

```bash
cargo run -p argowei-cli -- about
cargo run -p argowei-cli -- interfaces
```

## Overview and reports

After authentication, `/overview` displays the current inventory, latest discovery
outcome per interface and a rolling event window. The activity panel requests
one page of up to 200 [events](EVENTS.md) and groups the returned rows by
occurrence time. The API pages in transaction order, so a partial page can
omit events from any interval. Both the chart and the Markdown report flag
partial results. Use the timeline to page through older records.

Open **Latest changes** and choose **Since last review** to check changes
independently of the chart period. The first review starts with the latest
five records. **Mark as reviewed** saves the newest displayed timeline
position and the review time for this account in this browser. It leaves
alerts, trust levels and reports unchanged. **Undo review** restores the
previous position while you stay on the overview.

Subsequent reviews use the event cursor so late commits with earlier
timestamps remain visible. A scan summary is omitted when the list shows
the corresponding port or service changes. For more than 200 records, use
**Load older changes** until you reach the previous review. The list stays
fixed while paging. Events arriving after that snapshot appear on the next
review. If the saved position is invalid, **Reset review** starts over.

The 24-hour view has twelve two-hour intervals. The seven-day view uses seven
24-hour intervals, even across daylight saving changes. The browser clock sets
the inclusive query endpoints. Each internal boundary belongs to the interval
starting there. The chart displays local times and the report uses UTC.
A zero count says nothing about whether discovery ran successfully.

The overview refreshes once a minute while visible. Select an interval to
pause the window and inspect its events. **Clear & resume** fetches a fresh
snapshot. The navigation alert count refreshes independently. **Export report**
saves inventory counts and activity for the entire displayed period, even
when a single bar is selected. It requires both datasets and includes no
device names, addresses, notes or event payloads. The separate inventory JSON
export includes device identifiers, filter settings (including search text)
and sort order.

## Reviewing filtered devices

**Needs review** selects devices whose trust level is unknown or suspicious.
The inventory and its profile links carry the same status and trust filters.
Use **Needs review** or **Filtered devices** above the profile to return to the
current matching set. A saved trust change can remove the device from that
set. The empty review message requires a successful inventory refresh and no
additional filters.

Inventory and profile links accept at most one recognized value each for
`status` and `trust`. Search text, group, type and sort order are omitted from
those URLs and reset when you leave the list. Individual filter buttons remain
available when the filter panel is collapsed. From a device profile, select
**Devices** in the sidebar to open the full inventory.

## ARP discovery

```bash
cargo run -p argowei-cli -- interfaces
cargo build -p argowei-cli
sudo ./target/debug/argowei scan eth0
```

Requires root or `CAP_NET_RAW` on Linux. Scans the interface's first IPv4
network, limited to /22 through /32. Requests are paced at up to 100 per
second, followed by a three-second response window. Transport errors fail
the scan. Results currently go to the terminal only.

ARP replies are unauthenticated; a missing reply does not prove a device is
offline.

## Scheduled discovery

The API can scan interfaces on an interval and store the results in
`devices` / `device_addresses`. It is off until interfaces are configured:

```bash
ARGOWEI_DISCOVERY_INTERFACES=eth0,wlan0   # comma-separated; empty = disabled
ARGOWEI_DISCOVERY_INTERVAL_SECS=300       # 30-86400
ARGOWEI_DISCOVERY_TIMEOUT_SECS=3          # response window, 1-60
```

The API process needs raw-socket rights (`CAP_NET_RAW`, e.g.
`sudo setcap cap_net_raw+ep target/debug/argowei-api` for local development;
in Docker the backend needs host networking plus `cap_add: [NET_RAW]`). Without
them each scan logs an error naming the missing capability and is retried at
the next interval; the API keeps running.

## Presence and analysis

A device is marked offline only after it missed `ARGOWEI_OFFLINE_AFTER_MISSED_SCANS`
(default 3) consecutive scans of the interface that last saw it **and**
`ARGOWEI_OFFLINE_AFTER_SECS` (default 900) have passed since it was last seen.
Both are required so a scanning gap (API down) cannot mark everything offline
after one miss. Failed scans are not scans and never count as misses.

### Choosing the thresholds

Set the two thresholds together. Raising either can reduce false offline
states while extending the time a departed device appears online. At a regular
five-minute scan interval, three consecutive misses already imply at least
15 minutes of silence. The time threshold can bind at shorter intervals.

Use the [synthetic threshold sweep](PRESENCE-SWEEP.md) to compare settings
under modeled conditions and the [lab protocol](PRESENCE-LAB.md) to measure
the trade-off on your own network.

The **Discovery** page shows the latest completed or failed attempt on each
interface, the last successful sighting count, and any ongoing failure streak.
Refreshing the page's status reads the authenticated `GET /api/discovery/status`
snapshot. The snapshot resets on restart. The attempt history is persisted in
`scan_attempts`.

`is_online` is only the current view. The evidence is kept for analysis:

| Table | Content |
|---|---|
| `discovery_scans` | every completed scan: interface, method, time, hosts seen |
| `scan_attempts` | completed, failed and skipped attempts; completed rows link to `discovery_scans` |
| `device_sightings` | which device answered in which scan, from which IP |
| `events` | `device.discovered`, `device.online`, `device.offline` with the evidence in `payload` (missed scans, silence, policy) |

A device that did not answer is the absence of a sighting for a scan that ran.
Examples:

```sql
-- Share of scans in the last 7 days in which each device answered.
SELECT d.mac_address,
       round(100.0 * count(sg.scan_id) / NULLIF(max(t.total), 0), 1) AS answered_pct
FROM devices d
CROSS JOIN (SELECT count(*) AS total FROM discovery_scans
            WHERE interface = 'eth0' AND scanned_at > now() - interval '7 days') t
LEFT JOIN device_sightings sg ON sg.device_id = d.id
     AND sg.scan_id IN (SELECT id FROM discovery_scans
                        WHERE interface = 'eth0' AND scanned_at > now() - interval '7 days')
WHERE d.last_seen_interface = 'eth0'
GROUP BY d.mac_address ORDER BY answered_pct;

-- Online/offline transitions per device, oldest first.
SELECT d.mac_address, e.occurred_at, e.type, e.payload
FROM events e JOIN devices d ON d.id = e.device_id
WHERE e.type LIKE 'device.%' ORDER BY d.mac_address, e.occurred_at;
```

`device.discovered` is the first online period's start. Devices recorded
before presence tracking existed are not marked offline until seen again.
No new probes are sent for any of this: presence is derived from the scans
already running.

Attempt journaling begins with migration `0011`; earlier completed scans have
no matching attempt row. A database outage cannot be persisted to that same
database and is reported only through logs and the transient status endpoint.
The [lab export protocol](PRESENCE-LAB.md) describes how to turn recorded
attempts into replay input with independent labels.

Re-scans only move `last_seen` forward. A device that changes IP keeps its
old address row. When an IP moves to a different device, the newest `last_seen`
identifies the current holder and both rows are kept.

### Historical discovery retention

The maintenance command previews eligible observation counts using the API's
database settings. An explicit `--apply` prunes old completed scans, their
sightings and journal entries, and standalone failed or skipped attempts.
Timestamps equal to the cutoff stay outside the requested cleanup window.
The latest completed scan on each interface and scans that can still count
toward an online device's next offline transition are protected.
Administrative events and current inventory remain available.

```bash
cargo run --locked -p argowei-api -- retention --before 2026-10-01T00:00:00Z
cargo run --locked -p argowei-api -- retention --before 2026-10-01T00:00:00Z --apply
```

For Docker, use `docker compose exec backend /app/argowei-api retention` with
the same flags. Run the migrated API first. Each cleanup batch commits with
its audit count and may leave other concurrently locked rows for a later
invocation. Export research windows before cleanup. The lab exporter refuses
windows that may overlap pruned evidence on their interface.
Cleanup and completed scans coordinate at the transaction boundary. A completed
scan that arrives within pruned completed history is rejected. Outside that
window, a reply older than a device's `last_seen` is kept as evidence and leaves
its current presence unchanged.

## Authentication

All `/api` routes except `/api`, `/api/health`, `/api/auth/status`,
`/api/auth/setup` and `/api/auth/login` require a session cookie.

On first start, with no admin account, the API logs a one-time setup token:

```text
WARN no admin account yet; first-run setup token: <token>
```

Create the admin once with it (password: 12-128 bytes):

```bash
curl -X POST http://localhost:8000/api/auth/setup \
  -H 'Content-Type: application/json' \
  -d '{"setup_token":"<token>","username":"admin","password":"<password>"}'
```

Sessions last `ARGOWEI_SESSION_TTL_HOURS` (default 24). Set
`ARGOWEI_COOKIE_SECURE=true` when serving over HTTPS. Repeated failed logins
are delayed with exponential backoff (capped at 5 minutes).

The dashboard redirects to `/setup` on a fresh install (paste the token from
the server log) and to `/login` otherwise. An expired session sends you back
to the login page and returns you to where you were afterwards.

## Inventory export

The **Devices** page can **Export JSON** for the current filter and sort.
The versioned local download records when the dashboard loaded the snapshot
and when it was exported, flags a snapshot retained after a failed refresh,
and preserves original observation timestamps. It includes IP and MAC
addresses and omits operator notes. This is an inventory snapshot; the
[lab protocol](PRESENCE-LAB.md) defines the independent input required for
evaluating presence accuracy.

## Device labels and notes

`PATCH /api/devices/{id}` sets a user label and free-text notes:

```bash
curl -X PATCH http://localhost:8000/api/devices/1 -b cookies.txt \
  -H 'Content-Type: application/json' \
  -d '{"label":"Wohnzimmer TV","notes":"Samsung, hinter dem Schrank"}'
```

Labels are trimmed, single-line and at most 64 characters; notes are trimmed
and at most 2000 characters. A missing field is left unchanged; `null` or a
blank value clears it. `name` keeps what discovery derived and is never
changed by a user; `display_name` is the label if set, otherwise `name`.
Discovery never overwrites a label or notes. Changes are audit-logged with the
before/after values.

## Groups and trust levels

Devices can be classified, nothing is enforced yet (that is the policy
engine's job). Eight system groups are seeded: Unassigned, Trusted, Servers,
Guest, IoT, Kids, Quarantine and Blocked. Each stores its default behavior as data in
`defaults` (for example `{"internet": "allow", "lan": "block"}`) for the
policy engine to consume later. System groups cannot be renamed or deleted,
but their description and defaults can be tuned; custom groups can be
created, renamed and deleted (a group that still has devices cannot be
deleted).

```bash
curl http://localhost:8000/api/groups -b cookies.txt
curl -X POST http://localhost:8000/api/groups -b cookies.txt \
  -H 'Content-Type: application/json' -d '{"name":"Labor","defaults":{"internet":"allow"}}'
curl -X PATCH http://localhost:8000/api/devices/1 -b cookies.txt \
  -H 'Content-Type: application/json' -d '{"group_id":4,"trust_level":"restricted"}'
```

Every device is in exactly one group; new devices start in **Unassigned** (a
device can be moved back there by its id, `group_id: null` is rejected). It
also has one trust level: `trusted`, `normal`, `restricted`, `unknown`
(default for new devices) or `suspicious`. Discovery never changes either.
Changes are audit-logged, group changes with the group names.

## Device review score

Open **Risk** on a device profile to inspect the saved trust level, the
signals that affected its score and any gaps in the observations. Match the
scan IDs to the entries under **Scans**. All assessment times are in UTC.
The tab reads a snapshot when opened and on **Refresh**. Refresh after
changes elsewhere. When port evidence expires, the tab hides the old score
until the next read. Pending edits on **Overview** do not affect the score.

With an active session, `GET /api/devices/{id}/risk` computes a review score
from one read-only database snapshot. Reading it starts no scans and adds
no history entries. Scores never change access decisions. The response
includes `evaluated_at`, the current trust level, effective `weights`, signed
contributions, measurement gaps and up to two completed scan IDs with
start and finish times, newest first.

| Signal | Default points | Evidence |
| --- | ---: | --- |
| `unknown_device` | +20 | The current trust level is `unknown`. |
| `unknown_vendor` | +15 | A valid, globally administered unicast MAC has no match in the bundled registry. |
| `new_open_port` | +20 | At least one port changed from explicitly closed to open on the same protocol and address. |
| `manually_trusted` | −20 | The user set the trust level to `trusted`. |

These are heuristic priorities. Add each signal once and clamp the sum to
0–100. The default maximum is 55. A low score can reflect missing evidence.
Keep manual labels such as `suspicious` visible when interpreting the score.
Invalid and locally administered MACs contribute no vendor points.

The port comparison uses the latest two completed scans of this device.
A failed attempt supplies no replacement measurement. The score requires
an explicit previous port state. The general scan diff can use scan coverage
when a port row is absent. Here, a newly observed open port with an absent
or ambiguous previous state contributes only to `ports.uncompared`.

The newer result and the latest observation of its IPv4 address each
expire after 24 hours. This is a review window. The earlier scan is a
baseline and may be older, so the exact time of a change is unknown.
The address must have been observed by the start of the baseline and still
be the device's unique latest IPv4 address. If another device held it after
the first sighting, a retained sighting must place this device back at that
address after the competing observation and by the start of the baseline.
If retention removed that evidence, the comparison is unavailable. These
observations cannot prove continuous ownership between sightings.

Use `ports_expire_at` as an upper bound. Changes to trust, address history
or completed scans can affect the next read sooner. Inspect `gaps` and
`unavailable_reason` when the required observations are missing.

### Configuring rule weights

Open **Risk → Rule weights** to inspect all four rules for this assessment.
The dashboard marks disabled rules as **Off**. **Contributing signals** lists
only the rules that actually added or subtracted points. The demo uses the
defaults.

Set `ARGOWEI_RISK_WEIGHTS` in the API environment, the Compose `.env` file
or `/etc/argowei/argowei.env` for systemd. To disable the manufacturer rule
and give a confirmed port opening 30 points, use this environment file entry.

```dotenv
ARGOWEI_RISK_WEIGHTS='{"unknown_vendor":0,"new_open_port":30}'
```

The value is a JSON object. Its keys are `unknown_device`, `unknown_vendor`,
`new_open_port` and `trusted_discount`. Supply unsigned integers from 0 to
255. The scorer subtracts `trusted_discount` for `manually_trusted`. A zero
disables the rule and leaves the underlying observations intact. Omitted
keys retain their defaults. An unset or blank value restores all defaults.
Invalid JSON, repeated or unknown keys and out-of-range values prevent startup.

Restart the API or recreate the Compose backend after changes. Reopen
**Risk** or choose **Refresh** to read the new policy. Keep the returned
`weights` with the signed `contributions` when comparing observations across
deployments. The same observations can produce different totals under
different weights.

### Assessment history

In **Risk**, expand **Assessment history** to load saved assessments. Each row
shows the event, UTC time, trust level and score. Select a row to inspect
the evidence and rule weights used at that time. **Older** and **Newer**
move through five entries at a time. **Refresh** reloads the current score
and any open history, returning to the newest entries.

With an active session, `GET /api/devices/{id}/risk/history` returns the
latest 50 saved assessments across all event reasons for one device,
newest ID first. The response contains
`limit` and `items`. A known device with no snapshots has an empty list.
An unknown device returns HTTP 404.

Each item has an `id`, a `reason`, a `schema_version` (currently 1) and a
`review` with the same fields as the current assessment. Read its
`evaluated_at`, signed contributions, gaps, weights and scan IDs together.
Changing the weights or retiring a signal leaves earlier assessments intact.
New event reasons can use the same schema. The dashboard labels unfamiliar
reasons **Other event** and keeps their assessments readable. An unsupported
schema version or a different device ID still prevents display of the list.
Snapshots exclude addresses, labels, notes, service details and raw XML.
Deleting a device also removes its snapshots.

**First discovery** (`device_discovered`) captures the first assessment
when discovery adds a new device, including during the learning period.
`review.discovery.scan_id` identifies the discovery scan and
`review.discovery.observed_at` records the first sighting. The assessment
time can be later. The reference remains if retention removes the raw
sighting. At discovery there is no port comparison. Only the saved trust
level and available manufacturer evidence can contribute points.

Existing devices receive no retroactive assessment. Repeat sightings,
address changes and returns after an absence do not recreate an initial
entry. A saved trust change (`trust_changed`)
or a completed port scan (`scan_completed`) triggers an assessment even if
the total stays the same. Failed and cancelled scans supply no measurement.
The API processes first assessments in batches of at most 128 devices.
If a snapshot or batch fails, it logs a warning and can still commit the
underlying event. This bounded history can have gaps.

Use the current endpoint for decisions. Later sightings, address reassignment,
expiry and configuration changes can change the next live score without
creating a separate history entry. When live evidence expires, the
dashboard hides the current score but keeps historical records readable.

## Device type

Each device gets a type (`smartphone`, `laptop`, `server`, `iot`, `printer`,
`router` or `unknown`) inferred by a rule-based classifier in
`argowei-core::device_type`. It is a pure function: the same signals always give
the same answer, and it returns every rule that fired with its weight, so the
dashboard can show *why* a device was called a printer. Signals are the
manufacturer (from the MAC), a private MAC address, the hostname, open ports and
mDNS service types. Evidence for one type combines like independent witnesses
(`1 - Π(1 - w)`), never reaches certainty (capped at 95 %) and is ignored below
30 %, which yields `unknown`. A signal kind counts once per type.

Today only the manufacturer and the MAC kind are known; hostnames, open ports
and mDNS feed in as those sources arrive. Devices recorded earlier start as
`unknown` and are classified the next time a scan sees them.

The inference and the user's decision are stored separately, so re-classifying
on every scan never overwrites a manual choice:

```bash
# set a manual type; null goes back to the automatic guess
curl -X PATCH http://localhost:8000/api/devices/1 -b cookies.txt \
  -H 'Content-Type: application/json' -d '{"type_override":"printer"}'
```

`GET /api/devices` returns `device_type` (the type to show), `type_source`
(`manual` or `inferred`), `type_override` and `inferred` (`device_type`,
`confidence`, `evidence`). The classifier is a heuristic; MAC addresses and
hostnames can be wrong or spoofed.

## Alerts for new devices

When a device appears that Argowei has never seen, it raises exactly one alert
(`device.new`, severity `warning`); the database enforces the "exactly one".
Alerts have a life cycle, `open` → `acknowledged` → `resolved` (an open alert
can also be resolved directly), and every step is audit-logged.

A fresh install would otherwise alert for every device already on the network,
so each interface has a **baseline**: devices found in its first scan are
learned silently, and so are devices found within the next
`ARGOWEI_BASELINE_WINDOW_SECS` (default `0`, meaning only the first scan; e.g.
`86400` keeps learning for a day so devices that were asleep during the first
scan do not alert). A newly added interface gets its own baseline. The
dashboard shows a banner while the baseline is pending or still learning, and a
badge with the open alerts in the navigation.

```bash
curl 'http://localhost:8000/api/alerts?status=active' -b cookies.txt   # active (default) | open | acknowledged | resolved | all
curl http://localhost:8000/api/alerts/status -b cookies.txt            # counts + baseline state
curl -X POST http://localhost:8000/api/alerts/1/acknowledge -b cookies.txt
curl -X POST http://localhost:8000/api/alerts/1/resolve -b cookies.txt
```

New-device alerts carry `suggested_actions`. **Acknowledge** leaves the alert
active. **Resolve** closes it. Neither changes device trust. Both remain
available for an open alert after the device leaves the inventory.

**Trust** and **Restrict** set the device's trust level and then resolve the
alert. Network access stays unchanged. Expand **Unavailable actions** to see
why an action such as **Block** or **Quarantine** cannot run.

The two writes are separate. The dashboard requests resolution only after
the device response confirms the expected ID and trust level. If that first
request times out, check the device profile before retrying. If the trust level
was saved but resolution is unconfirmed, use **Resolve** to retry only the
second step. Each request has a ten-second timeout. A timeout does not tell
you whether the server committed a change.

**Active** includes open and acknowledged alerts. The navigation badge counts
only open alerts. The dashboard checks the first page every 15 seconds.
**List updated** gives the local time of the last successful first-page read.
Use **Refresh** to check it immediately. List requests time out after 10 seconds.

**Load more** pauses automatic list updates while you read older alerts. The
counts continue to refresh independently. **Show latest** replaces the list
and resumes polling once the first page loads successfully. If the request
fails, the older pages stay visible. Acknowledging an alert updates its row.
Resolving it removes only that row from **Active**. Both actions preserve the
pause and loaded pages. Keyboard focus follows the next alert or, at the end,
the preceding one. If the loaded pages are empty, choose **Load more** when
available or **Show latest** to check for new alerts. Switching views starts a
fresh list.

## Device names

A device is called by its MAC address until a source names it. Four sources are
asked, each on its own and each answer is kept:

| Source | How | Typically answers |
|---|---|---|
| `dhcp` | a dnsmasq lease file (`ARGOWEI_DHCP_LEASES_FILE`), by MAC | every device that sent a hostname |
| `mdns` | a unicast PTR query to the device's port 5353 | Apple devices, Linux with Avahi, printers, TVs |
| `netbios` | a node status request to the device's port 137 | Windows and Samba hosts |
| `rdns` | a PTR query to your router's DNS server | whatever the router learned from DHCP |

When sources disagree the order is **DHCP, mDNS, NetBIOS, reverse DNS**; the
chosen name is the device's `name` and `name_source`, and `names` lists every
source's answer. A **label you set always wins** and is never touched by
discovery. The router's own domain is dropped (`iPhone.fritz.box` is `iPhone`),
and names that say nothing (`localhost`, an address spelled out) or contain
control characters are discarded. A changed name is recorded as a
`device.named` event.

Lookups are cheap by design: a device is asked once it is new, then again after
`ARGOWEI_HOSTNAME_REFRESH_SECS` (default 3600), and sooner (a sixth of that)
while it has no name. They run after the scan has been stored, in a step of
their own, on at most `ARGOWEI_HOSTNAME_CONCURRENCY` threads with a
`ARGOWEI_HOSTNAME_TIMEOUT_MS` limit per query, so a resolver that fails, times
out or crashes can never fail a discovery run. A device without mDNS refuses at
once, so it costs one round trip.

```bash
ARGOWEI_HOSTNAME_SOURCES=dhcp,mdns,netbios,rdns   # any subset; empty turns lookups off
ARGOWEI_DNS_SERVER=192.168.178.1                  # router; default: local servers in /etc/resolv.conf
ARGOWEI_DHCP_LEASES_FILE=/var/lib/misc/dnsmasq.leases
```

To see what your own devices answer, without a scan:

```bash
cargo run -p argowei-cli -- resolve 192.168.178.1 192.168.178.37 --dns-server 192.168.178.1
```

Queries only go to private, link-local or loopback addresses. A reverse lookup
reveals which addresses exist, so DNS servers taken from `resolv.conf` are used
only if they are on the local network; a public resolver is used only if you set
it explicitly. Names come from the network and any device can claim any name:
treat them as labels, not identity. IPv6 is not covered yet.

## Port scans

A device's **Scans** tab starts an nmap scan of its current IPv4 address and
shows the result. Three profiles are defined in code; the client only picks one:

| Profile | Ports | Extra | Time limit |
|---|---|---|---|
| `quick` | 100 most common TCP ports | | 2 min |
| `service` | 1000 most common TCP ports | service and version detection (`-sV --version-light`) | 10 min |
| `full` | all 65535 TCP ports | | 30 min |

nmap runs **unprivileged** (`--unprivileged -sT`, TCP connect scans): it needs no
capabilities, and OS detection, which needs raw packets, is not offered. It is
started without a shell, with a fixed argument vector and an empty environment
apart from `PATH`. Only private and link-local addresses are scanned (RFC 1918,
169.254/16, fc00::/7, fe80::/10); `ARGOWEI_SCAN_ALLOWED_RANGES` can narrow that
further. Anything else is refused with `422`, as is a device without a known
IPv4 address. One scan per device can be active at a time (`409` otherwise);
`ARGOWEI_SCAN_CONCURRENCY` scans run at once and the rest wait in the queue.
A scan that exceeds its time limit (or `ARGOWEI_SCAN_MAX_SECS`) is killed and
stored as `timed_out`; a cancelled one is killed at once. Scans cut off by a
restart are marked `failed` at the next start.

```bash
curl -X POST http://localhost:8000/api/devices/7/scans -b cookies.txt \
     -H 'Content-Type: application/json' -d '{"profile":"quick"}'   # 202 + the queued scan
curl http://localhost:8000/api/scans/1 -b cookies.txt                 # status, ports
curl http://localhost:8000/api/devices/7/scans -b cookies.txt         # history, newest first
curl -X POST http://localhost:8000/api/scans/1/cancel -b cookies.txt
```

**Comparing scans.** Each scan can be compared with another completed scan of
the same device (`GET /api/scans/{id}/diff?against={other}`; without `against`,
the previous completed scan): ports opened, ports closed, and services whose
name, product or version changed. A comparison only counts ports *both* scans
looked at; nmap reports exactly which ports it probed, so a port found by a full
scan but outside an earlier quick scan's 100 ports is listed as *not comparable*
instead of "opened", and a profile mismatch is flagged. Versions are only
compared when both scans identified the software (`service` profile). After
every completed scan, the API compares it with the previous completed scan of
the same device and profile and records `port.opened` (severity `warning`),
`port.closed` and `service.changed` events; the first scan of a device records
none.

Results are evidence, not proof: firewalls, rate limiting and sleeping devices
hide ports. nmap's own XML is kept with each scan (`scans.raw_xml`). Starting and
cancelling are audit-logged; outcomes appear on the timeline as `scan.completed`
and `scan.failed`. For a local run, install nmap (`ARGOWEI_NMAP_PATH` if it is
not on `PATH`); the API container image includes it.

## Scheduled scans

The **Schedules** page (`/api/scan-schedules`) runs port scans regularly: a
cron expression (`minute hour day month weekday`, e.g. `0 3 * * *`), a profile,
and a target: one device, every device of a group (as it is at run time), or
all devices. Expressions are evaluated in the server's time zone (`TZ`, e.g.
`Europe/Berlin`; the API image includes the time zone data). A schedule may run
at most every 15 minutes; anything more frequent, invalid or never matching is
refused with `422`, and the form previews the next runs.

- **Restarts:** schedules and their next run are stored. A run that was due
  while the server was down or asleep (more than two minutes late) is skipped,
  not replayed: no burst of scans after downtime.
- **No overlap:** a run is skipped while the schedule's previous scans are
  still queued or running.
- **Spread out:** each run starts after a random delay of up to a tenth of its
  interval (at most a minute), and all scans share the global
  `ARGOWEI_SCAN_CONCURRENCY` limit with scans started by hand.
- **Same rules as manual scans:** every device goes through the same address
  check and one-scan-per-device rule; devices without a scannable address are
  left out.
- **Audit:** creating, editing and deleting a schedule is logged with the user;
  the scans a schedule starts are logged with the actor `system`, and each scan
  records its `schedule_id`.

```bash
curl -X POST http://localhost:8000/api/scan-schedules -b cookies.txt \
     -H 'Content-Type: application/json' \
     -d '{"name":"Nightly","cron":"0 3 * * *","profile":"quick","target":{"kind":"group","id":2}}'
curl -X PATCH http://localhost:8000/api/scan-schedules/1 -b cookies.txt \
     -H 'Content-Type: application/json' -d '{"enabled":false}'
curl 'http://localhost:8000/api/scan-schedules/preview?cron=0%203%20*%20*%20*' -b cookies.txt
```

## Event timeline

What Argowei observed (devices discovered, online, offline, named) is recorded
as typed, versioned events and shown on the dashboard's **Timeline**, with
filters by device, type, severity and time. Read them with `GET /api/events`
(cursor pagination that stays complete while events are written). Types,
payload schemas and the API are described in [EVENTS.md](EVENTS.md).

## Audit log

Logins, logouts, setup and every other state-changing request are recorded in
the append-only `audit_log` table (enforced by database triggers). Read it
with `GET /api/audit-log` (filters: `actor`, `action`, `from`, `to`; cursor
pagination via `before` and `limit`).

## Backend checks

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

Collector tests use fake channels and require no network access or root.
API integration tests need Postgres and a `DATABASE_URL` (each test creates
its own database), e.g. `DATABASE_URL=postgres://argowei:argowei@localhost:5432/argowei`
with `docker compose up db`.

The dependency checks run `cargo deny --locked check advisories` for the
Linux amd64 and arm64 dependency graph and `npm audit --audit-level=high`
in `frontend/`. The [Cargo audit configuration](../deny.toml) records the
temporary exception for Chrono's maintenance advisory.

## Test coverage

The Backend and Frontend GitHub Actions runs upload `backend-coverage` and
`frontend-coverage` artifacts. Each contains an HTML report for inspecting
individual lines and an `lcov.info` file for other tools. Backend coverage
includes the PostgreSQL integration tests. Frontend coverage includes
application TypeScript, including files that the tests do not import, and
excludes specs and test helpers. The presence examples and their experiment
artifacts are checked in separate steps.

To produce the reports locally, install `cargo-llvm-cov` and the Rust
`llvm-tools` component and set `DATABASE_URL` for the test database as above.
Use Node.js 24 for the frontend report.

```bash
mkdir -p target/coverage
cargo llvm-cov --workspace --locked --lcov --output-path target/coverage/lcov.info
cargo llvm-cov report --locked --html --output-dir target/coverage
(cd frontend && npm ci && npm test -- --watch=false --coverage)
```

Open `target/coverage/html/index.html` for Rust and
`frontend/coverage/frontend/index.html` for Angular.

## Database migrations

Schema changes are plain SQL files in `migrations/`, embedded in the API
binary and applied before it serves requests. To add a new migration file,
install `sqlx-cli` and run:

```bash
sqlx migrate add describe_the_change
```

Cargo rebuilds the API when `migrations/` changes. For manual inspection or repair, run
`sqlx migrate info` or `sqlx migrate run` against the intended database.


## Passive neighbor snapshots

`argowei neighbors` reads Linux's IPv4 and IPv6 neighbor cache through
iproute2. It sends no packets. Use the offline mode for saved JSON snapshots
from the same host and network namespace.

```bash
argowei neighbors
argowei neighbors --input current.json --previous baseline.json
```

Save inputs with `ip -j neigh show` and record their collection times
separately. The JSON report preserves interface, address family, and kernel
states. `probe_state_entries` counts distinct observations in the kernel's
`PROBE` state. It is not a count of packets or remote probe attempts.
Unresolved entries are kept with an empty MAC field, and stale entries
remain cache observations. [IPv6 Neighbor Discovery, RFC 4861](https://www.rfc-editor.org/rfc/rfc4861.html#section-7.3)

The comparison reports a changed mapping when the same IP and interface
each have one valid MAC in both snapshots and those MACs differ. Multiple
valid MACs in current input are reported as conflicting evidence. These
signals warrant investigation, since a legitimate address reassignment can
also change a mapping. The tool does not update inventory presence or
classify a change as proven spoofing. Keep raw IP and MAC addresses private
unless the data has been reviewed for publication.

## Topology and live inventory

The signed-in `GET /api/observations` endpoint serves evidence for configured
discovery interfaces in the server's network namespace. The topology links
devices to their last recorded discovery interface and shows when they were
seen. It does not derive connections between third-party devices.

After **Open in inventory**, browser Back restores the interface, search
and selected device when still available. The graph fetches current evidence
and finds the device's page again, even if the screen width or sort order
has changed. The dashboard keeps up to eight topology visits in memory per
signed-in session. Browser history stores an opaque visit key. The search
and selection stay in memory and never enter the topology URL.
Opening Topology from the menu, reloading or signing in again starts fresh.

With Linux and iproute2 available (included in the API container), Argowei
reads the neighbor cache, default routes and established local TCP sockets.
These reads do not send probes or change the interface. A default-route
gateway label requires a matching neighbor IP and MAC on the same interface.
For multipath routes, Argowei checks each `nexthops` entry that contains
both `dev` and `gateway`. It can label several gateways. It does not
resolve standalone next-hop IDs or infer which gateway carried a connection.

A TCP count is the number of local sockets whose peer matches a cached
neighbor and whose local address is assigned to the observation interface.
This association does not identify the path taken by the socket. A
stale cache entry does not confirm that a device is online.

`GET /api/observations` reports which inputs the server could read and
decode in `sources`. An empty table counts as a successful read.

| Field | Required input |
|---|---|
| `neighborCache` | Neighbor table |
| `ipv4DefaultRoutes` | IPv4 default routes |
| `ipv6DefaultRoutes` | IPv6 default routes |
| `tcpSessions` | Local interface addresses and established TCP sockets |

Without a neighbor snapshot, `checkedAt` is null and only recorded
discovery is available. Otherwise, Devices and Topology mark the feed
**Partial** when a route family or TCP counts are unavailable. A gateway
observed in the other family remains visible. A false `gateway` flag
cannot rule out a route in a missing table. A device's `tcpSessions` is
null if either the neighbor cache or the TCP inputs are unavailable.
Zero means the server found no matching sessions in the available data.

The response contains evidence for inventory devices, not raw socket
endpoints or unknown neighbors. When iproute2 or a live source is
unavailable, the dashboard can still show recorded discovery. The static
demo uses synthetic observations and has no access to the visitor's network.
