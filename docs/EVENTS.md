# Events

Events are timestamped facts about the network: a device appeared, went
offline, got a name. They are stored in the `events` table and shown on the
dashboard's **Timeline**. Unlike the audit log, which records what *users* did,
events record what Argowei *observed*.

The types and payloads below are defined in code
(`crates/argowei-core/src/events.rs`), so a payload can only be recorded with
the type it belongs to. This page is the reference for anyone reading the API
or the table directly.

## Versioning

Every event stores the `schema_version` of its type's payload. Adding an
optional field keeps the version. Renaming or removing a field, or changing
what a field means, bumps it, and older events keep their old version and
shape. Check `(type, schema_version)` before interpreting a payload.

## Types

| Type | Version | Severity | When |
|---|---|---|---|
| `device.discovered` | 1 | info | A MAC address is seen for the first time. |
| `device.online` | 1 | info | A device answers again after being marked offline. |
| `device.offline` | 1 | info | A device missed enough scans, for long enough (see presence). |
| `device.named` | 1 | info | The name shown for a device changed. |
| `scan.completed` | 1 | info | A port scan finished; its result is stored. |
| `scan.failed` | 1 | info | A port scan ended without a result (failed, timed out, cancelled). |
| `port.opened` | 1 | warning | A port is open that the previous scan (same device and profile) saw closed. |
| `port.closed` | 1 | info | A port the previous scan saw open is no longer open. |
| `service.changed` | 1 | info | A port stayed open but reports another service, product or version. |

### `device.discovered` (v1)

| Field | Type | Meaning |
|---|---|---|
| `interface` | string | Interface the scan ran on. |
| `scan_id` | integer | The ARP scan (`discovery_scans.id`) that saw the device. |
| `ip` | string | IPv4 address it answered from. |
| `baseline` | boolean | Learned silently during the interface's baseline (no alert). |

### `device.online` (v1)

| Field | Type | Meaning |
|---|---|---|
| `interface` | string | Interface the scan ran on. |
| `scan_id` | integer | The ARP scan that saw it again. |
| `ip` | string | IPv4 address it answered from. |
| `last_seen_before` | RFC 3339 timestamp | When it was last seen before going offline. |

### `device.offline` (v1)

| Field | Type | Meaning |
|---|---|---|
| `interface` | string | Interface the device was last seen on. |
| `last_seen` | RFC 3339 timestamp | Its last sighting. |
| `missed_scans` | integer | Completed scans on that interface after `last_seen` through the deciding scan. |
| `silent_for_secs` | integer | Seconds between `last_seen` and the decision. |
| `policy.offline_after_missed_scans` | integer | Policy in force: scans to miss. |
| `policy.offline_after_secs` | integer | Policy in force: minimum silence in seconds. |

In **Timeline**, expand **Offline evidence** to compare the recorded count and
silence with the two minimums saved on that event. Both must be met. A zero
time minimum leaves only the scan count as a constraint. For example, 89
seconds falls short of a 90-second minimum even if enough scans were missed.
The view reports missing figures and flags values below the recorded minimums.
It never fills gaps with today's settings.

This comparison uses the event payload. It cannot verify the underlying
observations or establish that a device physically left the network. For
independently labelled traces, see [Presence replay](PRESENCE-REPLAY.md).

### `device.named` (v1)

| Field | Type | Meaning |
|---|---|---|
| `from` | string | The previous name (the MAC address before any source named it). |
| `to` | string | The new name. |
| `source` | `dhcp` \| `mdns` \| `netbios` \| `rdns` | Where the new name comes from. |
| `answers` | array of `{source, name}` | Every source's current answer. |

### `scan.completed` (v1)

| Field | Type | Meaning |
|---|---|---|
| `scan_id` | integer | The scan; full result at `GET /api/scans/{scan_id}`. |
| `profile` | `quick` \| `service` \| `full` | The scan profile. |
| `target` | string | The address that was scanned. |
| `open_ports` | array of integers | Open TCP ports found, ascending. |
| `duration_secs` | number | nmap's run time in seconds. |

### `scan.failed` (v1)

| Field | Type | Meaning |
|---|---|---|
| `scan_id` | integer | The scan. |
| `profile` | `quick` \| `service` \| `full` | The scan profile. |
| `target` | string | The address it was meant to scan. |
| `outcome` | `failed` \| `timed_out` \| `cancelled` | How it ended. |
| `error` | string | What went wrong, in words. |

### `port.opened` and `port.closed` (v1)

Only ports both scans looked at count; see "Comparing scans" in the technical
reference.

| Field | Type | Meaning |
|---|---|---|
| `scan_id` | integer | The scan that noticed the change. |
| `previous_scan_id` | integer | The scan it was compared with. |
| `target` | string | The address that was scanned. |
| `protocol` | string | `tcp` (or `udp`). |
| `port` | integer | The port. |
| `service` | `{service, product, version}` | What runs there, from the scan that saw it open; fields may be null. |

### `service.changed` (v1)

| Field | Type | Meaning |
|---|---|---|
| `scan_id`, `previous_scan_id`, `target`, `protocol`, `port` | | As for `port.opened`. |
| `before` | `{service, product, version}` | What the previous scan reported. |
| `after` | `{service, product, version}` | What this scan reports. |

## Reading the timeline

```bash
curl 'http://localhost:8000/api/events?limit=50' -b cookies.txt
curl 'http://localhost:8000/api/events?device=7&type=device.offline' -b cookies.txt
curl 'http://localhost:8000/api/events?from=2026-01-01T00:00:00Z&severity=warning' -b cookies.txt
curl  http://localhost:8000/api/events/types -b cookies.txt
```

Filters: `device` (id), `type`, `severity`, `from` and `to` (RFC 3339,
inclusive, on `occurred_at`), `limit` (1-200, default 50). The response is
`{ items, next_before, truncated }`, newest first. Every item has an opaque
`cursor`:

- **Older events:** pass `next_before` as `before`.
- **Newer events** (polling): pass the newest item's `cursor` as `after`. If
  `truncated` is true, more new events exist than `limit`; reload from the top
  instead of prepending.

The API orders events by writer transaction ID and then row ID. It withholds
newer rows while an earlier transaction could still commit an event in this
database. This keeps late commits ahead of the polling cursor. A long-running
writer can delay newer rows.

On a shared PostgreSQL server, the API first identifies active transactions
in other databases. A second statement reads the page and its visibility
boundary from one fresh snapshot. A sibling that committed during the lookup
can no longer hide a previously visible row. Only positively identified
sibling transactions are excluded. An unknown transaction, including one
that started between the two statements, may delay newer entries until the
next poll. This costs one additional query per page.
