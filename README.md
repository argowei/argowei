# Argowei

<p align="center">
  <img src="docs/assets/argowei-owl.png" alt="Argowei owl" width="150">
</p>

<p align="center"><strong>Know what is on your network. Understand what changed.</strong></p>

Argowei is a self-hosted network inventory for homelabs and private infrastructure. It discovers devices on a local network, keeps their history, and helps you review unfamiliar devices from a web dashboard. The project is in active early development.

| Available today | Planned direction |
| --- | --- |
| ARP discovery, device inventory, naming, labels, groups, and trust levels | Vulnerability analysis (CVE matching, hardening checks) |
| Nmap port scans with fixed profiles, scan diffing, and scheduled scans | DNS and network intelligence |
| Presence history, new-device alerts, an event timeline, and audit log | Policy enforcement through controlled infrastructure |

Argowei only observes the networks and interfaces you configure. ARP replies and hostnames are not proof of device identity, and a normal LAN host cannot see all traffic between other devices.

The application has four Rust crates: `argowei-core` holds device and name
models, `argowei-collector` sends ARP requests, resolves names and runs nmap
port scans, `argowei-api` persists scans and events and serves the authenticated
HTTP API, and `argowei-cli` exposes interface discovery and manual scans.
PostgreSQL stores the inventory, scan and event history; the Angular dashboard
presents them. Measurement and persistence stay apart: the collector touches the
network and the API touches the database, never both. The
[architecture](docs/ARCHITECTURE.md) explains why.

## Preview

![Argowei device inventory showing five synthetic lab devices](docs/assets/dashboard-synthetic.png)

Screenshot of the running dashboard with [synthetic demo data](docs/demo-data.sql).

## Get started

Choose a setup in the [deployment guide](docs/DEPLOYMENT.md). Docker Compose uses host networking for LAN discovery and is intended for Linux. It serves a production frontend build on <http://localhost:4200>, with `/api` proxied to the backend on port 8000. The API applies pending database migrations at startup. On first launch, it logs a setup token for the initial admin account.

Discovery is disabled until you configure an interface. The [technical reference](docs/TECHNICAL-REFERENCE.md#scheduled-discovery) shows the settings and required permissions.

## Documentation

- [Architecture](docs/ARCHITECTURE.md) — the crates, how data flows, and why only one of them writes to the database
- [Deployment](docs/DEPLOYMENT.md) — installation and network setup
- [Threat model](docs/THREAT-MODEL.md) — trust boundaries, controls and deployment limits
- [Technical reference](docs/TECHNICAL-REFERENCE.md) — discovery, port scans, authentication, data model, and development checks
- [Events](docs/EVENTS.md) — the timeline event types and their payloads

## Research and reproducibility

Argowei's presence policy infers device state from completed scans and elapsed
time. Published evidence includes synthetic traces and a controlled measurement
on a virtual Ethernet bridge. The lab protocol defines how to evaluate the
policy with independent reference labels in other environments.

- [Synthetic scenarios](docs/PRESENCE-EVALUATION.md) compare the production rule with three baselines.
- [Threshold sweep](docs/PRESENCE-SWEEP.md) reports both types of classification error and departure outcomes for the parameter grid.
- [Trace replay](docs/PRESENCE-REPLAY.md) measures duration-weighted errors, delay, and censored departures on irregular observations.
- [Lab protocol](docs/PRESENCE-LAB.md) describes independent labels, provenance, and database-backed export.
- [Controlled Docker bridge experiment](docs/PRESENCE-BRIDGE-LAB.md) records real ARP observations against independent virtual link states.

## Contributing

Read the [contributing guide](https://github.com/argowei/.github/blob/main/CONTRIBUTING.md) or [open an issue](https://github.com/argowei/argowei/issues). The project is licensed under [MIT](LICENSE).
