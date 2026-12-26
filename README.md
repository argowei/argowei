<p align="center">
  <img src="docs/assets/argowei-owl.png" alt="Argowei owl" width="100">
</p>
<h1 align="center">Argowei</h1>
<p align="center">Self-hosted network inventory, service history and presence measurement.</p>
<p align="center">
  <a href="https://argowei.github.io/">Interactive demo</a> ·
  <a href="docs/DEPLOYMENT.md">Deployment</a> ·
  <a href="#research-and-reproducibility">Reproduce an experiment</a>
</p>

Argowei records devices on configured LAN interfaces and helps operators
investigate changes. The [browser demo](https://argowei.github.io/) uses
[synthetic data](https://github.com/argowei/argowei.github.io/tree/main/demo).
Select the most recent bar to see a port change, open the build server and
compare its two recorded scans.

[![Network overview with synthetic events, trust levels and discovery outcomes](docs/assets/dashboard-synthetic.png)](https://argowei.github.io/)

## What you can investigate

- **Which devices need review?** Filter by presence, type, group or trust. Inspect the naming and classification evidence before setting an override.
- **What changed?** Explore events over 24 hours or seven days, compare recorded scans, review alerts and export a [Markdown summary](docs/TECHNICAL-REFERENCE.md#overview-and-reports).
- **What can this server see?** Compare recorded presence with current neighbor-cache and TCP evidence in the topology. A LAN host has a limited view of peer traffic. Hostnames and ARP responses alone cannot establish identity.

Rust handles collection, the authenticated API and the CLI. PostgreSQL stores
the observations and their history. The Angular dashboard reads from the API.
See the [architecture](docs/ARCHITECTURE.md) for the boundaries between them.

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
- [Field study plan](docs/PRESENCE-FIELD-STUDY.md) defines how to evaluate physical devices and account for missing labels.
- [Passive Wi-Fi observations](docs/WIFI-OBSERVATIONS.md) compare advertised security with an explicit policy using a synthetic replay or the existing Linux cache.

## Contributing

Read the [contributing guide](https://github.com/argowei/.github/blob/main/CONTRIBUTING.md) or [open an issue](https://github.com/argowei/argowei/issues). The project is licensed under [MIT](LICENSE).
