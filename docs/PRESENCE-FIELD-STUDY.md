# Physical-device presence study plan

Fill in the plan before collecting evaluation data. Save the dated plan at a
specific commit and record subsequent deviations separately. Use the
[lab protocol](PRESENCE-LAB.md) for recording, export and replay.

## Question and conditions

Record a question, the policies to compare and the result that would change
your decision. For example, test whether requiring several misses reduces
false-offline time during sleep and estimate the extra delay for confirmed
disconnects. Record the scan cadence, reply window and policy settings.

| What to record | Study decision |
|---|---|
| Devices and conditions | Physical device count by class, wired or Wi-Fi, and the planned repetitions per device |
| Reference | What online means in each class, the independent reference source and how its timing uncertainty is bounded |
| Scenarios | Stable connection, sleep, intentional disconnect and reconnect, and scanner outage. Record which conditions each device can support |
| Schedule | Observation duration, stopping rule, ordering of events and planned delay from the start of a scan cycle |
| Split | Pilot devices for tuning and held-out devices for final evaluation. Record the split before tuning |
| Missing data | Rules for incomplete reference logs, aborts, and scanner or database outages |

Use the same recorded observations to compare policies. A disconnect close to
a scan has a different waiting time from one between scans. Vary that offset
across repetitions and record the planned offsets so one phase does not
dominate the result. Repeated observations of one device share hardware and
conditions. Keep those repetitions together in the analysis and in the
pilot/evaluation split. A split by time on the same devices can answer a
temporal question. State which devices are shared in that case.
[NIST guidance on blocking and nuisance factors](https://www.itl.nist.gov/div898/handbook/pri/section3/pri332.htm)

Use unique window identifiers and a consistent device pseudonym for
repetitions. Study version 3 exports the windows together, and replay version
4 produces per-device summaries. [Lab export format](PRESENCE-LAB.md#export)

Plan comparable warm-up periods or declare cold-start runs. Every trace starts
with an unknown prediction. [Replay semantics](PRESENCE-REPLAY.md#replay-semantics)

## Report and publish

- For each class and policy, report the number of unique devices, observation
  windows, confirmed departures and unlabeled duration. Report false-offline
  time as a share of known online time and false-online time as a share of
  known offline time. Show time with an unknown prediction separately and
  leave a rate undefined when its reference denominator is zero.
  Run [replay with `--rates`](PRESENCE-REPLAY.md#time-weighted-rates) on a
  separate input for each class to keep the pooled totals class-specific.
- Report outcome counts beside detection delays and keep exact delays
  separate from bounded delays. Include per-device results so a long or
  frequently repeated trace cannot hide a different result on another device.
  Any interval estimating variation across devices must use devices as the
  sampling unit. A small convenience sample supports descriptive results for
  the measured setup.
- Publish the plan revision, deviations, code revision and image digests,
  configuration, sanitized replay inputs and generated reports. Keep raw
  MAC/IP mappings and identifying reference logs private. Check exported
  interface names, pseudonyms and free-text provenance before publishing.

Track the completed evidence in [the physical-device study issue](https://github.com/argowei/argowei/issues/66).
