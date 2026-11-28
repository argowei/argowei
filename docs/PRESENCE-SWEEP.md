# Synthetic presence threshold sweep

## Research question

How do the miss-count and elapsed-time thresholds change classification errors
and departure detection for devices already in the inventory? This experiment
calls the production [presence policy](../crates/argowei-api/src/presence.rs)
on a seeded model. The [synthetic scenarios](PRESENCE-EVALUATION.md) cover
specific failure modes, and the [lab protocol](PRESENCE-LAB.md) describes how
to collect independent observations.

## Protocol

The [sweep program](../crates/argowei-api/examples/presence_sweep.rs) generates
200 device traces of 96 scan points at five-minute intervals. Every trace
starts with a completed reply, representing a previously observed device.
At later points, a present device can miss a reply (25%) and a scan can fail
(5%). Failures leave the policy state unchanged. The presence model transitions
from present to absent with probability 2% per step and from absent to present
with probability 8%. These are simulation parameters.

All 48 threshold pairs use the same 18,211 completed scan points and 318
departures. The Pareto front uses two exact counts over those shared points:

- **False offline** counts completed scans at which a present device is
  predicted offline.
- **Missed offline** counts completed scans at which an absent device is
  predicted online.

A pair is Pareto-optimal if no other pair has at most as many of both errors
and strictly fewer of one. A stricter pair with the same counts as a looser
pair is redundant on these metrics and is omitted from the front. The front
contains 15 pairs in this experiment.

An offline prediction that already held at departure gives a detection delay
of zero. A departure is **undetected** if the device returned before the
policy reported it offline. It is **censored** if the trace ended while the
device was still absent and no detection occurred. The delay mean uses
detected departures only. Read it alongside the outcome counts.

## Results

| Misses, minutes | False offline / 1,000 scans | Missed offline | Detected / undetected / censored | Mean detected delay (min) |
|---|---:|---:|---:|---:|
| 1, 0 | 207.29 | 0 | 317 / 1 / 0 | 0.22 |
| 2, 15 | 20.32 | 489 | 273 / 41 / 4 | 8.42 |
| **3, 15** | **16.86** | **529** | **268 / 46 / 4** | **9.12** |
| 3, 20 | 8.90 | 747 | 243 / 70 / 5 | 13.44 |
| 4, 0 | 7.63 | 793 | 238 / 74 / 6 | 14.35 |
| 6, 60 | 1.87 | 2,078 | 101 / 195 / 22 | 53.22 |

The shipped defaults reduce false-offline points by a factor of 12.30 against
the one-miss baseline in this model. They also increase missed-offline points
and leave more departures unreported during observation. At a five-minute
cadence, three completed misses already imply at least 15 minutes of silence.
This makes `(3, 15)` equivalent to `(3, 0)` here. The elapsed-time threshold
can bind at shorter scan intervals.

## Sensitivity to missed replies

The sweep varies the probability that a present device misses a reply while
keeping the other model parameters fixed. The ratio uses exact false-offline
counts from the one-miss baseline and the shipped defaults.

| Miss probability | Shipped false offline / 1,000 scans | One-miss baseline / 1,000 scans | Baseline to shipped ratio | Detected / undetected / censored | Mean detected delay (min) |
|---|---:|---:|---:|---:|---:|
| 0.05 | 0.93 | 42.50 | 45.53 | 259 / 55 / 4 | 10.64 |
| 0.15 | 5.00 | 123.61 | 24.74 | 264 / 50 / 4 | 9.92 |
| 0.25 | 16.86 | 207.29 | 12.30 | 268 / 46 / 4 | 9.12 |
| 0.35 | 44.04 | 291.42 | 6.62 | 272 / 43 / 3 | 8.00 |
| 0.45 | 81.71 | 371.37 | 4.55 | 279 / 36 / 3 | 6.94 |

False-offline errors rise as replies become less frequent. The shorter mean
delay at higher miss probabilities is conditional on observed detections and
coexists with more false-offline predictions.

The model uses fixed cadence and independent per-step misses under a chosen
probability. Real sleep and connection patterns can be correlated. Field
accuracy requires measured scans and independently labeled device state.

## Reproduce

From the repository root:

```bash
cargo test --locked -p argowei-api --example presence_sweep
cargo run --locked -q -p argowei-api --example presence_sweep \
  | diff -u docs/evidence/presence-sweep.json -
```

CI runs these checks. The [versioned JSON report](evidence/presence-sweep.json)
contains every cell and the model parameters. Use [trace replay](PRESENCE-REPLAY.md)
for recorded field observations.
