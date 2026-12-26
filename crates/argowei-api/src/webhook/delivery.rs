//! Best-effort delivery. Only the worker owns the destination or does I/O.

use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::Serialize;
use tokio::sync::mpsc;
use tokio::time::sleep;

use super::{Failure, Message, Webhook};

const CAPACITY: usize = 16;
const SPACING: Duration = Duration::from_secs(5);
const ATTEMPTS: u32 = 3;

#[derive(Default, Clone, Copy, Serialize, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub(super) enum Mode {
    #[default]
    Disabled,
    Unavailable,
    Enabled,
}

/// Process-local counters for summaries, not the number of devices.
#[derive(Default, Clone, Serialize)]
pub struct Status {
    pub(super) mode: Mode,
    pub(super) delivered: u64,
    pub(super) failed: u64,
    pub(super) dropped: u64,
    pub(super) last_success_at: Option<DateTime<Utc>>,
    pub(super) last_failure_at: Option<DateTime<Utc>>,
    pub(super) last_failure: Option<Failure>,
}

#[derive(Default, Clone)]
pub struct Notifications {
    tx: Option<mpsc::Sender<Message>>,
    status: Arc<Mutex<Status>>,
}

impl Notifications {
    pub fn start(enabled: bool) -> Self {
        if !enabled {
            return Self::default();
        }
        let hook = std::env::var_os("CREDENTIALS_DIRECTORY")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .and_then(|path| Webhook::from_credential(&path));
        Self::spawn(hook)
    }

    pub(super) fn spawn(hook: Option<Webhook>) -> Self {
        let Some(hook) = hook else {
            tracing::error!("webhook unavailable: missing or invalid runtime credential");
            return Self {
                tx: None,
                status: Arc::new(Mutex::new(Status {
                    mode: Mode::Unavailable,
                    ..Status::default()
                })),
            };
        };
        let status = Arc::new(Mutex::new(Status {
            mode: Mode::Enabled,
            ..Status::default()
        }));
        let (tx, rx) = mpsc::channel(CAPACITY);
        let worker_status = status.clone();
        tokio::spawn(async move { deliver(rx, worker_status, |message| hook.send(message)).await });
        Self {
            tx: Some(tx),
            status,
        }
    }

    /// Called only after a committed scan. Never wait for capacity or delivery.
    pub(crate) fn new_devices(&self, count: usize) {
        let (Some(tx), Some(count)) = (&self.tx, NonZeroUsize::new(count)) else {
            return;
        };
        if tx.try_send(Message::NewDevices(count)).is_err() {
            self.status.lock().unwrap().dropped += 1;
        }
    }

    pub(super) fn snapshot(&self) -> Status {
        let mut status = self.status.lock().unwrap().clone();
        if self.tx.as_ref().is_some_and(mpsc::Sender::is_closed) {
            status.mode = Mode::Unavailable;
        }
        status
    }
}

async fn deliver<F: std::future::Future<Output = Result<(), Failure>>>(
    mut rx: mpsc::Receiver<Message>,
    status: Arc<Mutex<Status>>,
    mut send: impl FnMut(Message) -> F,
) {
    while let Some(message) = rx.recv().await {
        for attempt in 1..=ATTEMPTS {
            match send(message).await {
                Ok(()) => {
                    let mut state = status.lock().unwrap();
                    state.delivered += 1;
                    state.last_success_at = Some(Utc::now());
                    break;
                }
                Err(reason) if reason.retryable() && attempt < ATTEMPTS => {
                    tracing::warn!(?reason, attempt, "retrying webhook delivery");
                    sleep(SPACING * attempt).await;
                }
                Err(reason) => {
                    tracing::warn!(?reason, attempt, "webhook delivery failed");
                    let mut state = status.lock().unwrap();
                    state.failed += 1;
                    state.last_failure_at = Some(Utc::now());
                    state.last_failure = Some(reason);
                    break;
                }
            }
        }
        sleep(SPACING).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn failures_are_bounded_and_paced_across_messages() {
        let status = Arc::new(Mutex::new(Status::default()));
        let (tx, rx) = mpsc::channel(3);
        for _ in 0..3 {
            tx.try_send(Message::NewDevices(NonZeroUsize::MIN)).unwrap();
        }
        drop(tx);
        let start = tokio::time::Instant::now();
        let mut times = Vec::new();
        deliver(rx, status.clone(), |_| {
            times.push(start.elapsed().as_secs());
            std::future::ready(match times.len() {
                1..=3 => Err(Failure::Http(503)),
                4 => Err(Failure::Http(403)),
                _ => Ok(()),
            })
        })
        .await;
        assert_eq!(times, [0, 5, 15, 20, 25]);
        let status = status.lock().unwrap();
        assert_eq!((status.failed, status.delivered), (2, 1));
        assert_eq!(status.last_failure, Some(Failure::Http(403)));
        assert!(status.last_failure_at.is_some() && status.last_success_at.is_some());
    }
}
