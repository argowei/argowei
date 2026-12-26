//! Opt-in delivery of committed new-device counts. The worker owns pacing and retries.
//! Neither the credential nor errors from the HTTP stack cross this boundary.

mod delivery;
pub use delivery::Notifications;

use std::fs::File;
use std::io::Read;
use std::num::NonZeroUsize;
use std::path::Path;
use std::time::Duration;

use axum::body::Body;
use axum::extract::State;
use axum::http::{header, Request, StatusCode, Uri};
use axum::routing::{get, post};
use axum::{Json, Router};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::{connect::HttpConnector, Client};
use hyper_util::rt::TokioExecutor;
use serde_json::json;

use crate::alerts::NEW_DEVICE;
use crate::state::AppState;

/// HTTP, DNS and TLS diagnostics may include the destination. Apply the
/// process-wide filter before starting any worker, including connector tasks.
pub fn init_logging() {
    use tracing_subscriber::prelude::*;

    tracing_subscriber::registry()
        .with(tracing_subscriber::fmt::layer())
        .with(log_filter(std::env::var("RUST_LOG").ok()))
        .init();
}

fn log_filter<S: tracing::Subscriber>(
    directives: Option<String>,
) -> impl tracing_subscriber::Layer<S> {
    use tracing_subscriber::filter::{filter_fn, Targets};
    let targets = directives
        .and_then(|value| value.parse::<Targets>().ok())
        .unwrap_or_else(|| Targets::new().with_default(tracing::Level::INFO));
    filter_fn(move |meta| {
        meta.target().starts_with("argowei_") && targets.would_enable(meta.target(), meta.level())
    })
}

pub(crate) fn router() -> Router<AppState> {
    Router::new()
        .route("/api/alerts/webhook", get(status))
        .route("/api/alerts/webhook/test", post(test_delivery))
}

async fn status(State(state): State<AppState>) -> Json<delivery::Status> {
    Json(state.notifications.snapshot())
}

async fn test_delivery(
    State(state): State<AppState>,
) -> Result<StatusCode, crate::error::ApiError> {
    state.notifications.queue_test()?;
    Ok(StatusCode::ACCEPTED)
}

const CREDENTIAL: &str = "argowei-webhook";
const MAX_BYTES: u64 = 4096;
const TIMEOUT: Duration = Duration::from_secs(5);

/// A scan can supply only an aggregate count, never an alert payload.
#[derive(Clone, Copy)]
enum Message {
    NewDevices(NonZeroUsize),
    Test,
}

impl Message {
    fn body(self) -> Body {
        let value = match self {
            Self::NewDevices(count) => json!({
                "type": NEW_DEVICE, "severity": "warning", "count": count
            }),
            Self::Test => json!({"type": "webhook.test"}),
        };
        Body::from(value.to_string())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "kind", content = "status", rename_all = "snake_case")]
enum Failure {
    Timeout,
    Transport,
    Http(u16),
}

impl Failure {
    fn retryable(self) -> bool {
        match self {
            Self::Timeout | Self::Transport => true,
            Self::Http(code) => matches!(code, 408 | 429 | 500..=599),
        }
    }
}

// Intentionally neither Debug nor Serialize. Even the host can identify a tenant.
struct Webhook {
    destination: Uri,
    client: Client<HttpsConnector<HttpConnector>, Body>,
}

impl Webhook {
    /// Read a runtime credential supplied by the service manager. An unreadable
    /// or malformed secret yields no diagnostic containing its contents or path.
    fn from_credential(directory: &Path) -> Option<Self> {
        let mut secret = String::new();
        File::open(directory.join(CREDENTIAL))
            .ok()?
            .take(MAX_BYTES + 1)
            .read_to_string(&mut secret)
            .ok()?;
        let destination = parse_destination(&secret)?;
        let connector = HttpsConnectorBuilder::new()
            .with_webpki_roots()
            .https_only()
            .enable_http1()
            .build();
        Some(Self::new(destination, connector))
    }

    fn new(destination: Uri, connector: HttpsConnector<HttpConnector>) -> Self {
        let client = Client::builder(TokioExecutor::new())
            .retry_canceled_requests(false)
            .pool_max_idle_per_host(0)
            .build(connector);
        Self {
            destination,
            client,
        }
    }

    /// One POST, directly to the configured endpoint. Ignore response bodies
    /// and Location headers, including on redirects and errors.
    async fn send(&self, message: Message) -> Result<(), Failure> {
        let request = Request::post(self.destination.clone())
            .header(header::CONTENT_TYPE, "application/json")
            .body(message.body())
            .map_err(|_| Failure::Transport)?;
        let response = tokio::time::timeout(TIMEOUT, self.client.request(request))
            .await
            .map_err(|_| Failure::Timeout)?
            .map_err(|_| Failure::Transport)?;
        let status = response.status();
        if status.is_success() {
            Ok(())
        } else {
            Err(Failure::Http(status.as_u16()))
        }
    }
}

fn parse_destination(secret: &str) -> Option<Uri> {
    let line = secret
        .strip_suffix("\r\n")
        .or_else(|| secret.strip_suffix('\n'))
        .unwrap_or(secret);
    if secret.len() as u64 > MAX_BYTES
        || line.contains(['#', '\\'])
        || line.contains(char::is_whitespace)
    {
        return None;
    }
    let uri = line.parse::<Uri>().ok()?;
    let authority = uri.authority()?;
    if uri.scheme_str() != Some("https") || authority.as_str().contains('@') {
        return None;
    }
    let host = authority.host();
    if host.is_empty() {
        return None;
    }
    // Uri::host stops at ']' while port_u16 reads from the final colon.
    // Validate the entire authority so a connector cannot discard a suffix.
    if let Some(literal) = host.strip_prefix('[') {
        literal
            .strip_suffix(']')?
            .parse::<std::net::Ipv6Addr>()
            .ok()?;
    }
    let suffix = authority.as_str().strip_prefix(host)?;
    if !suffix.is_empty() {
        let port = suffix.strip_prefix(':')?;
        if !port.bytes().all(|byte| byte.is_ascii_digit()) || port.parse::<u16>().ok()? == 0 {
            return None;
        }
    }
    Some(uri)
}

#[cfg(test)]
mod tests;
