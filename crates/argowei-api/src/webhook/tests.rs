use super::*;
use axum::http::StatusCode;
use axum::routing::post;
use axum::{Json, Router};
use serde_json::Value;
use tokio::net::TcpListener;
use tokio::sync::mpsc;

#[test]
fn credential_is_one_bounded_https_url() {
    for valid in [
        "https://receiver.example/hook?token=fake\n",
        "https://[::1]:8443/hook\r\n",
    ] {
        assert!(parse_destination(valid).is_some());
    }
    for invalid in [
        "",
        "http://localhost/hook",
        "file:///test",
        "//receiver.example/",
        "https://name:password@receiver.example/",
        "https://receiver.example@/",
        "https://receiver.example:99999/",
        "https://receiver.example:bad/",
        "https://[receiver.example].corp:443/hook?token=fake",
        "https://[::1].corp:443/hook",
        "https://[receiver.example]/hook",
        "https://receiver.example:+443/hook",
        "https://receiver.example:0/hook",
        "https://receiver.example/#token",
        "https://receiver.example/\\other",
        "https://receiver.example/\nsecret",
        "https://receiver.example/\n\n",
        &format!(
            "https://receiver.example/{}",
            "a".repeat(MAX_BYTES as usize)
        ),
    ] {
        assert!(parse_destination(invalid).is_none());
    }
}

#[test]
fn retry_only_transient_failures() {
    assert!(Failure::Transport.retryable());
    assert!(Failure::Timeout.retryable());
    for code in [408, 429, 500, 503, 599] {
        assert!(Failure::Http(code).retryable());
    }
    for code in [301, 307, 400, 401, 403, 404, 422] {
        assert!(!Failure::Http(code).retryable());
    }
}

// Plain HTTP is confined to this loopback fixture. Production uses HTTPS only.
async fn receiver(routes: Router) -> Webhook {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, routes).await.unwrap() });
    let connector = HttpsConnectorBuilder::new()
        .with_webpki_roots()
        .https_or_http()
        .enable_http1()
        .build();
    Webhook::new(
        format!("http://{address}/hook?key=fake").parse().unwrap(),
        connector,
    )
}

#[tokio::test]
async fn posts_only_the_allowlisted_fields() {
    let (tx, mut rx) = mpsc::unbounded_channel();
    let hook = receiver(Router::new().route(
        "/hook",
        post(move |uri: Uri, Json(body): Json<Value>| async move {
            tx.send((uri, body)).unwrap();
            StatusCode::NO_CONTENT
        }),
    ))
    .await;
    hook.send(Message::NewDevices(3.try_into().unwrap()))
        .await
        .unwrap();
    let (uri, body) = rx.try_recv().unwrap();
    assert_eq!(uri, "/hook?key=fake");
    assert_eq!(
        body,
        json!({"type":"device.new","severity":"warning","count":3})
    );
    hook.send(Message::Test).await.unwrap();
    assert_eq!(rx.try_recv().unwrap().1, json!({"type":"webhook.test"}));
}

#[tokio::test]
async fn redirects_are_terminal_and_response_details_stay_private() {
    let (tx, mut rx) = mpsc::unbounded_channel();
    let hook = receiver(
        Router::new()
            .route(
                "/hook",
                post(|| async {
                    (
                        StatusCode::TEMPORARY_REDIRECT,
                        [(header::LOCATION, "/secret")],
                        "private body",
                    )
                }),
            )
            .fallback(move || async move { tx.send(()).unwrap() }),
    )
    .await;
    assert_eq!(hook.send(Message::Test).await, Err(Failure::Http(307)));
    assert!(rx.try_recv().is_err());
}

#[tokio::test]
async fn silent_receiver_times_out() {
    let (tx, mut rx) = mpsc::unbounded_channel();
    let hook = receiver(Router::new().route(
        "/hook",
        post(move || async move {
            tx.send(()).unwrap();
            std::future::pending::<()>().await
        }),
    ))
    .await;
    let delivery = tokio::spawn(async move { hook.send(Message::Test).await });
    tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .unwrap()
        .unwrap();
    tokio::time::pause();
    tokio::time::advance(TIMEOUT).await;
    assert_eq!(delivery.await.unwrap(), Err(Failure::Timeout));
}

#[test]
fn disabled_and_unavailable_are_distinct_and_expose_only_status() {
    let disabled = Notifications::start(false);
    disabled.new_devices(2);
    assert_eq!(
        serde_json::to_value(disabled.snapshot()).unwrap(),
        json!({
            "mode": "disabled", "delivered": 0, "failed": 0, "dropped": 0, "test": "idle",
            "last_failure": null, "last_success_at": null, "last_failure_at": null
        })
    );
    let invalid = Notifications::spawn(None);
    assert_eq!(invalid.snapshot().mode, delivery::Mode::Unavailable);
}

#[test]
fn verbose_logging_cannot_enable_transport_diagnostics() {
    use tracing_subscriber::prelude::*;
    let subscriber =
        tracing_subscriber::registry().with(log_filter(Some("trace,hyper_util=trace".into())));
    tracing::subscriber::with_default(subscriber, || {
        assert!(tracing::enabled!(target: "argowei_api::webhook", tracing::Level::WARN));
        assert!(!tracing::enabled!(target: "hyper_util::client", tracing::Level::DEBUG));
        assert!(!tracing::enabled!(target: "rustls", tracing::Level::ERROR));
    });
}

#[tokio::test]
async fn scans_do_not_wait_for_a_stalled_receiver_or_full_queue() {
    let (tx, mut rx) = mpsc::unbounded_channel();
    let hook = receiver(Router::new().route(
        "/hook",
        post(move |Json(body): Json<Value>| async move {
            tx.send(body).unwrap();
            std::future::pending::<()>().await
        }),
    ))
    .await;
    let notifications = Notifications::spawn(Some(hook));
    notifications.new_devices(0);
    notifications.new_devices(2);
    let body = tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        body,
        json!({"type":"device.new","severity":"warning","count":2})
    );
    for _ in 0..17 {
        notifications.new_devices(1);
    }
    let status = notifications.snapshot();
    assert_eq!(status.mode, delivery::Mode::Enabled);
    assert_eq!(status.dropped, 1);
    assert_eq!(status.delivered + status.failed, 0);
    assert!(notifications.queue_test().is_err());
    assert!(rx.try_recv().is_err());
}

#[tokio::test]
async fn test_messages_are_limited_and_tracked_separately() {
    use delivery::TestState;
    for (code, outcome) in [
        (StatusCode::OK, TestState::Delivered),
        (StatusCode::BAD_REQUEST, TestState::Failed),
    ] {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let hook = receiver(Router::new().route(
            "/hook",
            post(move |Json(body): Json<Value>| async move {
                tx.send(body).unwrap();
                code
            }),
        ))
        .await;
        let notifications = Notifications::spawn(Some(hook));
        notifications.queue_test().unwrap();
        assert_eq!(notifications.snapshot().test, TestState::Pending);
        assert!(matches!(
            notifications.clone().queue_test(),
            Err(crate::error::ApiError::TooManyRequests { .. })
        ));
        tokio::time::timeout(Duration::from_secs(2), async {
            while notifications.snapshot().test == TestState::Pending {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let status = notifications.snapshot();
        assert_eq!(status.test, outcome);
        assert_eq!(status.delivered + status.failed + status.dropped, 0);
        assert_eq!(rx.try_recv().unwrap(), json!({"type":"webhook.test"}));
        assert!(rx.try_recv().is_err());
    }
}
