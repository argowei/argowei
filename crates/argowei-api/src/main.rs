//! Starts the API: reads the settings, prepares the database state (setup
//! token, baseline window), starts scheduled discovery and serves HTTP.

use std::net::SocketAddr;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use clap::{Parser, Subcommand};
use serde_json::json;

use argowei_api::alerts;
use argowei_api::config::Settings;
use argowei_api::discovery::{self, ArpScanner, DiscoveryConfig, InterfaceLocks};
use argowei_api::names::NamePipeline;
use argowei_api::retention;
use argowei_api::routes;
use argowei_api::scans;
use argowei_api::state::AppState;
use tokio::net::TcpListener;

#[derive(Parser)]
#[command(version, about = "Argowei API and database maintenance")]
struct Args {
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Preview or prune historical discovery observations.
    Retention {
        /// RFC 3339 cutoff. Only older observations are eligible.
        #[arg(long)]
        before: DateTime<Utc>,
        /// Delete eligible observations and audit each committed batch.
        #[arg(long)]
        apply: bool,
        /// Maximum number of scans and of standalone attempts per batch.
        #[arg(long, default_value_t = 100, value_parser = clap::value_parser!(u32).range(1..=1000))]
        batch_size: u32,
    },
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    dotenvy::dotenv().ok();
    let settings = Settings::from_env();
    if settings.webhook_enabled {
        argowei_api::webhook::init_logging();
    } else {
        tracing_subscriber::fmt::init();
    }
    if let Some(Command::Retention {
        before,
        apply,
        batch_size,
    }) = args.command
    {
        if before >= Utc::now() {
            return Err("retention cutoff must be in the past".into());
        }
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(std::time::Duration::from_secs(3))
            .connect_with(settings.database_options())
            .await?;
        let counts = if apply {
            retention::prune(&pool, before, batch_size).await?
        } else {
            retention::preview(&pool, before).await?
        };
        let mode = if apply { "apply" } else { "preview" };
        println!(
            "{}",
            serde_json::to_string_pretty(
                &json!({"mode": mode, "before": before, "counts": counts})
            )?
        );
        return Ok(());
    }

    let mut state = AppState::connect(&settings);
    sqlx::migrate!("../../migrations")
        .run(&state.db)
        .await
        .expect("database migrations failed");
    state.auth.init_setup_token(&state.db).await;
    match scans::store::fail_interrupted(&state.db).await {
        Ok(0) => {}
        Ok(count) => tracing::warn!(count, "marked scans interrupted by the restart as failed"),
        Err(error) => tracing::error!(%error, "could not clean up interrupted scans"),
    }
    if let Err(error) = alerts::apply_baseline_window(
        &state.db,
        std::time::Duration::from_secs(settings.baseline_window_secs),
    )
    .await
    {
        tracing::warn!(%error, "could not store the baseline window; alerts use the last stored value");
    }
    state.notifications = argowei_api::webhook::Notifications::start(settings.webhook_enabled);
    discovery::spawn(
        state.db.clone(),
        Arc::new(ArpScanner),
        InterfaceLocks::default(),
        state.discovery.clone(),
        DiscoveryConfig::from(&settings),
        NamePipeline::from_settings(&settings),
        state.notifications.clone(),
    );
    scans::scheduler::spawn(
        state.db.clone(),
        state.scans.clone(),
        state.schedule_changed.clone(),
    );
    let app = routes::router(state).into_make_service_with_connect_info::<SocketAddr>();

    let addr = settings.bind_address;
    tracing::info!("listening on {addr}");
    let listener = TcpListener::bind(addr).await.expect("failed to bind");
    axum::serve(listener, app).await.expect("server error");
    Ok(())
}
