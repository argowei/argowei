//! Replay timestamped observations against independently recorded presence labels.
//! See docs/PRESENCE-REPLAY.md for the input contract and metric definitions.

use std::ffi::OsString;
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use serde::Serialize;
use sha2::{Digest, Sha256};

#[path = "presence_replay/mod.rs"]
mod presence_replay;

#[path = "presence_replay/windows.rs"]
mod departure_windows;

const HELP: &str = "Usage: presence_replay [--rates] <trace.json|->

Compare the production presence policy and three baselines on one dataset.
Use --rates to include time-weighted error and unknown prediction rates.
Use - to read JSON from stdin. The deterministic JSON report goes to stdout.
Input errors go to stderr and exit with status 1. No database or network needed.

Example:
  cargo run --locked -q -p argowei-api --example presence_replay -- \
    docs/evidence/presence-replay.synthetic.json

Input format and metric definitions: docs/PRESENCE-REPLAY.md";

#[derive(Serialize)]
struct Artifact {
    artifact_version: u8,
    /// Hash of the exact input bytes, including whitespace, for reproducibility.
    input_sha256: String,
    report: presence_replay::Report,
}

fn main() -> ExitCode {
    match run(std::env::args_os().skip(1).collect(), io::stdout().lock()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("presence_replay: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: Vec<OsString>, mut output: impl Write) -> Result<(), String> {
    let (path, rates) = match args.as_slice() {
        [arg] if matches!(arg.to_str(), Some("--help" | "-h")) => {
            return writeln!(output, "{HELP}").map_err(|error| error.to_string());
        }
        [path] if path != "--rates" => (path, false),
        [flag, path] if flag == "--rates" && path != "--rates" => (path, true),
        _ => {
            return Err(
                "expected [--rates] and a JSON path or - for stdin. Use --help for usage".into(),
            )
        }
    };

    let input = if path == "-" {
        let mut input = Vec::new();
        io::stdin()
            .lock()
            .read_to_end(&mut input)
            .map_err(|error| format!("cannot read stdin: {error}"))?;
        input
    } else {
        let path = PathBuf::from(path);
        std::fs::read(&path).map_err(|error| format!("cannot read {}: {error}", path.display()))?
    };

    let report = presence_replay::replay_json(&input)?;
    let artifact = Artifact {
        artifact_version: if rates { 2 } else { 1 },
        input_sha256: format!("{:x}", Sha256::digest(&input)),
        report: if rates {
            report.with_time_rates()
        } else {
            report
        },
    };
    serde_json::to_writer_pretty(&mut output, &artifact)
        .map_err(|error| format!("cannot write report: {error}"))?;
    writeln!(output).map_err(|error| format!("cannot write report: {error}"))
}

#[test]
fn rates_are_opt_in_and_preserve_the_input_fingerprint() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/evidence/presence-replay.synthetic.json")
        .into_os_string();
    let render = |args| {
        let mut bytes = Vec::new();
        run(args, &mut bytes).unwrap();
        serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()
    };
    let original = render(vec![path.clone()]);
    let extended = render(vec!["--rates".into(), path]);
    assert_eq!(original["artifact_version"], 1);
    assert!(original["report"]["aggregate"][0]["metrics"]
        .get("time_rates")
        .is_none());
    assert_eq!(extended["artifact_version"], 2);
    assert_eq!(extended["input_sha256"], original["input_sha256"]);
    let rates = &extended["report"]["aggregate"][0]["metrics"]["time_rates"];
    assert_eq!(rates["truth_online_ms"], 3_120_000);
    assert!((rates["false_offline"].as_f64().unwrap() - 420.0 / 3120.0).abs() < 1e-12);
    assert!((rates["unknown_when_online"].as_f64().unwrap() - 480.0 / 3120.0).abs() < 1e-12);
    assert!(run(vec!["--rates".into()], io::sink()).is_err());
}
