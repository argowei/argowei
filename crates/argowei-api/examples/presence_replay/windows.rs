use serde::{Deserialize, Deserializer, Serialize};

/// Missing IDs are allowed by older schemas, but explicit IDs must be strings.
pub fn deserialize_window_id<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    String::deserialize(deserializer).map(Some)
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Label {
    pub at_ms: u64,
    pub state: State,
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Online,
    Offline,
    Unknown,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DepartureWindow {
    pub earliest_ms: u64,
    pub latest_ms: u64,
}

/// Labels are already validated and sorted. Each declared departure must
/// explain an entire uncertain boundary between known online and offline time.
pub fn validate(windows: &[DepartureWindow], labels: &[Label]) -> Result<(), String> {
    let mut previous_latest = None;
    for window in windows {
        if window.earliest_ms >= window.latest_ms
            || previous_latest.is_some_and(|latest| latest >= window.earliest_ms)
        {
            return Err("departure windows must have positive width and strictly increase".into());
        }
        let index = labels.binary_search_by_key(&window.earliest_ms, |label| label.at_ms);
        if !matches!(index, Ok(i) if i > 0
            && labels[i - 1].state == State::Online
            && labels[i].state == State::Unknown
            && labels.get(i + 1).is_some_and(|next| next.state == State::Offline
                && next.at_ms == window.latest_ms))
        {
            return Err(
                "departure windows must match an online, unknown, offline label sequence".into(),
            );
        }
        previous_latest = Some(window.latest_ms);
    }
    Ok(())
}
