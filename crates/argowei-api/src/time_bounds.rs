//! PostgreSQL stores whole microseconds. SQLx truncates fractional microseconds
//! toward its 2000 epoch. Round according to the comparison operator before
//! binding a timestamp, preserving the original value for validation and audit.

use chrono::{DateTime, Duration, SubsecRound, Utc};

use crate::error::ApiError;

pub(crate) fn lower(value: DateTime<Utc>) -> Result<DateTime<Utc>, ApiError> {
    ceil_microsecond(value).ok_or_else(|| ApiError::BadRequest("from is out of range".into()))
}

// For stored timestamps, both >= value and < value use the first representable
// instant at or after the requested boundary.
pub(crate) fn ceil_microsecond(value: DateTime<Utc>) -> Option<DateTime<Utc>> {
    let floor = value.trunc_subsecs(6);
    if floor == value {
        return Some(value);
    }
    floor.checked_add_signed(Duration::microseconds(1))
}

pub(crate) fn upper(value: DateTime<Utc>) -> DateTime<Utc> {
    value.trunc_subsecs(6)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lower_bound_can_cross_a_second_but_cannot_overflow() {
        let next = DateTime::from_timestamp(1, 0).unwrap();
        assert_eq!(lower(next - Duration::nanoseconds(1)).unwrap(), next);
        assert!(lower(DateTime::<Utc>::MAX_UTC).is_err());
    }
}
