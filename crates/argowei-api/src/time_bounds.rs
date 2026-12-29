//! PostgreSQL stores whole microseconds. SQLx truncates fractional microseconds
//! toward its 2000 epoch, which can widen an inclusive query at either end.
//! Round inward after validating the original interval, before binding it.

use chrono::{DateTime, Duration, SubsecRound, Utc};

use crate::error::ApiError;

pub(crate) fn lower(value: DateTime<Utc>) -> Result<DateTime<Utc>, ApiError> {
    let floor = value.trunc_subsecs(6);
    if floor == value {
        return Ok(value);
    }
    floor
        .checked_add_signed(Duration::microseconds(1))
        .ok_or_else(|| ApiError::BadRequest("from is out of range".into()))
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
