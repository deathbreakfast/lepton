//! Attempt throttle and lockout helpers shared by TOTP verify and email code verify.

use chrono::{DateTime, Duration, Utc};

/// Max consecutive failures before lockout.
pub const MAX_FAILED_ATTEMPTS: i64 = 5;
/// Lockout duration after the attempt budget is exhausted.
pub const LOCKOUT_SECS: i64 = 300;

/// Whether `locked_until` is still in the future.
#[must_use]
pub fn is_locked(locked_until: Option<&DateTime<Utc>>, now: DateTime<Utc>) -> bool {
    locked_until.is_some_and(|until| *until > now)
}

/// Whole seconds until `locked_until` passes (at least 1), or `None` when not locked.
#[must_use]
pub fn lockout_remaining_secs(
    locked_until: Option<&DateTime<Utc>>,
    now: DateTime<Utc>,
) -> Option<i64> {
    locked_until
        .filter(|until| **until > now)
        .map(|until| (*until - now).num_seconds().max(1))
}

/// Next failed-attempt count and optional new lockout deadline after a miss.
#[must_use]
pub fn record_failure(failed_attempts: i64, now: DateTime<Utc>) -> (i64, Option<DateTime<Utc>>) {
    let next = failed_attempts.saturating_add(1);
    if next >= MAX_FAILED_ATTEMPTS {
        (next, Some(now + Duration::seconds(LOCKOUT_SECS)))
    } else {
        (next, None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "totp")]
    use crate::step_up::StepUpError;

    #[test]
    fn lockout_after_budget() {
        let now = Utc::now();
        let (n, until) = record_failure(MAX_FAILED_ATTEMPTS - 1, now);
        assert_eq!(n, MAX_FAILED_ATTEMPTS);
        assert!(until.is_some());
        assert!(is_locked(until.as_ref(), now));
        // verify path maps lockout / budget exhaustion to this reason_class.
        #[cfg(feature = "totp")]
        assert_eq!(
            StepUpError::StepUpRateLimited.reason_class(),
            "step_up_rate_limited"
        );
    }

    #[test]
    fn lockout_remaining_counts_down_then_clears() {
        let now = Utc::now();
        let (_, until) = record_failure(MAX_FAILED_ATTEMPTS - 1, now);
        assert_eq!(
            lockout_remaining_secs(until.as_ref(), now),
            Some(LOCKOUT_SECS)
        );
        let later = now + Duration::seconds(LOCKOUT_SECS - 1);
        assert_eq!(lockout_remaining_secs(until.as_ref(), later), Some(1));
        let after = now + Duration::seconds(LOCKOUT_SECS + 1);
        assert_eq!(lockout_remaining_secs(until.as_ref(), after), None);
        assert_eq!(lockout_remaining_secs(None, now), None);
    }

    #[test]
    fn no_lockout_before_budget() {
        let now = Utc::now();
        let (n, until) = record_failure(1, now);
        assert_eq!(n, 2);
        assert!(until.is_none());
        #[cfg(feature = "totp")]
        assert_eq!(StepUpError::StepUpInvalid.reason_class(), "step_up_invalid");
    }
}
