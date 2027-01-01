//! Record email invites and hand them to the invitee when they sign in.
//!
//! [`record_invite`] saves a product's grant for an email address as a
//! [`PendingInvite`](lepton_host_adapter::generated::PendingInvite) keyed by
//! [`normalized_email_hash`]. It never looks anyone up, so its answer is the same whether or
//! not an account has that address, and a caller can't use it to find out. Each inviter gets
//! [`INVITES_PER_MINUTE`] and [`INVITES_PER_DAY`] invites, counted separately from people
//! search.
//!
//! [`redeem_for_user`] runs after every sign-in and after an email is marked verified. It acts
//! as the signed-in user, finds the invites whose hash matches their verified primary email,
//! and passes each to the
//! [`InviteGrantHook`](lepton_identity::invites::InviteGrantHook) registered for its kind.
//! A hook that succeeds consumes the invite; one that fails leaves it for the next sign-in.
//!
//! ```rust,ignore
//! // Inside a product's server function, with the caller's own Valence:
//! lepton_auth::invites::record_invite("ada@example.com", "books.share", &payload, &v).await?;
//! ```

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use chrono::Utc;
use lepton_host_adapter::generated::PendingInvite;
use lepton_identity::invites::{
    invite_grant_hook, is_plausible_email, normalized_email_hash, verified_primary_email_hash_raw,
    INVITE_TTL_DAYS, MAX_INVITE_PAYLOAD_BYTES,
};
use thiserror::Error;
use valence::{Actor, Model, RecordId, RecordPredicate, StringPredicate, Valence};

/// Invites one person may send in a minute.
pub const INVITES_PER_MINUTE: usize = 20;

/// Invites one person may send in a day.
pub const INVITES_PER_DAY: usize = 200;

/// Why [`record_invite`] refused. Each message is safe to show the inviter, and none of them
/// depends on whether the address has an account.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum InviteError {
    /// The caller isn't a signed-in person.
    #[error("Sign in to send invites.")]
    NotSignedIn,
    /// The address isn't shaped like an email.
    #[error("Enter an email address like name@example.com.")]
    InvalidEmail,
    /// The product's grant kind or payload is empty or too large.
    #[error("This invite can't be saved.")]
    InvalidGrant,
    /// The inviter sent too many invites recently.
    #[error("Too many invites. Try again later.")]
    RateLimited,
    /// Storage failed.
    #[error("Invites aren't working right now. Try again.")]
    Store,
}

/// What [`redeem_for_user`] did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct RedeemReport {
    /// Invites a hook applied and that were then removed.
    pub applied: usize,
    /// Invites left pending: no hook for their kind, or the hook failed.
    pub kept: usize,
    /// Expired invites removed without applying.
    pub expired: usize,
}

/// Save `payload` for whoever verifies `email`, as the caller in `v`.
///
/// Sending the same invite again keeps the first one. The result never depends on whether
/// anyone has `email`.
///
/// # Errors
///
/// [`InviteError`]: not signed in, a malformed address, an empty or oversized grant, the
/// caller's rate limit, or a storage failure.
pub async fn record_invite(
    email: &str,
    grant_kind: &str,
    payload: &str,
    v: &Valence,
) -> Result<(), InviteError> {
    let inviter = signed_in_user(v).ok_or(InviteError::NotSignedIn)?;
    if !is_plausible_email(email) {
        return Err(InviteError::InvalidEmail);
    }
    if grant_kind.trim().is_empty()
        || payload.is_empty()
        || payload.len() > MAX_INVITE_PAYLOAD_BYTES
    {
        return Err(InviteError::InvalidGrant);
    }
    if !INVITE_LIMITER.try_take(&inviter, Instant::now()) {
        return Err(InviteError::RateLimited);
    }
    let email_hash = normalized_email_hash(email);
    let user = RecordId::new("user", inviter.as_str());
    let now = Utc::now();
    let existing = PendingInvite::query(v, valence::use_!(r"When someone **sends an email invite**, we **list the invites they already sent to that address** so sending the same invite twice keeps one. Only the inviter's own invites are read."))
        .where_user(RecordPredicate::Equals(user.clone()))
        .where_email_hash(StringPredicate::Equals(email_hash.clone()))
        .await
        .map_err(|_| InviteError::Store)?;
    if existing.iter().any(|row| {
        row.grant_kind() == grant_kind && row.payload() == payload && *row.expires_at() > now
    }) {
        return Ok(());
    }
    let row = PendingInvite::new(
        user,
        email_hash,
        grant_kind.to_string(),
        payload.to_string(),
        now,
        now + chrono::Duration::days(INVITE_TTL_DAYS),
    )
    .map_err(|_| InviteError::Store)?;
    PendingInvite::create(row, v, valence::use_!(r"When someone **invites a person by email**, we **save the invite under a hash of the address** so the grant can be applied when that person signs in with the email verified. The address itself isn't stored, and the inviter isn't told whether it has an account."))
        .await
        .map_err(|_| InviteError::Store)?;
    tracing::info!(
        operation = "invites.record",
        grant_kind,
        outcome = "saved",
        "email invite saved"
    );
    Ok(())
}

/// Apply every pending invite for `user_id`'s verified primary email, acting as that user.
///
/// `v` may be any Valence on the right database, such as the System one sign-in uses; this
/// switches it to the user before reading anything. Failures are logged and counted, never
/// returned, so a broken hook can't block a sign-in.
pub async fn redeem_for_user(user_id: &str, v: &Valence) -> RedeemReport {
    let user_id = bare_user_id(user_id);
    let uv = v.with_actor(Actor::User {
        user_id: user_id.to_string(),
    });
    let mut report = RedeemReport::default();
    let hash = match verified_primary_email_hash_raw(user_id, &uv).await {
        Ok(Some(hash)) => hash,
        Ok(None) => return report,
        Err(e) => {
            tracing::warn!(operation = "invites.redeem", error = %e, "email lookup failed");
            return report;
        }
    };
    let invites = match PendingInvite::query(&uv, valence::use_!(r"When a person **signs in with a verified email**, we **find the invites sent to that address** so the products that sent them can give the access they promised. Only invites for the person's own email are read."))
        .where_email_hash(StringPredicate::Equals(hash.clone()))
        .await
    {
        Ok(rows) => rows,
        Err(e) => {
            tracing::warn!(operation = "invites.redeem", error = %e, "invite lookup failed");
            return report;
        }
    };
    let now = Utc::now();
    for invite in invites {
        if *invite.expires_at() <= now {
            if delete_invite(&invite, &uv).await {
                report.expired += 1;
            }
            continue;
        }
        let Some(hook) = invite_grant_hook(invite.grant_kind()) else {
            report.kept += 1;
            continue;
        };
        match hook.apply(invite.payload(), &hash, &uv).await {
            Ok(()) if delete_invite(&invite, &uv).await => report.applied += 1,
            Ok(()) => report.kept += 1,
            Err(e) => {
                tracing::warn!(
                    operation = "invites.redeem",
                    grant_kind = invite.grant_kind(),
                    error = %e,
                    "invite hook failed; invite kept"
                );
                report.kept += 1;
            }
        }
    }
    if report != RedeemReport::default() {
        tracing::info!(
            operation = "invites.redeem",
            applied = report.applied,
            kept = report.kept,
            expired = report.expired,
            "email invites redeemed"
        );
    }
    report
}

async fn delete_invite(invite: &PendingInvite, uv: &Valence) -> bool {
    let Some(id) = invite
        .id()
        .map(lepton_identity::ownership::bare_id_from_record)
    else {
        return false;
    };
    match PendingInvite::delete_now(&id, uv, valence::use_!(r"Once an **email invite** is used or has expired, we **delete it** so it can't be applied twice. The invitee's own session removes it."))
        .await
    {
        Ok(()) => true,
        Err(e) => {
            tracing::warn!(operation = "invites.redeem", error = %e, "invite delete failed");
            false
        }
    }
}

fn bare_user_id(user_id: &str) -> &str {
    user_id.strip_prefix("user:").unwrap_or(user_id)
}

fn signed_in_user(v: &Valence) -> Option<String> {
    let actor = v.actor();
    if !actor.is_user() {
        return None;
    }
    actor.user_id().map(|id| bare_user_id(id).to_string())
}

/// Per-inviter counts over a minute and a day, kept in this process.
struct InviteLimiter {
    sent: Mutex<HashMap<String, Vec<Instant>>>,
}

const MINUTE: Duration = Duration::from_secs(60);
const DAY: Duration = Duration::from_hours(24);

impl InviteLimiter {
    fn try_take(&self, inviter: &str, now: Instant) -> bool {
        let mut sent = self
            .sent
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let times = sent.entry(inviter.to_string()).or_default();
        times.retain(|t| now.saturating_duration_since(*t) < DAY);
        let last_minute = times
            .iter()
            .filter(|t| now.saturating_duration_since(**t) < MINUTE)
            .count();
        let allowed = last_minute < INVITES_PER_MINUTE && times.len() < INVITES_PER_DAY;
        if allowed {
            times.push(now);
        }
        drop(sent);
        allowed
    }
}

static INVITE_LIMITER: std::sync::LazyLock<InviteLimiter> =
    std::sync::LazyLock::new(|| InviteLimiter {
        sent: Mutex::new(HashMap::new()),
    });

#[cfg(test)]
mod tests {
    use super::*;

    fn limiter() -> InviteLimiter {
        InviteLimiter {
            sent: Mutex::new(HashMap::new()),
        }
    }

    #[test]
    fn limiter_allows_a_minutes_worth_happy() {
        let l = limiter();
        let now = Instant::now();
        for _ in 0..INVITES_PER_MINUTE {
            assert!(l.try_take("ada", now));
        }
        assert!(
            l.try_take("bob", now),
            "other inviters have their own count"
        );
    }

    #[test]
    fn limiter_refuses_the_next_in_the_same_minute_sad() {
        let l = limiter();
        let now = Instant::now();
        for _ in 0..INVITES_PER_MINUTE {
            assert!(l.try_take("ada", now));
        }
        assert!(!l.try_take("ada", now));
        assert!(l.try_take("ada", now + MINUTE));
    }

    #[test]
    fn limiter_caps_the_day_sad() {
        let l = limiter();
        let start = Instant::now();
        let mut sent = 0;
        let mut minute = 0u32;
        while sent < INVITES_PER_DAY {
            let at = start + MINUTE * minute;
            for _ in 0..INVITES_PER_MINUTE.min(INVITES_PER_DAY - sent) {
                assert!(l.try_take("ada", at));
                sent += 1;
            }
            minute += 1;
        }
        assert!(!l.try_take("ada", start + MINUTE * minute));
        assert!(l.try_take("ada", start + DAY + MINUTE * minute));
    }

    #[test]
    fn bare_user_id_strips_table_happy() {
        assert_eq!(bare_user_id("user:ada"), "ada");
        assert_eq!(bare_user_id("ada"), "ada");
    }
}
