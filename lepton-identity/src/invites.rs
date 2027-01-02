//! Email invites that never reveal whether an account exists.
//!
//! A product invites someone by email without looking them up. The caller's grant is saved
//! as a [`PendingInvite`](crate::generated::PendingInvite) row keyed by
//! [`normalized_email_hash`] of the address, never the address itself, and the caller gets the
//! same answer whether or not anyone has that email. When a user whose verified primary email
//! hashes to the same value signs in, Lepton hands each pending invite to the
//! [`InviteGrantHook`] the product registered for its `grant_kind`, with the user's own
//! Valence.
//!
//! This module holds the pieces every crate shares: the hash, the masked hint a product can
//! show for a pending invite, the [`INVITE_EMAIL_HOLDER`] rule that lets the invitee read
//! and delete their invites, and the hook registry. Recording and redeeming invites live in
//! `lepton_auth::invites`.
//!
//! ## Register a grant hook
//!
//! ```rust,ignore
//! struct ShareHook;
//!
//! #[async_trait::async_trait]
//! impl lepton_identity::invites::InviteGrantHook for ShareHook {
//!     fn grant_kind(&self) -> &'static str { "books.share" }
//!
//!     async fn apply(
//!         &self,
//!         payload: &str,
//!         email_hash: &str,
//!         v: &valence::Valence,
//!     ) -> Result<(), lepton_identity::invites::InviteHookError> {
//!         books::claim_share(payload, email_hash, v)
//!             .await
//!             .map_err(|_| lepton_identity::invites::InviteHookError::new("claim failed"))
//!     }
//! }
//!
//! lepton_identity::invites::register_invite_grant_hook(std::sync::Arc::new(ShareHook));
//! ```
//!
//! ## Contract
//!
//! - `apply` runs as the invitee, never as System, so the product's own policies decide what
//!   the invitee may claim.
//! - A hook can see the same invite again after a failure, so it has to be idempotent.
//! - Registering a second hook for the same `grant_kind` replaces the first.

use std::any::Any;
use std::sync::{Arc, RwLock};

use async_trait::async_trait;
use serde_json::Value;
use sha2::{Digest, Sha256};
use thiserror::Error;
use valence::{Actor, ActorContext, PolicyEvaluator, PrivacyOperation, Result, Valence};

use crate::service_users::ref_id;

/// Domain separation for [`normalized_email_hash`], so the value can't be matched against a
/// plain SHA-256 of the address from elsewhere.
const EMAIL_HASH_PREFIX: &str = "lepton.invite.email.v1:";

/// How long a pending invite waits for its invitee.
pub const INVITE_TTL_DAYS: i64 = 30;

/// Longest payload a product may attach to an invite, in bytes.
pub const MAX_INVITE_PAYLOAD_BYTES: usize = 4096;

/// The address as invites compare it: trimmed and lowercased.
#[must_use]
pub fn normalize_email(email: &str) -> String {
    email.trim().to_lowercase()
}

/// `true` when `email` has one `@` with a non-empty local part and a dotted domain, and no
/// whitespace. It checks the shape only; it never looks anyone up.
#[must_use]
pub fn is_plausible_email(email: &str) -> bool {
    let email = email.trim();
    if email.len() > 254 || email.chars().any(char::is_whitespace) {
        return false;
    }
    let Some((local, domain)) = email.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && !domain.contains('@')
        && domain
            .split_once('.')
            .is_some_and(|(head, tail)| !head.is_empty() && !tail.is_empty())
        && !domain.ends_with('.')
}

/// Hex SHA-256 of the [normalized](normalize_email) address with a fixed prefix.
#[must_use]
pub fn normalized_email_hash(email: &str) -> String {
    let digest = Sha256::digest(format!("{EMAIL_HASH_PREFIX}{}", normalize_email(email)));
    to_hex(&digest)
}

fn to_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut out, b| {
            let _ = write!(out, "{b:02x}");
            out
        })
}

/// A masked address for showing a pending invite: the first character of the local part,
/// then `•••@` and the domain (`a•••@example.com`).
#[must_use]
pub fn email_hint(email: &str) -> String {
    let email = normalize_email(email);
    match email.split_once('@') {
        Some((local, domain)) => {
            let first: String = local.chars().take(1).collect();
            format!("{first}•••@{domain}")
        }
        None => "•••".to_string(),
    }
}

/// Hash of `user_id`'s primary email when that email is verified, read straight from
/// storage so a privacy rule can call it.
///
/// Only the primary email counts: it's the one Lepton signs the user in with.
///
/// # Errors
///
/// Storage failures.
pub async fn verified_primary_email_hash_raw(user_id: &str, v: &Valence) -> Result<Option<String>> {
    let user_id = user_id.split_once(':').map_or(user_id, |(_, id)| id);
    let user = raw_row("user", user_id, v).await?;
    let Some(email_id) = user
        .as_ref()
        .and_then(|u| u.get("primary_email"))
        .and_then(ref_id)
    else {
        return Ok(None);
    };
    let Some(email) = raw_row("account_email", &email_id, v).await? else {
        return Ok(None);
    };
    let verified = email.get("verified_at").is_some_and(|at| !at.is_null());
    let address = email.get("address").and_then(Value::as_str);
    Ok(match (verified, address) {
        (true, Some(address)) => Some(normalized_email_hash(address)),
        _ => None,
    })
}

async fn raw_row(table: &str, id: &str, v: &Valence) -> Result<Option<Value>> {
    let backend = v.backend_for_table(table)?;
    valence::get_record(
        backend.as_ref(),
        table,
        id,
        valence::use_!(r"When someone opens or accepts an **email invite**, we **read their own primary email and whether it's verified** to check that the invite was sent to them. Nothing is shown; the check only allows or refuses the invite."),
    )
    .await
}

/// Lets a signed-in user whose verified primary email hashes to a row's `email_hash` read or
/// delete that row. Used on [`PendingInvite`](crate::generated::PendingInvite) and on
/// products' invite rows.
pub const INVITE_EMAIL_HOLDER: InviteEmailHolderRule = InviteEmailHolderRule;

/// See [`INVITE_EMAIL_HOLDER`].
#[derive(Debug, Clone, Copy)]
pub struct InviteEmailHolderRule;

#[async_trait]
impl PolicyEvaluator for InviteEmailHolderRule {
    fn name(&self) -> &'static str {
        "lepton::INVITE_EMAIL_HOLDER"
    }

    fn description(&self) -> Option<&'static str> {
        Some("Signed-in user whose verified primary email matches the row's email_hash")
    }

    async fn evaluate(
        &self,
        op: PrivacyOperation,
        record: &Value,
        actor: &dyn ActorContext,
        v: &Valence,
    ) -> Result<bool> {
        if !matches!(op, PrivacyOperation::Read | PrivacyOperation::Delete) {
            return Ok(false);
        }
        let Ok(actor) = serde_json::from_value::<Actor>(actor.actor_json().clone()) else {
            return Ok(false);
        };
        let Some(user_id) = actor.is_user().then(|| actor.user_id()).flatten() else {
            return Ok(false);
        };
        let Some(row_hash) = record.get("email_hash").and_then(Value::as_str) else {
            return Ok(false);
        };
        Ok(verified_primary_email_hash_raw(user_id, v)
            .await?
            .is_some_and(|hash| hash == row_hash))
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// Why a product's [`InviteGrantHook`] couldn't apply an invite. The invite stays pending.
#[derive(Debug, Error)]
#[error("{0}")]
pub struct InviteHookError(String);

impl InviteHookError {
    /// Wrap a short, log-safe reason. Don't put the address or the payload in it.
    #[must_use]
    pub fn new(reason: impl Into<String>) -> Self {
        Self(reason.into())
    }
}

/// A product's step that turns a pending invite into a real grant for the invitee.
#[async_trait]
pub trait InviteGrantHook: Send + Sync {
    /// The `grant_kind` this hook handles, as the product passed it when recording the invite.
    fn grant_kind(&self) -> &'static str;

    /// Apply the invite. `v` acts as the invitee.
    ///
    /// # Errors
    ///
    /// [`InviteHookError`] when the grant can't be applied yet; the invite stays pending.
    async fn apply(
        &self,
        payload: &str,
        email_hash: &str,
        v: &Valence,
    ) -> std::result::Result<(), InviteHookError>;
}

static HOOKS: RwLock<Vec<Arc<dyn InviteGrantHook>>> = RwLock::new(Vec::new());

/// Register `hook` for its [`grant_kind`](InviteGrantHook::grant_kind), replacing any hook
/// already registered for that kind.
pub fn register_invite_grant_hook(hook: Arc<dyn InviteGrantHook>) {
    let mut hooks = HOOKS
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    hooks.retain(|h| h.grant_kind() != hook.grant_kind());
    hooks.push(hook);
}

/// Remove the hook for `grant_kind`, if any.
pub fn unregister_invite_grant_hook(grant_kind: &str) {
    let mut hooks = HOOKS
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    hooks.retain(|h| h.grant_kind() != grant_kind);
}

/// The hook registered for `grant_kind`.
#[must_use]
pub fn invite_grant_hook(grant_kind: &str) -> Option<Arc<dyn InviteGrantHook>> {
    HOOKS
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .find(|h| h.grant_kind() == grant_kind)
        .cloned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_ignores_case_and_whitespace_happy() {
        assert_eq!(
            normalized_email_hash("  Ada@Example.COM "),
            normalized_email_hash("ada@example.com")
        );
        assert_eq!(normalized_email_hash("ada@example.com").len(), 64);
    }

    #[test]
    fn hash_differs_per_address_sad() {
        assert_ne!(
            normalized_email_hash("ada@example.com"),
            normalized_email_hash("bob@example.com")
        );
    }

    #[test]
    fn hash_is_not_a_plain_sha256_sad() {
        let plain = to_hex(&Sha256::digest("ada@example.com"));
        assert_ne!(normalized_email_hash("ada@example.com"), plain);
    }

    #[test]
    fn plausible_email_happy() {
        assert!(is_plausible_email("ada@example.com"));
        assert!(is_plausible_email(" a.b+c@mail.example.co.uk "));
    }

    #[test]
    fn implausible_email_sad() {
        for bad in [
            "",
            "ada",
            "ada@",
            "@example.com",
            "ada@example",
            "a b@example.com",
            "a@b@c.com",
            "ada@example.",
        ] {
            assert!(!is_plausible_email(bad), "{bad}");
        }
    }

    #[test]
    fn hint_masks_local_part_happy() {
        assert_eq!(email_hint(" Ada@Example.com"), "a•••@example.com");
        assert_eq!(email_hint("nope"), "•••");
    }

    struct Kind(&'static str);

    #[async_trait]
    impl InviteGrantHook for Kind {
        fn grant_kind(&self) -> &'static str {
            self.0
        }
        async fn apply(
            &self,
            _: &str,
            _: &str,
            _: &Valence,
        ) -> std::result::Result<(), InviteHookError> {
            Ok(())
        }
    }

    #[test]
    fn registry_replaces_by_kind_happy() {
        register_invite_grant_hook(Arc::new(Kind("test.registry")));
        register_invite_grant_hook(Arc::new(Kind("test.registry")));
        let count = HOOKS
            .read()
            .unwrap()
            .iter()
            .filter(|h| h.grant_kind() == "test.registry")
            .count();
        assert_eq!(count, 1);
        assert!(invite_grant_hook("test.registry").is_some());
        unregister_invite_grant_hook("test.registry");
        assert!(invite_grant_hook("test.registry").is_none());
    }
}
