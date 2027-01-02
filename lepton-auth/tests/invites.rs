//! Email invites (`lepton_auth::invites`): recorded without a lookup, applied when the invitee
//! verifies the address, and readable only by the inviter and the invitee.
//!
//! The hook registry is process-wide, so each test registers its own grant kind.

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::similar_names)]

#[path = "support/mod.rs"]
mod support;

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use chrono::Utc;
use lepton_auth::contacts::{add_account_email, mark_account_email_verified};
use lepton_auth::invites::{record_invite, redeem_for_user, InviteError, RedeemReport};
use lepton_host_adapter::generated::{
    Account, AccountMembership, AccountMembershipRole, AccountPlan, AccountStatus, PendingInvite,
    User, UserStatus, UserUserType,
};
use lepton_identity::invites::{
    normalized_email_hash, register_invite_grant_hook, InviteGrantHook, InviteHookError,
};
use lepton_identity::ownership::bare_id_from_record;
use support::{system_valence, user_valence};
use valence::{Model, RecordId, StringPredicate, Valence};

/// Records what the hook saw; fails while `fail` is set.
#[derive(Default)]
struct Seen {
    calls: Mutex<Vec<(String, String, Option<String>)>>,
    fail: Mutex<bool>,
}

struct TestHook {
    kind: &'static str,
    seen: Arc<Seen>,
}

#[async_trait]
impl InviteGrantHook for TestHook {
    fn grant_kind(&self) -> &'static str {
        self.kind
    }

    async fn apply(
        &self,
        payload: &str,
        email_hash: &str,
        v: &Valence,
    ) -> Result<(), InviteHookError> {
        self.seen.calls.lock().unwrap().push((
            payload.to_string(),
            email_hash.to_string(),
            v.actor().user_id().map(str::to_string),
        ));
        if *self.seen.fail.lock().unwrap() {
            return Err(InviteHookError::new("store unavailable"));
        }
        Ok(())
    }
}

fn install(kind: &'static str) -> Arc<Seen> {
    let seen = Arc::new(Seen::default());
    register_invite_grant_hook(Arc::new(TestHook {
        kind,
        seen: Arc::clone(&seen),
    }));
    seen
}

async fn seed_user(v: &Valence) -> (RecordId, String) {
    let now = Utc::now();
    let user = User::new(
        Some(UserUserType::Person),
        None,
        Some(UserStatus::Active),
        None,
        None,
        None,
        None,
        None,
        now,
        now,
    )
    .expect("user");
    let id = User::create(user, v, valence::use_!("**Test:** Fixture **User** save for `tests` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
        .await
        .expect("create user")
        .id()
        .cloned()
        .expect("user id");
    let bare = bare_id_from_record(&id);
    let account = Account::new(
        format!("acct-{bare}"),
        id.clone(),
        Some(AccountPlan::Free),
        Some(AccountStatus::Active),
        None,
        None,
        now,
        now,
    )
    .expect("account");
    let account = Account::create(account, v, valence::use_!("**Test:** Fixture **Account** save for `tests` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
        .await
        .expect("create account")
        .id()
        .cloned()
        .expect("account id");
    let m = AccountMembership::new(account, id.clone(), AccountMembershipRole::Owner, now, now)
        .expect("membership");
    AccountMembership::create(m, v, valence::use_!("**Test:** Fixture **Account Membership** save for `tests` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
        .await
        .expect("create membership");
    (id, bare)
}

/// Seed a person whose primary email is `address`, verified. Verifying runs redemption.
async fn seed_verified(v: &Valence, address: &str) -> String {
    let (id, bare) = seed_user(v).await;
    let account = lepton_auth::contacts::account_for_user(v, &id)
        .await
        .expect("account");
    let email = add_account_email(v, &account, address)
        .await
        .expect("add email");
    mark_account_email_verified(v, &email)
        .await
        .expect("verify");
    bare
}

async fn invites_for(email: &str, v: &Valence) -> Vec<PendingInvite> {
    PendingInvite::query(v, valence::use_!("**Test:** Fixture **Pending Invite** list for `tests` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
        .where_email_hash(StringPredicate::Equals(normalized_email_hash(email)))
        .await
        .expect("query invites")
}

#[tokio::test]
async fn verifying_the_invited_email_applies_the_invite_happy() {
    let system = system_valence("invites-apply").await;
    let seen = install("test.apply");
    let (_, inviter) = seed_user(&system).await;
    let iv = user_valence(&system, &inviter);

    record_invite(
        "Ada.Apply@Example.com ",
        "test.apply",
        r#"{"book":"b1"}"#,
        &iv,
    )
    .await
    .expect("record");
    assert_eq!(invites_for("ada.apply@example.com", &system).await.len(), 1);

    let invitee = seed_verified(&system, "ada.apply@example.com").await;

    let calls = seen.calls.lock().unwrap().clone();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].0, r#"{"book":"b1"}"#);
    assert_eq!(calls[0].1, normalized_email_hash("ada.apply@example.com"));
    assert_eq!(
        calls[0].2.as_deref(),
        Some(invitee.as_str()),
        "hook runs as the invitee"
    );
    assert!(invites_for("ada.apply@example.com", &system)
        .await
        .is_empty());

    // Signing in later finds nothing left to apply.
    assert_eq!(
        redeem_for_user(&invitee, &system).await,
        RedeemReport::default()
    );
}

#[tokio::test]
async fn a_different_email_gets_nothing_sad() {
    let system = system_valence("invites-other").await;
    let seen = install("test.other");
    let (_, inviter) = seed_user(&system).await;
    record_invite(
        "ada.other@example.com",
        "test.other",
        "{}",
        &user_valence(&system, &inviter),
    )
    .await
    .expect("record");

    let bob = seed_verified(&system, "bob.other@example.com").await;
    assert_eq!(
        redeem_for_user(&bob, &system).await,
        RedeemReport::default()
    );
    assert!(seen.calls.lock().unwrap().is_empty());
    assert_eq!(invites_for("ada.other@example.com", &system).await.len(), 1);
}

#[tokio::test]
async fn an_unverified_email_gets_nothing_sad() {
    let system = system_valence("invites-unverified").await;
    let seen = install("test.unverified");
    let (_, inviter) = seed_user(&system).await;
    record_invite(
        "ada.unv@example.com",
        "test.unverified",
        "{}",
        &user_valence(&system, &inviter),
    )
    .await
    .expect("record");

    let (id, bare) = seed_user(&system).await;
    let account = lepton_auth::contacts::account_for_user(&system, &id)
        .await
        .expect("account");
    add_account_email(&system, &account, "ada.unv@example.com")
        .await
        .expect("add email");
    assert_eq!(
        redeem_for_user(&bare, &system).await,
        RedeemReport::default()
    );
    assert!(seen.calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_failing_hook_keeps_the_invite_sad() {
    let system = system_valence("invites-fail").await;
    let seen = install("test.fail");
    *seen.fail.lock().unwrap() = true;
    let (_, inviter) = seed_user(&system).await;
    record_invite(
        "ada.fail@example.com",
        "test.fail",
        "{}",
        &user_valence(&system, &inviter),
    )
    .await
    .expect("record");

    let invitee = seed_verified(&system, "ada.fail@example.com").await;
    assert_eq!(invites_for("ada.fail@example.com", &system).await.len(), 1);

    *seen.fail.lock().unwrap() = false;
    let report = redeem_for_user(&invitee, &system).await;
    assert_eq!(report.applied, 1);
    assert!(invites_for("ada.fail@example.com", &system)
        .await
        .is_empty());
}

#[tokio::test]
async fn an_expired_invite_is_dropped_without_applying_sad() {
    let system = system_valence("invites-expired").await;
    let seen = install("test.expired");
    let (inviter_id, inviter) = seed_user(&system).await;
    let past = Utc::now() - chrono::Duration::days(1);
    let row = PendingInvite::new(
        inviter_id,
        normalized_email_hash("ada.exp@example.com"),
        "test.expired".into(),
        "{}".into(),
        past - chrono::Duration::days(30),
        past,
    )
    .expect("row");
    PendingInvite::create(row, &user_valence(&system, &inviter), valence::use_!("**Test:** Fixture **Pending Invite** save for `tests` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
        .await
        .expect("create");

    seed_verified(&system, "ada.exp@example.com").await;
    assert!(seen.calls.lock().unwrap().is_empty());
    assert!(invites_for("ada.exp@example.com", &system).await.is_empty());
}

#[tokio::test]
async fn only_the_inviter_and_invitee_read_an_invite_sad() {
    let system = system_valence("invites-read").await;
    install("test.read");
    let (_, inviter) = seed_user(&system).await;
    let (_, stranger) = seed_user(&system).await;
    record_invite(
        "ada.read@example.com",
        "test.read",
        "{}",
        &user_valence(&system, &inviter),
    )
    .await
    .expect("record");

    assert_eq!(
        invites_for("ada.read@example.com", &user_valence(&system, &inviter))
            .await
            .len(),
        1
    );
    assert!(
        invites_for("ada.read@example.com", &user_valence(&system, &stranger))
            .await
            .is_empty()
    );
}

#[tokio::test]
async fn recording_answers_the_same_with_or_without_an_account_happy() {
    let system = system_valence("invites-same").await;
    let (_, inviter) = seed_user(&system).await;
    let iv = user_valence(&system, &inviter);
    seed_verified(&system, "has.account@example.com").await;

    let known = record_invite("has.account@example.com", "test.same", "{}", &iv).await;
    let unknown = record_invite("no.account@example.com", "test.same", "{}", &iv).await;
    assert_eq!(known, Ok(()));
    assert_eq!(unknown, Ok(()));

    // Sending the same invite twice keeps one row.
    record_invite("no.account@example.com", "test.same", "{}", &iv)
        .await
        .expect("again");
    assert_eq!(
        invites_for("no.account@example.com", &system).await.len(),
        1
    );
}

#[tokio::test]
async fn recording_refuses_bad_input_sad() {
    let system = system_valence("invites-bad").await;
    let (_, inviter) = seed_user(&system).await;
    let iv = user_valence(&system, &inviter);

    assert_eq!(
        record_invite("not-an-email", "test.bad", "{}", &iv).await,
        Err(InviteError::InvalidEmail)
    );
    assert_eq!(
        record_invite("ada@example.com", "", "{}", &iv).await,
        Err(InviteError::InvalidGrant)
    );
    let big = "x".repeat(lepton_identity::invites::MAX_INVITE_PAYLOAD_BYTES + 1);
    assert_eq!(
        record_invite("ada@example.com", "test.bad", &big, &iv).await,
        Err(InviteError::InvalidGrant)
    );
    assert_eq!(
        record_invite("ada@example.com", "test.bad", "{}", &system).await,
        Err(InviteError::NotSignedIn)
    );
}

#[tokio::test]
async fn recording_is_rate_limited_per_inviter_sad() {
    let system = system_valence("invites-limit").await;
    let (_, inviter) = seed_user(&system).await;
    let iv = user_valence(&system, &inviter);
    for n in 0..lepton_auth::invites::INVITES_PER_MINUTE {
        record_invite(&format!("p{n}@example.com"), "test.limit", "{}", &iv)
            .await
            .expect("within limit");
    }
    assert_eq!(
        record_invite("one.more@example.com", "test.limit", "{}", &iv).await,
        Err(InviteError::RateLimited)
    );
}
