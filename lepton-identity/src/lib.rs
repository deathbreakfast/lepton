//! Identity Valence models and Argon2 password hashing for headless and SSR hosts.
//!
//! Generated tables (`user`, `account`, memberships, contacts, devices, service users) ship
//! without Leptos so workers and adapters can share one schema surface. Hash passwords with
//! [`auth::hash_password`], assign signup ownership with [`ownership`], then wire sessions in
//! [`lepton_host_adapter`](../lepton_host_adapter/index.html).
//!
//! # Features
//!
//! - **Identity models** — Exposes [`generated`] Valence types for users, accounts,
//!   contacts, and devices so workers and hosts share one schema surface
//!   ([Model overview](#model-overview)).
//! - **Password hashing** — Provides Argon2 PHC strings from [`auth::hash_password`]
//!   when persisting credentials at signup or reset ([Hash a password](#hash-a-password)).
//! - **Signup ownership** — Assigns the founding user with
//!   [`ownership::ensure_signup_identity_ownership`] after anonymous signup creates
//!   bare ids ([Signup ownership](#signup-ownership)).
//! - **Product composition** — Lets a product row hop to [`generated::User`] when the
//!   schema points at Lepton `user` ([Product composition](#product-composition)).
//! - **Service users** — Gives a user non-human accounts they own, for automation clients, CI jobs,
//!   webhook consumers, or agents. Each service user acts in Valence as its own service actor,
//!   so what it does is attributed to the service user, and the host decides who may create
//!   service users ([Install the service user gate](#install-the-service-user-gate)).
//! - **Storage constants** — Names router logical DBs in [`embedded_surreal`] for
//!   host Valence wiring ([Model overview](#model-overview)).
//! - **Session / axum-login** — Points hosts at session boot on
//!   [`lepton_host_adapter`](../lepton_host_adapter/index.html#host-wiring) when login
//!   cookies and higgs snapshots are required.
//!
//! # Getting started
//!
//! ## Hash a password
//!
//! Provides Argon2 PHC password hashes for signup and reset so workers and SSR hosts
//! persist comparable credentials.
//!
//! Prerequisites: none beyond this crate.
//!
//! 1. Call [`auth::hash_password`] with the plaintext password.
//! 2. Persist the returned PHC string on the user row.
//! 3. Assert the string starts with `$argon2` (or verify later with Argon2).
//!
//! ```rust
//! use lepton_identity::auth::hash_password;
//!
//! let phc = hash_password("ValidPass123!").expect("hash");
//! assert!(phc.starts_with("$argon2"));
//! ```
//!
//! ## Install the service user gate
//!
//! A service user is a non-human account that a user owns. The service user gate is the host's
//! answer to two questions: who may create service users, and who may manage every service
//! user whoever owns it (usually super users). Install it once at host boot, before serving
//! requests; until a gate is installed, nobody can create service users and nobody can manage
//! a service user they do not own. Valence consults the gate on every write to the
//! `service_user_account` table, so server functions, background tasks, and scheduled jobs all
//! get the same answer.
//!
//! Prerequisites: a Valence handle per request whose actor is the signed-in user. A gate
//! that reads permission tables must use raw backend reads, since it runs inside privacy
//! checks, and must never switch the caller to `Actor::System`.
//!
//! 1. Implement [`service_users::ServiceUserGate`]: `may_create_service_user` and
//!    `may_manage_any_service_user`, both reading the caller from `valence.actor()`.
//! 2. Call [`service_users::install_service_user_gate`] once at boot. A second call returns
//!    [`service_users::ServiceUserGateAlreadyInstalled`] and keeps the first gate.
//! 3. Create and manage service users through `lepton_auth::service_users` with the request
//!    Valence.
//!
//! Hosts that use Gauge don't need to write a gate:
//! `gauge::service_users::GaugeServiceUserGate` answers from the `lepton.service_user.create`
//! and `lepton.service_user.manage_any` permissions and a seeded "Service user creators"
//! group. The example below is a hand-written gate for a host without Gauge.
//!
//! ```rust
//! use std::sync::Arc;
//!
//! use lepton_identity::service_users::{install_service_user_gate, installed_service_user_gate, ServiceUserGate, ServiceUserGateError};
//! use valence::Valence;
//!
//! /// Named users may create service users; nobody manages other people's service users.
//! struct ServiceUserCreators(Vec<String>);
//!
//! #[async_trait::async_trait]
//! impl ServiceUserGate for ServiceUserCreators {
//!     async fn may_create_service_user(&self, v: &Valence) -> Result<bool, ServiceUserGateError> {
//!         Ok(v.actor().user_id().is_some_and(|id| self.0.iter().any(|c| c == id)))
//!     }
//!     async fn may_manage_any_service_user(&self, _v: &Valence) -> Result<bool, ServiceUserGateError> {
//!         Ok(false)
//!     }
//! }
//!
//! install_service_user_gate(Arc::new(ServiceUserCreators(vec!["alice".into()]))).expect("first install");
//! assert!(installed_service_user_gate().is_some());
//! assert!(install_service_user_gate(Arc::new(ServiceUserCreators(vec![]))).is_err());
//! ```
//!
//! A registered service user acts as `Actor::ServiceUser { service_name: "svc:<id>" }`;
//! [`service_users::ServiceUserId`] builds and parses that actor, and
//! [`service_users::ServiceUserHandle`] validates handles such as `spectra-agent`. Service
//! user actors, registered or built-in, pass none of these rules, so a service user never
//! manages itself. [Built-in and registered service
//! users](service_users#built-in-and-registered-service-users) explains how the two kinds
//! differ. Next: create and manage service users with `lepton_auth::service_users` ([Create
//! and manage a service user](../lepton_auth/index.html#create-and-manage-a-service-user)).
//!
//! ## User, service user, System
//!
//! Callers reach Valence as one of these [`Actor`](valence::Actor)s:
//!
//! | Caller | Actor | What it is |
//! |--------|-------|------------|
//! | User | `Actor::User` | A signed-in person. Owns accounts and service users. |
//! | Registered service user | `Actor::ServiceUser { "svc:<id>" }` | A non-human account a user owns, with a row in `service_user_account`, a status, and an owner who answers for it. |
//! | Built-in service user | `Actor::ServiceUser { "cron" }` and similar | A name host code asserts for its own background work. No row, no owner. |
//! | System | `Actor::System` | The platform itself, for jobs that started as System. |
//!
//! The built-in `AUTHENTICATED` privacy rule means "a signed-in user, or System". A service
//! user, registered or built-in, does not satisfy it, so a table readable by `AUTHENTICATED`
//! is not readable by a service user. To let a registered service user reach rows, name an
//! owner rule on the table: [`service_users::SERVICE_USER_ACTIVE`] gives an active service
//! user exactly the rows its owner owns, through the table's `user` field.
//!
//! The Rust model is `ServiceUserAccount` ([`generated::ServiceUserAccount`]); its table is
//! `service_user_account`. "Service user" is the name everywhere else.
//!
//! ```rust
//! use lepton_identity::service_users::{is_managed_service_name, ServiceUserId};
//! use valence::Actor;
//!
//! // A new service user gets an id, and the id names the actor it acts as.
//! let id = ServiceUserId::new_v4();
//! let actor = id.actor();
//! assert!(is_managed_service_name(&format!("svc:{}", id.as_str())));
//! assert_eq!(ServiceUserId::from_actor(&actor), Some(id));
//!
//! // A built-in service user and a person never resolve to a registered service user.
//! let cron = Actor::ServiceUser { service_name: "cron".into() };
//! assert_eq!(ServiceUserId::from_actor(&cron), None);
//! assert_eq!(ServiceUserId::from_actor(&Actor::User { user_id: "alice".into() }), None);
//! ```
//!
//! ## Authenticating with a token
//!
//! People and service users call a host's APIs with Lepton tokens ([`tokens`]). A personal
//! token acts as its person; a service user token acts as its service user. Both look like
//! `lptk_<token id>_<64 hex characters>`, are shown once, and carry the API scopes they may
//! call and an expiry 30 or 90 days out. Lepton keeps only a SHA-256 hash of the secret, in
//! the `personal_token` or `service_user_token` table. Tokens are minted with
//! `lepton_auth::tokens::create_personal_token` and
//! `lepton_auth::service_users::create_service_user_token`, both after a step-up.
//!
//! On each request the host does this, or mounts `lepton_host_adapter::bearer_middleware`, which does:
//!
//! 1. Read the `Authorization: Bearer` value and call [`tokens::verify_bearer_token`] with a
//!    Valence handle. It checks the token's shape, hash, revoked and expiry times, and who it
//!    acts as: the person must be active, and a service user must pass
//!    [`service_users::active_service_user_owner`], so a suspended or deleted service user (or
//!    one whose owner was erased) is refused. `None` covers every failure alike.
//! 2. Refuse the request when the token lacks the scope for the API it calls
//!    ([`tokens::VerifiedToken::has_scope`]; `lepton_host_adapter::require_scope` per route).
//! 3. Open Valence as [`tokens::TokenPrincipal::actor`] and run the request, so the person's or
//!    service user's own permissions decide what it may do.
//!
//! Suspending a service user with `lepton_auth::service_users::suspend_service_user` stops its
//! tokens at the next request; resuming restores them. Revoking a token stops that token only.
//! Hosts that authenticate service users some other way can still call
//! [`service_users::active_service_user_owner`] directly. This part of the API is a preview and
//! may change as hosts report what they need.
//!
//! ## Model overview
//!
//! [`generated`] holds the Valence models (from `schemas/` via `valence_codegen`):
//!
//! - `Account` — legal identity with a required founding `user` FK (set at signup/OAuth),
//!   optional primaries, and Cascade `emails` / `phones`. Product shape today is one
//!   founding User + Owner membership.
//! - `AccountEmail` / `AccountPhone` — contacts owned by `Account` (unique `address` /
//!   `e164`, per-row `verified_at`).
//!
//! ### Protected fields (system-only to write)
//!
//! The owner can edit their own `User` and `Account` rows, except these fields, which only
//! System writes. `update.always_allow` holds `SYSTEM_ONLY`, and
//! [`protected_fields::USER_PROTECTED_FIELDS`] / [`protected_fields::ACCOUNT_PROTECTED_FIELDS`]
//! sit in `update.block`, so an owner save that changes one is refused.
//!
//! | Table | System-only to write |
//! |-------|----------------------|
//! | `User` | `status`, `user_type`, `confirmed_at`, `id_verified_at`, `password_hash` |
//! | `Account` | `plan`, `status` |
//!
//! `User.password_hash` is also system-only to read, so a session `User` holds `None` there.
//! Check a typed password against it with [`protected_fields::stored_password_hash`], which
//! reads the stored hash without switching actors. Validating tests: `lepton-auth`
//! `protected_fields` and `password_hash_privacy`.
//!
//! ### `AccountEmail` read privacy
//!
//! Email addresses are owner and System readable. Entity `read` uses
//! `always_allow: [SYSTEM_ONLY]` plus `defer_to_edge: "account"` (Account founding
//! user). There is no field-level read policy on `address`: Valence sync field
//! filtering does not honor field `defer_to_edge`, so a `SYSTEM_ONLY` field policy
//! would hide the address from owners who already passed entity defer.
//!
//! | Actor | `AccountEmail::get` |
//! |-------|---------------------|
//! | System | Reads address |
//! | Account owner (via Account.user) | Reads address |
//! | Other authenticated user | Denied (`Ok(None)` or Privacy error) |
//!
//! Auth flows (login, signup, reset) mint System Valence explicitly. UI labels
//! should use display name + short user id, not email, under viewer Valence.
//! Validating tests: `lepton-auth` `account_email_owner_privacy` and
//! `lepton-identity` `account_email_owner_policy_contract`.
//!
//! - `User.primary_email` / `primary_phone` — login FKs only (no email/phone collections
//!   on `User`).
//! - `AccountMembership`, `LinkedIdentity`, `AuthDevice` / `AuthDeviceCeremony` — membership,
//!   OAuth, and trusted devices.
//! - `ServiceUserAccount` — a service user: owner (`user`), handle, display name, description,
//!   and status (`active` / `suspended`). Only the owner, and users the service user gate lets
//!   manage any service user, can read or change it. Owner, creator, and handle never change
//!   after creation, and deleting the owner's user deletes their service users
//!   ([`service_users`]).
//!
//! Password hashing: [`auth`]. Session types live in `lepton-host-adapter`. Signup ownership
//! and membership side effects: [`ownership`], [`side_effects`]. Router constants:
//! [`embedded_surreal`].
//!
//! ## Product composition
//!
//! Point a product Valence model at Lepton's `user` table with a `Record("user")` field
//! and a `HasOne` connection whose `model` is `lepton_identity::generated::User` (same
//! pattern host-adapter token schemas use). After codegen, hop with the instance method
//! `get_user(&valence)` (and `user_thing()` for the raw [`RecordId`](valence::RecordId)).
//!
//! Prerequisites: product schema codegen that emits the `get_user_used` hop; a loaded product
//! row and Valence handle. Errors: Valence load failures bubble from `get_user_used`.
//! Next: apply `OWNER_BY_USER_FIELD` when the product row is owned by that user (privacy
//! choice, separate from the hop API).
//!
//! ```rust,ignore
//! // Schema sketch (valence_schema!): FieldType::Record("user") + HasOne connection
//! // model: "lepton_identity::generated::User"
//! use valence::Valence;
//!
//! async fn load_owner(order: &Order, valence: &Valence) -> valence::Result<()> {
//!     let user = order
//!         .get_user(
//!             valence,
//!             valence::use_!(r#"In this **docs example**, we **follow the order’s user link** so the sample can show how product rows load their owner. Readers of the crate docs only."#),
//!         )
//!         .await?;
//!     let expected = "user:demo";
//!     assert_eq!(user.id().to_string(), expected);
//!     Ok(())
//! }
//! ```
//!
//! ## Signup ownership
//!
//! After anonymous signup creates bare user and account ids, call
//! [`ownership::ensure_signup_identity_ownership`] so the founding user owns the account.
//! On success the function returns `Ok(())`; Valence errors surface as
//! [`valence::Result`].
//!
//! Prerequisites: bare user and account ids already inserted. Next: continue signup
//! confirmation / session creation in the host.
//!
//! ```rust,no_run
//! use lepton_identity::ownership::ensure_signup_identity_ownership;
//! use valence::Valence;
//!
//! async fn after_signup(valence: &Valence, user_bare: &str, account_bare: &str) -> valence::Result<()> {
//!     let result = ensure_signup_identity_ownership(valence, user_bare, account_bare, &[]).await;
//!     assert!(matches!(result, Ok(())));
//!     result
//! }
//! ```
//!
//! # Feature flags
//!
//! | Feature | Engine id on [`embedded_surreal::IDENTITY_DEFAULT_STORAGE`] |
//! |---------|--------------------------------------------------------------|
//! | `db-sqlite` (default) | `valence::SQLITE_ENGINE_ID` — local / embedded `SQLite` |
//! | `db-hybrid` | `valence::HYBRID_ENGINE_ID` — host router with mixed backends |
//! | `test-utils` | Fault-injection hooks for side-effect contract tests |
//!
//! Pick one storage feature per binary. Worker crates that only need models can disable
//! default features and omit both when they do not open Valence storage.
//!
//! # Further reading
//!
//! - [Hash a password](#hash-a-password) / [Product composition](#product-composition) / [Signup ownership](#signup-ownership)
//! - [`generated`] — Valence identity models
//! - [`auth::hash_password`] — Argon2 PHC helper
//! - [`ownership`] / [`side_effects`] — signup ownership and mutation hooks
//! - [`profiles`] — the default display name and the email display name backfill
//! - [`config`] — host settings such as the service user limit per owner
//! - [`device_signin`] — device sign-in (RFC 8628): device and user codes, and the
//!   `device_authorization` and `signed_in_device` tables' privacy rules
//! - [`service_users`] — service user ids, handles, the service user gate, and the
//!   `service_user_account` table's privacy rules
//! - [`tokens`] — personal and service user tokens: the `lptk_` format, scopes, lifetimes,
//!   and the bearer check
//! - [`lepton_host_adapter`](../lepton_host_adapter/index.html) — axum-login session bridge

pub mod auth;
pub mod config;
pub mod device_signin;
/// Logical database name/storage constants for identity schemas.
pub mod embedded_surreal;
/// Build-generated Valence models for identity tables (see the [crate-level
/// overview](self)).
pub mod generated;
/// Signup-time row ownership assignment for identity models.
pub mod ownership;
pub mod privacy_policies;
pub mod profiles;
pub mod protected_fields;
pub mod service_users;
/// Valence mutation side effects for identity models.
pub mod side_effects;
pub mod tokens;

mod schemas;
