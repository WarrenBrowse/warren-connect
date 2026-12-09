//! Authentication `/v2` at the forum broker: one login signed by the
//! account's registered key set, then a short-lived session whose tag
//! authenticates each forum request in place of the `/v1` wallet signature.
//!
//! The wire is `warren_contract::auth_v2`, at the audience
//! [`AUDIENCE_FORUM`]: a session or a tag granted for another audience
//! (warren-api) derives another key and fails here. Sessions live in memory
//! only, like every other session of this single-instance service, so the
//! secret their keys derive from is drawn at start and never leaves the
//! process: a restart ends every session, the client answers the
//! `session_expired` refusal with a fresh login, and no stored secret can
//! mint one.
//!
//! Once an account has registered a key set it is hybrid-only: its `/v1`
//! wallet signature is refused with `update_required`, unless the operator
//! rolls the rule back ([`V1Policy`]).
//!
//! A session is held to what warren-api records on every use: the route's
//! admission reads the account's key set (a moved account answers
//! `account_closed`) and, when the login named a device, asks the registry
//! whether that device was revoked (`session_expired`). Neither answer is
//! cached, and a read that fails refuses the request, so a session never
//! outlives a move or a revocation by more than the request in flight.

use std::collections::HashMap;
use std::sync::Mutex;

use rand::RngCore as _;
use warren_contract::account_keys::{KeyHolder, KeySet};
use warren_contract::auth_v2::{
    AUDIENCE_FORUM, AuthV2Error, LoginRequest, SESSION_TTL_SECS, SessionGrant, grant_session,
    parse_session_id, verify_request_tag,
};
use warren_contract::dto::DeviceId;
use warren_contract::ss58::{ACCOUNT_ID_LEN, AccountAddress};
use zeroize::Zeroizing;

use crate::error::AuthError;
use crate::verify::{TIMESTAMP_WINDOW_SECS, VerifiedIdentity, VerifiedRequest};

/// Length of a session id.
pub const SESSION_ID_LEN: usize = 16;

/// Length of the secret session keys derive from.
const SECRET_LEN: usize = 32;

/// Live sessions, all accounts together. A login past it is refused rather
/// than the map growing without bound under a flood of valid logins.
const MAX_SESSIONS: usize = 50_000;

/// Live sessions one account may hold. A device logs in again about once an
/// hour, so a handful covers every device of a household; past it the
/// session closest to its end makes room, so a looping client cannot fill
/// the map alone.
const MAX_SESSIONS_PER_ACCOUNT: usize = 8;

/// How long a key set read answers the next logins of its account from
/// memory. A login names any address it likes before it proves anything, so
/// without this a flood naming one registered account would cost a database
/// read per request. A budget per account would instead let anybody lock
/// that account out. A succession or a move reaches a login at most this
/// late; a session's use reads the key set uncached.
pub const KEY_SET_CACHE_SECS: u64 = 30;

/// Key sets the cache holds. Past it a read is simply not remembered.
const KEY_SET_CACHE_ENTRIES: usize = 4_096;

/// Whether a `/v1` wallet signature is still accepted, from
/// `WARREN_AUTH_V1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum V1Policy {
    /// Accepted for an account with no registered key set, refused with
    /// `update_required` for one that has registered.
    #[default]
    PerAccount,
    /// Accepted for every account, registered or not: the rollback.
    AcceptAll,
    /// Refused for every account.
    RefuseAll,
}

impl V1Policy {
    /// Reads the setting. Unset or empty is [`Self::PerAccount`].
    ///
    /// # Errors
    /// [`V1PolicyError`] for any other word, so a typo fails the start
    /// instead of picking a rule silently.
    pub fn parse(raw: Option<&str>) -> Result<Self, V1PolicyError> {
        match raw.map(str::trim) {
            None | Some("" | "per_account") => Ok(Self::PerAccount),
            Some("accept_all") => Ok(Self::AcceptAll),
            Some("refuse_all") => Ok(Self::RefuseAll),
            Some(_) => Err(V1PolicyError),
        }
    }
}

/// `WARREN_AUTH_V1` holds something other than the three words.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[error("WARREN_AUTH_V1 must be `per_account`, `accept_all` or `refuse_all`")]
pub struct V1PolicyError;

/// An account's key set as the Warren database answers it
/// (`public.forum_key_set`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredKeySet {
    /// The holder kind, `account` for a wallet.
    pub kind: String,
    /// The generation of the current statement.
    pub generation: i64,
    /// The current statement body, as `KeySet::statement_body` encodes it.
    pub statement: Vec<u8>,
    /// The account authenticates under `/v2` only: its wallet signature is
    /// refused under the per-account rule.
    pub hybrid_only: bool,
    /// The account moved to another address and is closed.
    pub closed: bool,
}

/// An account's id, the 32 bytes its address encodes.
type AccountId = [u8; ACCOUNT_ID_LEN];

/// One live session.
#[derive(Clone)]
struct Session {
    subject: String,
    account_id: AccountId,
    device: Option<DeviceId>,
    expires_at: u64,
}

/// The sessions this process granted, by id.
pub struct SessionTable {
    live: Mutex<HashMap<[u8; SESSION_ID_LEN], Session>>,
    max: usize,
}

impl Default for SessionTable {
    fn default() -> Self {
        Self::with_max(MAX_SESSIONS)
    }
}

impl std::fmt::Debug for SessionTable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionTable")
            .field("held", &self.held())
            .finish_non_exhaustive()
    }
}

impl SessionTable {
    /// A table of at most `max` live sessions. Deployments use
    /// [`SessionTable::default`]; a smaller cap lets a test reach it.
    #[must_use]
    pub fn with_max(max: usize) -> Self {
        Self {
            live: Mutex::default(),
            max,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<[u8; SESSION_ID_LEN], Session>> {
        self.live
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Records a session of `address`, from `device` when its login named
    /// one, until `expires_at`.
    ///
    /// # Errors
    /// [`AuthError::RateLimited`] when the table is full of live sessions.
    pub fn insert(
        &self,
        id: [u8; SESSION_ID_LEN],
        address: &AccountAddress,
        device: Option<DeviceId>,
        expires_at: u64,
        now_unix: u64,
    ) -> Result<(), AuthError> {
        let subject = address.encode();
        let mut live = self.lock();
        live.retain(|_, session| session.expires_at >= now_unix);
        let mut own: Vec<([u8; SESSION_ID_LEN], u64)> = live
            .iter()
            .filter(|(_, session)| session.subject == subject)
            .map(|(id, session)| (*id, session.expires_at))
            .collect();
        if own.len() >= MAX_SESSIONS_PER_ACCOUNT {
            own.sort_by_key(|(_, expires_at)| *expires_at);
            let excess = own.len() + 1 - MAX_SESSIONS_PER_ACCOUNT;
            for (id, _) in own.into_iter().take(excess) {
                live.remove(&id);
            }
        }
        if live.len() >= self.max {
            return Err(AuthError::RateLimited);
        }
        live.insert(
            id,
            Session {
                subject,
                account_id: *address.id(),
                device,
                expires_at,
            },
        );
        Ok(())
    }

    /// Sessions held, expired ones included until the next login drops them.
    #[must_use]
    pub fn held(&self) -> usize {
        self.lock().len()
    }

    /// The identity of a session still live at `now_unix`, and the device
    /// its login named.
    fn identity(
        &self,
        id: &[u8; SESSION_ID_LEN],
        now_unix: u64,
    ) -> Option<(VerifiedIdentity, Option<DeviceId>)> {
        let mut live = self.lock();
        let session = live.get(id)?;
        if session.expires_at < now_unix {
            live.remove(id);
            return None;
        }
        Some((
            VerifiedIdentity {
                pubkey: session.account_id,
                pubkey_ss58: session.subject.clone(),
            },
            session.device,
        ))
    }
}

/// Key sets read for logins, by account, each with the second it was read.
/// Only what the database answered is held, a missing set included; a read
/// that failed is not.
#[derive(Debug, Default)]
pub struct KeySetCache {
    held: Mutex<HashMap<AccountId, KeySetRead>>,
}

/// What a read answered, and the second it was read at.
type KeySetRead = (Option<StoredKeySet>, u64);

impl KeySetCache {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<AccountId, KeySetRead>> {
        self.held
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// What the database answered for `account` less than
    /// [`KEY_SET_CACHE_SECS`] before `now_unix`, if anything: `Some(None)`
    /// is a recent "no key set".
    #[must_use]
    pub fn get(&self, account: &AccountId, now_unix: u64) -> Option<Option<StoredKeySet>> {
        let held = self.lock();
        let (stored, read_at) = held.get(account)?;
        (now_unix.saturating_sub(*read_at) < KEY_SET_CACHE_SECS).then(|| stored.clone())
    }

    /// Remembers the answer read for `account` at `now_unix`.
    pub fn put(&self, account: AccountId, stored: Option<StoredKeySet>, now_unix: u64) {
        let mut held = self.lock();
        held.retain(|_, (_, read_at)| now_unix.saturating_sub(*read_at) < KEY_SET_CACHE_SECS);
        if held.len() < KEY_SET_CACHE_ENTRIES || held.contains_key(&account) {
            held.insert(account, (stored, now_unix));
        }
    }
}

/// The four header values of a session request.
#[derive(Clone)]
pub struct SessionHeaders {
    /// `X-Warren-Session`.
    pub session_id: [u8; SESSION_ID_LEN],
    /// `X-Warren-Tag`, 64 hex characters.
    pub tag_hex: String,
    /// `X-Warren-Timestamp`.
    pub timestamp: u64,
    /// `X-Warren-Nonce`, 32 hex characters.
    pub nonce_hex: String,
}

impl SessionHeaders {
    /// Reads the raw header values.
    ///
    /// # Errors
    /// [`AuthError::Header`] for a session id that is not 32 lowercase hex
    /// characters.
    pub fn parse(
        session: &str,
        tag_hex: String,
        timestamp: u64,
        nonce_hex: String,
    ) -> Result<Self, AuthError> {
        Ok(Self {
            session_id: parse_session_id(session).map_err(|_| AuthError::Header)?,
            tag_hex,
            timestamp,
            nonce_hex,
        })
    }
}

/// Leaves the session id, the tag and the nonce out: each is request
/// authenticator material.
impl std::fmt::Debug for SessionHeaders {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionHeaders")
            .field("timestamp", &self.timestamp)
            .finish_non_exhaustive()
    }
}

/// Why a login is refused, before it is mapped to an answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginRefusal {
    /// The body does not parse, or names a holder kind this broker does not
    /// serve.
    Malformed,
    /// The signed timestamp is outside the window.
    Clock,
    /// No key set of an account is registered for the subject.
    NotRegistered,
    /// The account moved and is closed.
    AccountClosed,
    /// The stored key set does not decode: the database holds something
    /// this build cannot read.
    Unreadable,
    /// The login does not verify: its fields, its audience, its subject or
    /// its signature. The contract's code says which, for the debug log.
    Refused(AuthV2Error),
}

impl From<LoginRefusal> for AuthError {
    fn from(refusal: LoginRefusal) -> Self {
        match refusal {
            LoginRefusal::Malformed => AuthError::Payload,
            LoginRefusal::Clock => AuthError::Clock,
            LoginRefusal::NotRegistered => AuthError::NotRegistered,
            LoginRefusal::AccountClosed => AuthError::AccountClosed,
            LoginRefusal::Unreadable => AuthError::Forum,
            LoginRefusal::Refused(_) => AuthError::Signature,
        }
    }
}

/// A login whose body parsed and whose clock is inside the window, before
/// its key set is read.
#[derive(Debug)]
pub struct PendingLogin {
    request: LoginRequest,
    address: AccountAddress,
}

impl PendingLogin {
    /// Parses a login body and checks what needs no database: the holder
    /// kind (accounts only: the forum serves wallets), the audience, the
    /// subject and the clock.
    ///
    /// # Errors
    /// [`LoginRefusal::Malformed`], [`LoginRefusal::Refused`] for another
    /// audience, [`LoginRefusal::Clock`].
    pub fn parse(body: &[u8], now_unix: u64) -> Result<Self, LoginRefusal> {
        let request: LoginRequest =
            serde_json::from_slice(body).map_err(|_| LoginRefusal::Malformed)?;
        if request.holder() != Ok(KeyHolder::Account) {
            return Err(LoginRefusal::Malformed);
        }
        if request.audience != AUDIENCE_FORUM {
            return Err(LoginRefusal::Refused(AuthV2Error::WrongAudience));
        }
        let address =
            AccountAddress::decode(&request.subject).map_err(|_| LoginRefusal::Malformed)?;
        if now_unix.abs_diff(request.timestamp) > TIMESTAMP_WINDOW_SECS {
            return Err(LoginRefusal::Clock);
        }
        Ok(Self { request, address })
    }

    /// The account the login names, in its canonical encoding.
    #[must_use]
    pub fn subject(&self) -> String {
        self.address.encode()
    }

    /// The account the login names.
    #[must_use]
    pub const fn address(&self) -> &AccountAddress {
        &self.address
    }

    /// The device the login names, which its session is bound to.
    #[must_use]
    pub const fn device(&self) -> Option<DeviceId> {
        self.request.device_id
    }

    /// The login's nonce, spent once the login verifies.
    #[must_use]
    pub fn nonce_hex(&self) -> &str {
        &self.request.nonce_hex
    }

    /// Unix seconds the login was signed at.
    #[must_use]
    pub const fn timestamp(&self) -> u64 {
        self.request.timestamp
    }

    /// Verifies the login against the account's stored key set: the set is
    /// an account's, the login's signature set covers its login row at this
    /// broker's audience, and the account is open. The closure is checked
    /// last, so only the account's own key learns that it moved.
    ///
    /// # Errors
    /// The [`LoginRefusal`] of the first check that fails.
    pub fn verify(&self, stored: Option<&StoredKeySet>) -> Result<(), LoginRefusal> {
        let stored = stored
            .filter(|stored| stored.kind == KeyHolder::Account.text_id())
            .ok_or(LoginRefusal::NotRegistered)?;
        let keys = KeySet::from_stored(KeyHolder::Account, self.address, &stored.statement)
            .map_err(|_| LoginRefusal::Unreadable)?;
        self.request
            .verify(AUDIENCE_FORUM, &keys)
            .map_err(LoginRefusal::Refused)?;
        if stored.closed {
            return Err(LoginRefusal::AccountClosed);
        }
        Ok(())
    }
}

/// The broker's half of authentication `/v2`.
pub struct AuthV2 {
    secret: Zeroizing<[u8; SECRET_LEN]>,
    /// Sessions granted by this process.
    pub sessions: SessionTable,
    /// Whether `/v1` is still accepted, and for whom.
    pub v1_policy: V1Policy,
    /// The key sets logins read, for a short while.
    pub key_sets: KeySetCache,
}

impl Default for AuthV2 {
    /// A fresh random secret and the per-account rule.
    fn default() -> Self {
        let mut auth = Self::with_secret([0u8; SECRET_LEN], V1Policy::default());
        // Drawn in place, so no copy of the secret is left outside the
        // zeroized buffer.
        rand::rngs::OsRng.fill_bytes(auth.secret.as_mut_slice());
        auth
    }
}

/// The secret stays out of every rendering.
impl std::fmt::Debug for AuthV2 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthV2")
            .field("sessions", &self.sessions)
            .field("v1_policy", &self.v1_policy)
            .finish_non_exhaustive()
    }
}

impl AuthV2 {
    /// A broker half under `secret` and `v1_policy`. Deployments draw the
    /// secret at random ([`AuthV2::default`] or [`AuthV2::with_policy`]); a
    /// fixed one lets the vectors replay.
    #[must_use]
    pub fn with_secret(secret: [u8; SECRET_LEN], v1_policy: V1Policy) -> Self {
        Self {
            secret: Zeroizing::new(secret),
            sessions: SessionTable::default(),
            v1_policy,
            key_sets: KeySetCache::default(),
        }
    }

    /// A random secret and `v1_policy`.
    #[must_use]
    pub fn with_policy(v1_policy: V1Policy) -> Self {
        Self {
            v1_policy,
            ..Self::default()
        }
    }

    /// Grants a session `id` to a verified login at `now_unix`, and records
    /// it.
    ///
    /// # Errors
    /// [`AuthError::RateLimited`] when the session table is full.
    pub fn grant(
        &self,
        login: &PendingLogin,
        id: [u8; SESSION_ID_LEN],
        now_unix: u64,
    ) -> Result<SessionGrant, AuthError> {
        let expires_at = now_unix.saturating_add(SESSION_TTL_SECS);
        self.sessions
            .insert(id, login.address(), login.device(), expires_at, now_unix)?;
        Ok(grant_session(
            self.secret.as_slice(),
            AUDIENCE_FORUM,
            &id,
            expires_at,
        ))
    }

    /// Verifies a session request: clock window, tag at this broker's
    /// audience, then a live session. Spends no nonce: the route admits the
    /// request past its gate, as a `/v1` one.
    ///
    /// # Errors
    /// [`AuthError::Clock`] outside the window, [`AuthError::Header`] for a
    /// malformed nonce or tag, [`AuthError::Signature`] for a tag that does not
    /// verify, [`AuthError::SessionExpired`] for a session past its expiry or
    /// unknown to this process.
    pub fn verify_request(
        &self,
        headers: &SessionHeaders,
        method: &str,
        path: &str,
        body: &[u8],
        now_unix: u64,
    ) -> Result<VerifiedRequest, AuthError> {
        if now_unix.abs_diff(headers.timestamp) > TIMESTAMP_WINDOW_SECS {
            return Err(AuthError::Clock);
        }
        verify_request_tag(
            self.secret.as_slice(),
            AUDIENCE_FORUM,
            &headers.session_id,
            method,
            path,
            headers.timestamp,
            &headers.nonce_hex,
            body,
            &headers.tag_hex,
        )
        .map_err(|err| match err {
            AuthV2Error::Malformed => AuthError::Header,
            _ => AuthError::Signature,
        })?;
        let (identity, device) = self
            .sessions
            .identity(&headers.session_id, now_unix)
            .ok_or(AuthError::SessionExpired)?;
        Ok(VerifiedRequest::from_session(
            identity,
            device,
            headers.nonce_hex.clone(),
            headers.timestamp,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_policy_reads_three_words_and_refuses_a_typo() {
        assert_eq!(V1Policy::parse(None), Ok(V1Policy::PerAccount));
        assert_eq!(V1Policy::parse(Some(" ")), Ok(V1Policy::PerAccount));
        assert_eq!(
            V1Policy::parse(Some("per_account")),
            Ok(V1Policy::PerAccount)
        );
        assert_eq!(V1Policy::parse(Some("accept_all")), Ok(V1Policy::AcceptAll));
        assert_eq!(V1Policy::parse(Some("refuse_all")), Ok(V1Policy::RefuseAll));
        assert_eq!(V1Policy::parse(Some("accept-all")), Err(V1PolicyError));
    }

    fn address(byte: u8) -> AccountAddress {
        AccountAddress::Legacy([byte; 32])
    }

    #[test]
    fn an_account_over_its_session_budget_loses_its_oldest_session() {
        let table = SessionTable::default();
        for i in 0..=MAX_SESSIONS_PER_ACCOUNT {
            let i = u8::try_from(i).expect("small");
            table
                .insert([i; 16], &address(1), None, 2_000 + u64::from(i), 1_000)
                .expect("room");
        }
        assert_eq!(table.held(), MAX_SESSIONS_PER_ACCOUNT);
        assert!(table.identity(&[0; 16], 1_000).is_none(), "the oldest went");
        assert!(table.identity(&[1; 16], 1_000).is_some());
    }

    #[test]
    fn a_session_is_refused_after_its_expiry_and_forgotten() {
        let table = SessionTable::default();
        table
            .insert(
                [7; 16],
                &address(2),
                Some(DeviceId::from_bytes([9; 16])),
                1_100,
                1_000,
            )
            .expect("room");
        let (identity, device) = table
            .identity(&[7; 16], 1_100)
            .expect("live at its last second");
        assert_eq!(identity.pubkey, [2; 32]);
        assert_eq!(identity.pubkey_ss58, address(2).encode());
        assert_eq!(
            device,
            Some(DeviceId::from_bytes([9; 16])),
            "the login's device"
        );
        assert!(table.identity(&[7; 16], 1_101).is_none());
        assert_eq!(table.held(), 0);
    }

    #[test]
    fn a_full_table_refuses_a_new_session_and_takes_one_once_a_session_ends() {
        let table = SessionTable::with_max(2);
        table
            .insert([1; 16], &address(1), None, 1_100, 1_000)
            .expect("room");
        table
            .insert([2; 16], &address(2), None, 1_200, 1_000)
            .expect("room");
        assert_eq!(
            table.insert([3; 16], &address(3), None, 1_300, 1_000),
            Err(AuthError::RateLimited)
        );
        table
            .insert([3; 16], &address(3), None, 1_300, 1_101)
            .expect("the first session ended, its place is free");
    }

    #[test]
    fn a_key_set_read_answers_from_memory_for_its_window_only() {
        let cache = KeySetCache::default();
        assert_eq!(cache.get(&[1; 32], 1_000), None, "nothing read yet");
        cache.put([1; 32], None, 1_000);
        assert_eq!(
            cache.get(&[1; 32], 1_000 + KEY_SET_CACHE_SECS - 1),
            Some(None)
        );
        assert_eq!(cache.get(&[1; 32], 1_000 + KEY_SET_CACHE_SECS), None);
    }

    #[test]
    fn the_secret_never_renders() {
        let auth = AuthV2::with_secret([0xab; 32], V1Policy::PerAccount);
        let rendered = format!("{auth:?}");
        assert!(!rendered.contains("171"), "{rendered}");
        assert!(!rendered.to_lowercase().contains("abab"), "{rendered}");
    }
}
