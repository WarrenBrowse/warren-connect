//! The shared golden vector of the forum login under authentication `/v2`,
//! `vectors/forum_login_v3.json` from the warren-vectors submodule: the
//! account's login to this broker, the session it is granted under the
//! broker's secret, the forum requests of `forum_login_v2.json` carrying the
//! session headers, the tag of a session granted for another audience, and
//! the two 401 bodies a client acts on. `auth_v2.json` brings the same
//! account's login to warren-api, which this broker must refuse.

use std::collections::BTreeMap;

use serde::Deserialize;
use warren_connect::auth_v2::StoredKeySet;
use warren_contract::ss58::AccountAddress;
use warrenguard_suite::SigAlg;
use warrenguard_suite::signature::{AnchorKey, KeyPurpose, PublicKey, SuccessionStatement};

fn read<T: serde::de::DeserializeOwned>(file: &str) -> T {
    let path = format!("{}/vectors/{file}", env!("CARGO_MANIFEST_DIR"));
    let raw = std::fs::read_to_string(&path)
        .unwrap_or_else(|_| panic!("{path} (git submodule update --init)"));
    serde_json::from_str(&raw).unwrap_or_else(|e| panic!("{file} parses: {e}"))
}

#[derive(Deserialize)]
pub struct Vector {
    pub schema: String,
    pub login: Login,
    pub session: Session,
    pub requests: Vec<TaggedRequest>,
    pub session_from_another_audience: ForeignTag,
    pub responses: BTreeMap<String, Response>,
}

#[derive(Deserialize)]
pub struct Login {
    pub method: String,
    pub path: String,
    pub key_set: KeySetJson,
    pub message_utf8: String,
    pub request_json: String,
}

#[derive(Deserialize, Clone)]
pub struct KeySetJson {
    pub kind: String,
    pub subject: String,
    pub generation: u64,
    pub keys: Vec<KeyJson>,
}

#[derive(Deserialize, Clone)]
pub struct KeyJson {
    pub alg: String,
    pub purpose: String,
    pub public_key_hex: String,
}

#[derive(Deserialize)]
pub struct Session {
    pub server_secret_hex: String,
    pub session_id_hex: String,
    pub session_key_hex: String,
    pub grant_json: String,
}

#[derive(Deserialize)]
pub struct TaggedRequest {
    pub name: String,
    pub method: String,
    pub path: String,
    pub body_utf8: String,
    pub timestamp: u64,
    pub nonce_hex: String,
    pub tag_hex: String,
    pub headers: BTreeMap<String, String>,
}

#[derive(Deserialize)]
pub struct ForeignTag {
    pub tag_hex: String,
    pub of_request: String,
    pub refusal: String,
}

#[derive(Deserialize)]
pub struct Response {
    pub status: u16,
    pub content_type: String,
    pub body_utf8: String,
}

/// The vector, its schema checked.
pub fn load() -> Vector {
    let vector: Vector = read("forum_login_v3.json");
    assert_eq!(vector.schema, "forum_login/v3");
    vector
}

/// The request named `name`.
pub fn request<'a>(vector: &'a Vector, name: &str) -> &'a TaggedRequest {
    vector
        .requests
        .iter()
        .find(|r| r.name == name)
        .unwrap_or_else(|| panic!("unknown forum_login_v3 request {name}"))
}

/// The answer named `name`.
pub fn response<'a>(vector: &'a Vector, name: &str) -> &'a Response {
    vector
        .responses
        .get(name)
        .unwrap_or_else(|| panic!("unknown forum_login_v3 answer {name}"))
}

#[derive(Deserialize)]
struct AuthV2 {
    logins: Vec<ApiLogin>,
}

#[derive(Deserialize)]
struct ApiLogin {
    name: String,
    verified_at: String,
    verdict: String,
    request_json: String,
}

/// The login body of `auth_v2.json` named `name`, with the audience it was
/// verified at and its verdict there.
pub fn api_login(name: &str) -> (String, String, String) {
    let vector: AuthV2 = read("auth_v2.json");
    let login = vector
        .logins
        .into_iter()
        .find(|l| l.name == name)
        .unwrap_or_else(|| panic!("unknown auth_v2 login {name}"));
    (login.request_json, login.verified_at, login.verdict)
}

/// The anchor keys a key set JSON names.
pub fn anchor_keys(json: &KeySetJson) -> Vec<AnchorKey> {
    json.keys
        .iter()
        .map(|k| AnchorKey {
            key: PublicKey::decode(
                SigAlg::from_text_id(&k.alg).expect("a suite"),
                &hex::decode(&k.public_key_hex).expect("hex"),
            )
            .expect("a key"),
            purpose: if k.purpose == "objects" {
                KeyPurpose::Objects
            } else {
                KeyPurpose::SuccessionOnly
            },
        })
        .collect()
}

/// The row `public.forum_key_set` answers for an account whose current set
/// is `keys` at `generation`.
pub fn stored(subject: &str, generation: u64, keys: Vec<AnchorKey>, closed: bool) -> StoredKeySet {
    let address = AccountAddress::decode(subject).expect("an address");
    StoredKeySet {
        kind: "account".into(),
        generation: i64::try_from(generation).expect("small"),
        statement: SuccessionStatement {
            subject: address.id().to_vec(),
            generation,
            keys,
        }
        .encode(),
        hybrid_only: true,
        closed,
    }
}

/// The vector account's stored key set.
pub fn stored_key_set(vector: &Vector) -> StoredKeySet {
    let json = &vector.login.key_set;
    assert_eq!(json.kind, "account");
    stored(&json.subject, json.generation, anchor_keys(json), false)
}

/// The 32-byte server secret of the vector.
pub fn server_secret(vector: &Vector) -> [u8; 32] {
    hex::decode(&vector.session.server_secret_hex)
        .expect("hex")
        .try_into()
        .expect("32 bytes")
}

/// The vector's session id.
pub fn session_id(vector: &Vector) -> [u8; 16] {
    hex::decode(&vector.session.session_id_hex)
        .expect("hex")
        .try_into()
        .expect("16 bytes")
}
