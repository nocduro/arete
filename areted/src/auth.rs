use std::time::{Duration, SystemTime, UNIX_EPOCH};

use argon2::password_hash::SaltString;
use argon2::password_hash::rand_core::{OsRng, RngCore};
use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use hmac::{Hmac, Mac};
use salvo::http::cookie;
use salvo::prelude::*;
use sha2::Sha256;

use crate::state::SessionKey;

type HmacSha256 = Hmac<Sha256>;

pub const SESSION_COOKIE: &str = "session";
pub const SESSION_TTL: Duration = Duration::from_hours(24);

// --- Password hashing ---

#[allow(unused)]
pub fn hash_password(password: &str) -> Result<String, argon2::password_hash::Error> {
    let salt = SaltString::generate(&mut OsRng);
    let hash = Argon2::default().hash_password(password.as_bytes(), &salt)?;
    Ok(hash.to_string())
}

pub fn verify_password(password: &str, hash: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

// --- HMAC key ---

// Deliberately not Clone: it's shared as `Arc<HmacKey>`, and a secret
// that copies easily leaks easily.
pub struct HmacKey(pub [u8; 32]);

impl HmacKey {
    pub fn generate() -> Self {
        let mut key = [0u8; 32];
        OsRng.fill_bytes(&mut key);
        Self(key)
    }
}

// --- HMAC cookie signing ---

pub fn create_signed_cookie(username: &str, key: &[u8]) -> String {
    let expiry = SystemTime::now().duration_since(UNIX_EPOCH).unwrap() + SESSION_TTL;
    let payload = format!("{username}:{}", expiry.as_secs());
    let payload_b64 = BASE64.encode(&payload);

    let mut mac = HmacSha256::new_from_slice(key).unwrap();
    mac.update(payload.as_bytes());
    let sig = BASE64.encode(mac.finalize().into_bytes());

    format!("{payload_b64}.{sig}")
}

pub fn verify_signed_cookie(cookie_value: &str, key: &[u8]) -> Option<String> {
    let (payload_b64, sig_b64) = cookie_value.split_once('.')?;
    let payload = String::from_utf8(BASE64.decode(payload_b64).ok()?).ok()?;
    let sig = BASE64.decode(sig_b64).ok()?;

    let mut mac = HmacSha256::new_from_slice(key).unwrap();
    mac.update(payload.as_bytes());
    mac.verify_slice(&sig).ok()?;

    let (username, expiry_str) = payload.rsplit_once(':')?;
    let expiry: u64 = expiry_str.parse().ok()?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    if now > expiry {
        return None;
    }

    Some(username.to_string())
}

// --- Auth guard middleware ---

pub struct AuthGuard;

#[handler]
impl AuthGuard {
    async fn handle(
        &self,
        req: &mut Request,
        depot: &mut Depot,
        res: &mut Response,
        ctrl: &mut FlowCtrl,
    ) {
        let key = depot.obtain::<SessionKey>().unwrap();

        let username = req
            .cookie(SESSION_COOKIE)
            .and_then(|c| verify_signed_cookie(c.value(), &key.0));

        if let Some(username) = username {
            depot.insert("current_user", username);
            ctrl.call_next(req, depot, res).await;
        } else if req.headers().get("HX-Request").is_some() {
            // htmx request — don't redirect (htmx would swap login HTML into the target).
            // Send HX-Redirect so htmx does a full-page navigation to login.
            res.status_code(StatusCode::UNAUTHORIZED);
            res.headers_mut()
                .insert("HX-Redirect", "/login".parse().unwrap());
            ctrl.skip_rest();
        } else {
            let path = req.uri().path();
            let redirect = if path == "/" || path == "/logout" {
                "/login".to_string()
            } else {
                format!("/login?next={path}")
            };
            res.render(Redirect::other(redirect));
            ctrl.skip_rest();
        }
    }
}

// --- Session helpers ---

pub fn has_valid_session(req: &Request, key: &HmacKey) -> bool {
    req.cookie(SESSION_COOKIE)
        .and_then(|c| verify_signed_cookie(c.value(), &key.0))
        .is_some()
}

pub fn set_session_cookie(res: &mut Response, username: &str, key: &HmacKey) {
    let cookie_value = create_signed_cookie(username, &key.0);
    let cookie = cookie::Cookie::build((SESSION_COOKIE, cookie_value))
        .path("/")
        .http_only(true)
        .same_site(cookie::SameSite::Strict)
        .secure(true)
        .build();
    res.add_cookie(cookie);
}

pub fn remove_session_cookie(res: &mut Response) {
    res.remove_cookie(SESSION_COOKIE);
}
