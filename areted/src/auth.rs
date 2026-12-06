//! Web login: password checks and the session cookie.
//!
//! A session cookie is `base64(username:expiry).base64(mac)`. The MAC
//! is keyed with the per-process [`HmacKey`] and also covers the user's
//! password hash, so a cookie stops verifying when the daemon restarts,
//! when that user's password changes, or when the user is removed.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use argon2::password_hash::rand_core::{OsRng, RngCore};
use argon2::{Argon2, PasswordHash, PasswordVerifier};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use hmac::{Hmac, Mac};
use salvo::http::cookie;
use salvo::prelude::*;
use sha2::Sha256;

use crate::config::system::{SystemConfig, UserEntry};
use crate::state::{ConfigReader, SessionKey};

type HmacSha256 = Hmac<Sha256>;

pub const SESSION_COOKIE: &str = "session";
pub const SESSION_TTL: Duration = Duration::from_hours(24);

// --- Password hashing ---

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

/// Compute the MAC of a cookie payload for a user with `password_hash`.
fn session_mac(payload: &str, password_hash: &str, key: &[u8]) -> HmacSha256 {
    let mut mac = HmacSha256::new_from_slice(key).unwrap();
    mac.update(payload.as_bytes());
    mac.update(&[0]);
    mac.update(password_hash.as_bytes());
    mac
}

/// Make a session cookie value for `user`, valid for [`SESSION_TTL`].
pub fn create_signed_cookie(user: &UserEntry, key: &[u8]) -> String {
    let expiry = SystemTime::now().duration_since(UNIX_EPOCH).unwrap() + SESSION_TTL;
    let payload = format!("{}:{}", user.username, expiry.as_secs());
    let payload_b64 = BASE64.encode(&payload);

    let mac = session_mac(&payload, &user.password_hash, key);
    let sig = BASE64.encode(mac.finalize().into_bytes());

    format!("{payload_b64}.{sig}")
}

/// Return the username of a session cookie value, or `None` if it is
/// forged, expired, or not for a current user and password of `system`.
pub fn verify_signed_cookie(
    cookie_value: &str,
    key: &[u8],
    system: &SystemConfig,
) -> Option<String> {
    let (payload_b64, sig_b64) = cookie_value.split_once('.')?;
    let payload = String::from_utf8(BASE64.decode(payload_b64).ok()?).ok()?;
    let sig = BASE64.decode(sig_b64).ok()?;

    let (username, expiry_str) = payload.rsplit_once(':')?;
    let user = system.find_user(username)?;
    session_mac(&payload, &user.password_hash, key)
        .verify_slice(&sig)
        .ok()?;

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
        let config = depot.obtain::<ConfigReader>().unwrap().load();

        let username = req
            .cookie(SESSION_COOKIE)
            .and_then(|c| verify_signed_cookie(c.value(), &key.0, &config.system));

        if let Some(username) = username {
            depot.insert("current_user", username);
            ctrl.call_next(req, depot, res).await;
        } else if req.headers().get("HX-Request").is_some() {
            // htmx request — don't redirect (htmx would swap login HTML into the target).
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

pub fn has_valid_session(req: &Request, key: &HmacKey, system: &SystemConfig) -> bool {
    req.cookie(SESSION_COOKIE)
        .and_then(|c| verify_signed_cookie(c.value(), &key.0, system))
        .is_some()
}

pub fn set_session_cookie(res: &mut Response, user: &UserEntry, key: &HmacKey) {
    let cookie_value = create_signed_cookie(user, &key.0);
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

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &[u8] = &[7; 32];

    fn system(password_hash: &str) -> SystemConfig {
        SystemConfig {
            users: vec![UserEntry {
                username: "admin".into(),
                password_hash: password_hash.into(),
            }],
            ..SystemConfig::default()
        }
    }

    #[test]
    fn cookie_verifies_for_its_user() {
        let system = system("hash-1");
        let cookie = create_signed_cookie(&system.users[0], KEY);
        assert_eq!(
            verify_signed_cookie(&cookie, KEY, &system).as_deref(),
            Some("admin")
        );
        assert_eq!(verify_signed_cookie(&cookie, &[8; 32], &system), None);
    }

    #[test]
    fn cookie_dies_with_the_password_or_the_user() {
        let before = system("hash-1");
        let cookie = create_signed_cookie(&before.users[0], KEY);

        assert_eq!(verify_signed_cookie(&cookie, KEY, &system("hash-2")), None);

        let mut renamed = system("hash-1");
        renamed.users[0].username = "operator".into();
        assert_eq!(verify_signed_cookie(&cookie, KEY, &renamed), None);
    }
}
