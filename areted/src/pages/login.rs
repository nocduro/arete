use std::sync::Arc;

use maud::html;
use salvo::{Depot, Request, Response, handler, http::StatusCode, writing::Redirect};

use crate::{
    auth::{self, LoginLimiter},
    page::Page,
    pages::safe_redirect,
    state::{ConfigReader, SessionKey},
};

fn login_page_content(error: Option<&str>, next: Option<&str>) -> Page {
    let head_extra = html! {
        style {
            ".login-box { max-width: 24rem; margin: 4rem auto; }"
            ".login-box h1 { text-align: center; font-size: 2.4rem; margin-bottom: 0.5rem; letter-spacing: 0.15em; text-transform: uppercase; }"
            ".login-box hr { margin-bottom: 2rem; }"
        }
    };
    let body = html! {
        div.login-box {
            h1 { "arete" }
            hr;
            form method="POST" action="/login" {
                @if let Some(next) = next {
                    input type="hidden" name="next" value=(next);
                }
                label for="username" { "Username" }
                input type="text" name="username" id="username" required autocomplete="username";
                label for="password" { "Password" }
                input type="password" name="password" id="password" required autocomplete="current-password";
                button type="submit" { "Log in" }
                @if let Some(msg) = error {
                    p style="color:#c62828" { (msg) }
                }
            }
            @if cfg!(debug_assertions) {
                form method="POST" action="/login/debug" {
                    @if let Some(next) = next {
                        input type="hidden" name="next" value=(next);
                    }
                    button.secondary.outline type="submit" { "Dev auto-login" }
                }
            }
        }
    };
    let mut page = Page::empty_header("Login", body);
    page.head_extra = Some(head_extra);
    page
}

#[handler]
pub async fn login_page(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let key = depot.obtain::<SessionKey>().unwrap();
    let config = depot.obtain::<ConfigReader>().unwrap().load();

    if auth::has_valid_session(req, key, &config.system) {
        let next: Option<String> = req.query("next");
        res.render(Redirect::other(safe_redirect(next.as_deref())));
        return;
    }

    let next: Option<String> = req.query("next");
    res.render(login_page_content(None, next.as_deref()));
}

#[handler]
pub async fn login_submit(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let state = depot.obtain::<ConfigReader>().unwrap();
    let key = depot.obtain::<SessionKey>().unwrap();
    let config = state.load();

    let username: String = req.form("username").await.unwrap_or_default();
    let password: String = req.form("password").await.unwrap_or_default();
    let next: Option<String> = req.form("next").await;

    // Refuse attempts over the rate limit before any password check.
    if !depot.obtain::<Arc<LoginLimiter>>().unwrap().allow() {
        res.status_code(StatusCode::TOO_MANY_REQUESTS);
        res.render(login_page_content(
            Some("Too many login attempts. Try again in a few seconds."),
            next.as_deref(),
        ));
        return;
    }

    if let Some(user) = config.system.find_user(&username)
        && auth::verify_password(&password, &user.password_hash)
    {
        auth::set_session_cookie(res, user, key);
        res.render(Redirect::other(safe_redirect(next.as_deref())));
        return;
    }

    res.render(login_page_content(
        Some("Invalid username or password"),
        next.as_deref(),
    ));
}

#[handler]
pub async fn login_debug(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    if !cfg!(debug_assertions) {
        res.status_code(StatusCode::NOT_FOUND);
        return;
    }

    let state = depot.obtain::<ConfigReader>().unwrap();
    let key = depot.obtain::<SessionKey>().unwrap();
    let config = state.load();
    let next: Option<String> = req.form("next").await;

    if let Some(user) = config.system.users.first() {
        auth::set_session_cookie(res, user, key);
        res.render(Redirect::other(safe_redirect(next.as_deref())));
    } else {
        res.render(login_page_content(Some("No users configured"), None));
    }
}

#[handler]
pub async fn logout(res: &mut Response) {
    auth::remove_session_cookie(res);
    res.render(Redirect::other("/login"));
}
