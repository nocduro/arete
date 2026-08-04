pub mod confirm;
pub mod debug;
#[cfg(debug_assertions)]
pub mod debug_panels;
pub mod index;
pub mod interfaces;
pub mod login;
pub mod routes;
pub mod settings;
pub mod stats;
pub mod system_visualization;

const DEFAULT_REDIRECT: &str = "/";

pub fn safe_redirect(next: Option<&str>) -> &str {
    match next {
        Some(path) if path.starts_with('/') && !path.starts_with("//") && !path.contains("://") => {
            path
        }
        _ => DEFAULT_REDIRECT,
    }
}
