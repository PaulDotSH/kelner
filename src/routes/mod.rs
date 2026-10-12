mod admin;
mod auth;
mod files;
mod share;

use axum::extract::{DefaultBodyLimit, Path};
use axum::http::header::{
    HeaderValue, CONTENT_SECURITY_POLICY, CONTENT_TYPE, REFERRER_POLICY, X_CONTENT_TYPE_OPTIONS,
    X_FRAME_OPTIONS,
};
use axum::http::StatusCode;
use axum::middleware;
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::Router;

use crate::auth::{require_admin, require_auth};
use crate::fmt;
use crate::templates;
use crate::AppState;

pub use files::{take_stale_partials, Partials};

pub fn router(state: AppState) -> Router {
    let public = Router::new()
        .route("/login", get(auth::login_page).post(auth::login))
        .route("/f/{token}", get(share::share_page).post(share::share_password))
        .route("/f/{token}/dl", get(share::share_download))
        .route("/static/style.css", get(static_css))
        .route("/static/fonts/{name}", get(static_font))
        // Public forms are a username + password at most. Keeping bodies tiny
        // bounds the memory held by requests queued for an Argon2 permit.
        .layer(DefaultBodyLimit::max(16 * 1024));

    // DefaultBodyLimit::disable() because we stream the upload and enforce the size
    // limit in code (files.rs::upload) so we can abort cleanly on overflow.
    let private = Router::new()
        .route("/", get(files::dashboard))
        .route("/logout", post(auth::logout))
        .route("/files", get(files::files_page))
        .route("/upload", post(files::upload))
        .route("/upload/chunk", post(files::upload_chunk))
        .route(
            "/upload/finish",
            post(files::upload_finish).layer(DefaultBodyLimit::max(16 * 1024)),
        )
        .route("/files/{id}/delete", post(files::delete_file))
        .layer(DefaultBodyLimit::disable())
        .route_layer(middleware::from_fn_with_state(state.clone(), require_auth));

    let admin = Router::new()
        .route("/", get(admin::admin_page))
        .route("/files/{id}/delete", post(admin::delete_file))
        .route("/users", post(admin::create_user))
        .route("/users/{id}/delete", post(admin::delete_user))
        .route("/users/{id}/password", post(admin::set_password))
        .route("/settings", post(admin::settings))
        .route_layer(middleware::from_fn_with_state(state.clone(), require_admin));

    // Router<AppState>, state NOT applied yet — it must be applied once, at the
    // end, so the whole tree (including the outer base-path nest) shares it.
    let app = public
        .merge(private)
        .nest("/admin", admin);

    // Mount everything under the base path (e.g. /s/kelner) when configured.
    // When empty, serve at the domain root.
    if fmt::base_path().is_empty() {
        app.with_state(state)
    } else {
        Router::new().nest(fmt::base_path(), app).with_state(state)
    }
}

async fn static_css() -> impl IntoResponse {
    // CSS is compiled into the binary (include_str!) so there's no extra file
    // to deploy. CACHE_CONTROL instead of refetch on every load
    let css = include_str!("../../static/style.css");
    (
        [
            (CONTENT_TYPE, "text/css; charset=utf-8"),
            (axum::http::header::CACHE_CONTROL, "public, max-age=3600"),
        ],
        css,
    )
}

async fn static_font(Path(name): Path<String>) -> Response {
    // Compiled in like the CSS. A font never changes under the same name, so
    // browsers can keep it for a year.
    let bytes: &'static [u8] = match name.as_str() {
        "anton-latin.woff2" => include_bytes!("../../static/fonts/anton-latin.woff2"),
        "inter-latin.woff2" => include_bytes!("../../static/fonts/inter-latin.woff2"),
        "inter-latin-ext.woff2" => include_bytes!("../../static/fonts/inter-latin-ext.woff2"),
        "jetbrains-mono-latin.woff2" => include_bytes!("../../static/fonts/jetbrains-mono-latin.woff2"),
        _ => return StatusCode::NOT_FOUND.into_response(),
    };
    (
        [
            (CONTENT_TYPE, "font/woff2"),
            (axum::http::header::CACHE_CONTROL, "public, max-age=31536000, immutable"),
        ],
        bytes,
    )
        .into_response()
}

// Wrap a rendered HTML page in a text/html response.
#[inline]
pub fn html_response(html: String) -> Response {
    let mut resp = Response::new(html.into());
    let h = resp.headers_mut();
    h.insert(CONTENT_TYPE, HeaderValue::from_static("text/html; charset=utf-8"));
    // No page of ours is meant to be framed (clickjacking on delete/reset buttons).
    // X-Frame-Options covers old browsers, frame-ancestors the rest. The CSP
    // can't restrict scripts without dropping the inline ones, so it just locks
    // down plugins, <base> hijacking, and where forms may post to.
    h.insert(X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(
        CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "frame-ancestors 'none'; object-src 'none'; base-uri 'none'; form-action 'self'",
        ),
    );
    // Share pages carry the capability token in their URL.
    h.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    h.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    resp
}

// Redirect to `path` with a status message. `kind` is "ok" or "err" and `key`
// must be a key of fmt::flash_message: pages only render messages from that
// table, so a crafted link can't put arbitrary text in front of a user.
#[inline]
pub fn flash_redirect(path: &str, kind: &str, key: &str) -> Response {
    debug_assert!(fmt::flash_message(key).is_some(), "unknown flash key {key}");
    Redirect::to(&fmt::join(&format!("{path}?{kind}={key}"))).into_response()
}

#[derive(Debug)]
pub enum AppError {
    NotFound(String),
    Gone,
    BadRequest(String),
    Forbidden(String),
    TooLarge,
    Internal(anyhow::Error),
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let (status, title, message) = match &self {
            AppError::NotFound(m) => (StatusCode::NOT_FOUND, "Not found", m.as_str()),
            AppError::Gone => (
                StatusCode::GONE,
                "Link expired",
                "This link has expired and is gone.",
            ),
            AppError::BadRequest(m) => (StatusCode::BAD_REQUEST, "Bad request", m.as_str()),
            AppError::Forbidden(m) => (StatusCode::FORBIDDEN, "Forbidden", m.as_str()),
            AppError::TooLarge => (
                StatusCode::PAYLOAD_TOO_LARGE,
                "Too large",
                "The upload exceeds the maximum allowed size.",
            ),
            AppError::Internal(e) => {
                tracing::error!("internal error: {e:#}");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Server error",
                    "Something went wrong. Please try again.",
                )
            }
        };
        let body = templates::render_msg_page(status.as_str(), title, message).unwrap_or_else(|_| title.to_string());
        html_response(body).with_status(status)
    }
}

trait WithStatus {
    fn with_status(self, status: StatusCode) -> Response;
}

impl WithStatus for Response {
    #[inline]
    fn with_status(mut self, status: StatusCode) -> Response {
        *self.status_mut() = status;
        self
    }
}

impl From<anyhow::Error> for AppError {
    fn from(e: anyhow::Error) -> Self {
        Self::Internal(e)
    }
}

impl From<sqlx::Error> for AppError {
    fn from(e: sqlx::Error) -> Self {
        Self::Internal(e.into())
    }
}

impl From<std::io::Error> for AppError {
    fn from(e: std::io::Error) -> Self {
        Self::Internal(e.into())
    }
}