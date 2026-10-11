use std::collections::HashMap;
use std::io::SeekFrom;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::multipart::Field;
use axum::extract::{Extension, Form, Multipart, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use chrono::Utc;
use futures_util::StreamExt;
use serde::Deserialize;
use tokio::io::{AsyncSeekExt, AsyncWriteExt};

use crate::auth::{gen_token, hash_password_async, CurrentUser};
use crate::db;
use crate::fmt;
use crate::routes::{flash_redirect, html_response, AppError};
use crate::templates::{self, FileView};
use crate::AppState;

// The upload route has no body limit (the file is streamed to disk), so the
// small text fields next to it are read with an explicit cap instead.
const MAX_EXP_FIELD: usize = 16;
const MAX_PASSWORD_FIELD: usize = 1024;

pub async fn dashboard() -> Response {
    Redirect::to(&fmt::join("/files")).into_response()
}

pub async fn files_page(
    State(st): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    let rows = db::files_for_user(&st.pool, user.id).await?;
    let base = fmt::base_url(&headers);
    let now = Utc::now();
    let files: Vec<FileView> = rows
        .iter()
        .map(|r| FileView::from_row(r, now, &base))
        .collect();
    let nav = templates::UserNav {
        name: user.username.clone(),
        role: user.role.clone(),
    };
    let max = db::get_setting_i64(&st.pool, "max_file_size_bytes")
        .await?
        .unwrap_or(1 << 30);
    let max_mb = max / (1024 * 1024);
    let err = q.get("err").and_then(|k| fmt::flash_message(k));
    let ok = q.get("ok").and_then(|k| fmt::flash_message(k));
    let html = templates::files_page(Some(&nav), files, err, ok, max_mb)?;
    Ok(html_response(html))
}

/// A file written to disk but not yet recorded in the DB. Dropping it deletes
/// the file unless `keep` was set, so every failure path (size limit, client
/// disconnect, bad field, DB error, cancelled request) cleans up after itself.
struct PendingUpload {
    path: PathBuf,
    token: String,
    orig_name: String,
    size: i64,
    keep: bool,
}

impl Drop for PendingUpload {
    fn drop(&mut self) {
        if !self.keep {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

async fn small_text(mut field: Field<'_>, max: usize) -> Result<String, AppError> {
    let mut buf = Vec::new();
    while let Some(chunk) = field
        .chunk()
        .await
        .map_err(|e| AppError::BadRequest(e.body_text()))?
    {
        if buf.len() + chunk.len() > max {
            return Err(AppError::BadRequest("Form field is too large".into()));
        }
        buf.extend_from_slice(&chunk);
    }
    String::from_utf8(buf).map_err(|_| AppError::BadRequest("Form field is not valid UTF-8".into()))
}

pub async fn upload(
    State(st): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    mut multipart: Multipart,
) -> Result<Response, AppError> {
    let max_size = db::get_setting_i64(&st.pool, "max_file_size_bytes")
        .await?
        .unwrap_or(1 << 30);

    let mut upload: Option<PendingUpload> = None;
    let mut exp = "30d".to_string();
    let mut password: Option<String> = None;

    while let Some(mut field) = multipart
        .next_field()
        .await
        .map_err(|e| AppError::BadRequest(e.body_text()))?
    {
        match field.name().unwrap_or("") {
            "file" => {
                let fname = match field.file_name() {
                    Some(n) => n.to_string(),
                    None => continue,
                };
                if fname.is_empty() {
                    continue;
                }
                // Only one file is ever recorded; a second would be written
                // to disk with no DB row pointing at it.
                if upload.is_some() {
                    return Err(AppError::BadRequest("Only one file per upload".into()));
                }
                // Prevent guessing
                let token = gen_token(32);
                // Absolute path. The sweeper and download route read this back
                // so it must be consistent no matter the CWD.
                let path = st.data_dir.join(format!("uploads/{token}"));
                let mut out = tokio::fs::File::create(&path).await?;
                let pending = upload.insert(PendingUpload {
                    path,
                    token,
                    orig_name: fname,
                    size: 0,
                    keep: false,
                });

                // Stream chunks to disk instead of in memory buffer
                while let Some(chunk) = field
                    .chunk()
                    .await
                    .map_err(|e| AppError::BadRequest(e.body_text()))?
                {
                    pending.size += chunk.len() as i64;
                    if pending.size > max_size {
                        // `out` is closed before `upload` drops and deletes the file.
                        return Err(AppError::TooLarge);
                    }
                    out.write_all(&chunk).await?;
                }
                out.flush().await?;
            }
            "exp" => exp = small_text(field, MAX_EXP_FIELD).await?,
            "password" => {
                let t = small_text(field, MAX_PASSWORD_FIELD).await?;
                if !t.is_empty() {
                    password = Some(t);
                }
            }
            _ => {}
        }
    }

    let Some(upload) = upload else {
        return Err(AppError::BadRequest("No file selected".into()));
    };
    record_upload(&st, user.id, upload, &exp, password).await?;
    Ok(flash_redirect("/files", "ok", "file_uploaded"))
}

/// Hash the password, insert the DB row, and keep the file on disk.
async fn record_upload(
    st: &AppState,
    owner_id: i64,
    mut upload: PendingUpload,
    exp: &str,
    password: Option<String>,
) -> Result<(), AppError> {
    let now = Utc::now();
    // Map the UI's preset selector ("10m", "1h", ...) to a duration; Fallback to 30d
    let expires_at = now + fmt::expiry_preset_duration(exp);
    let pass_hash = match password {
        Some(p) => Some(hash_password_async(p).await?),
        None => None,
    };
    let created = now.to_rfc3339();
    let expires_s = expires_at.to_rfc3339();
    let stored_path = upload.path.to_string_lossy().to_string();

    db::insert_file(
        &st.pool,
        owner_id,
        &upload.token,
        &upload.orig_name,
        upload.size,
        &stored_path,
        pass_hash.as_deref(),
        Some(&expires_s),
        &created,
    )
    .await?;
    upload.keep = true;
    Ok(())
}

// Chunked uploads. Proxies like Cloudflare reject request bodies over 100 MB,
// so the browser sends the file in pieces to /upload/chunk and then calls
// /upload/finish with the form fields. The plain /upload form post above
// still works without JS, for files that fit in one request.

/// Largest body accepted per chunk. The browser sends 32 MiB pieces.
const CHUNK_MAX: u64 = 64 * 1024 * 1024;
/// Uploads one user may have in progress at once, so abandoned ones can't pile
/// up on disk faster than the sweeper removes them.
const MAX_PARTIALS_PER_USER: usize = 4;
/// An upload with no chunk for this long is deleted by the sweeper.
const PARTIAL_IDLE: Duration = Duration::from_secs(60 * 60);
const MAX_NAME_FIELD: usize = 1024;

/// A chunked upload in progress: `uploads/{id}.part` on disk.
pub struct Partial {
    owner_id: i64,
    path: PathBuf,
    size: u64,
    touched: Instant,
}

/// Uploads in progress, by id. Kept in memory only; `.part` files left over
/// from a restart are deleted at startup.
pub type Partials = Arc<Mutex<HashMap<String, Partial>>>;

/// Remove uploads idle for longer than PARTIAL_IDLE; returns their files to delete.
pub fn take_stale_partials(partials: &Partials) -> Vec<PathBuf> {
    let mut stale = Vec::new();
    partials.lock().unwrap().retain(|_, p| {
        let keep = p.touched.elapsed() < PARTIAL_IDLE;
        if !keep {
            stale.push(p.path.clone());
        }
        keep
    });
    stale
}

/// A partial taken out of the map while a chunk is written to it, which keeps
/// a second request for the same id from writing at the same time. Dropping it
/// puts the partial back (even when the request fails or is cancelled, so the
/// sweeper still sees it), or deletes its file if `discard` was set.
struct CheckedOut {
    partials: Partials,
    id: String,
    part: Option<Partial>,
    discard: bool,
}

impl Drop for CheckedOut {
    fn drop(&mut self) {
        let Some(mut part) = self.part.take() else { return };
        if self.discard {
            let _ = std::fs::remove_file(&part.path);
        } else {
            part.touched = Instant::now();
            self.partials.lock().unwrap().insert(std::mem::take(&mut self.id), part);
        }
    }
}

/// Take the user's partial `id` out of the map. Another user's id is reported
/// as missing, the same as an unknown one.
fn take_partial(partials: &Partials, id: &str, owner_id: i64) -> Result<Partial, AppError> {
    let mut map = partials.lock().unwrap();
    match map.get(id) {
        Some(p) if p.owner_id == owner_id => Ok(map.remove(id).unwrap()),
        _ => Err(AppError::NotFound("Upload not found".into())),
    }
}

#[derive(Deserialize)]
pub struct ChunkQuery {
    /// Empty to start a new upload; the response carries the id to use after
    /// it. The browser starts with an empty body so a refusal here reaches it
    /// as a response, not a dropped connection mid-upload.
    #[serde(default)]
    id: String,
    /// Where this chunk starts in the file. Resending a chunk at an earlier
    /// offset overwrites from there, so a failed chunk can simply be retried.
    #[serde(default)]
    offset: u64,
    /// Total file size, sent with the first chunk so an oversized file is
    /// rejected before any of it is uploaded.
    #[serde(default)]
    total: u64,
}

pub async fn upload_chunk(
    State(st): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<ChunkQuery>,
    body: Body,
) -> Result<Response, AppError> {
    let max_size = db::get_setting_i64(&st.pool, "max_file_size_bytes")
        .await?
        .unwrap_or(1 << 30) as u64;

    let (id, part) = if q.id.is_empty() {
        if q.offset != 0 {
            return Err(AppError::BadRequest("Upload id is missing".into()));
        }
        if q.total > max_size {
            return Err(AppError::TooLarge);
        }
        let in_progress = st
            .partials
            .lock()
            .unwrap()
            .values()
            .filter(|p| p.owner_id == user.id)
            .count();
        if in_progress >= MAX_PARTIALS_PER_USER {
            return Err(AppError::BadRequest(
                "Too many uploads in progress. Wait for one to finish.".into(),
            ));
        }
        let id = gen_token(32);
        let path = st.data_dir.join(format!("uploads/{id}.part"));
        tokio::fs::File::create(&path).await?;
        let part = Partial { owner_id: user.id, path, size: 0, touched: Instant::now() };
        (id, part)
    } else {
        let part = take_partial(&st.partials, &q.id, user.id)?;
        (q.id, part)
    };
    let mut held = CheckedOut { partials: st.partials.clone(), id, part: Some(part), discard: false };
    let part = held.part.as_mut().unwrap();

    if q.offset > part.size {
        return Err(AppError::BadRequest("Chunk is out of order".into()));
    }
    let mut out = tokio::fs::OpenOptions::new().write(true).open(&part.path).await?;
    // Drop anything past `offset`: the rest of an earlier, failed try of this chunk.
    out.set_len(q.offset).await?;
    out.seek(SeekFrom::Start(q.offset)).await?;
    part.size = q.offset;

    let mut received = 0u64;
    let mut stream = body.into_data_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|e| AppError::BadRequest(e.to_string()))?;
        received += chunk.len() as u64;
        if received > CHUNK_MAX {
            return Err(AppError::BadRequest("Chunk is too large".into()));
        }
        if part.size + chunk.len() as u64 > max_size {
            held.discard = true;
            return Err(AppError::TooLarge);
        }
        out.write_all(&chunk).await?;
        part.size += chunk.len() as u64;
    }
    out.flush().await?;

    Ok(held.id.clone().into_response())
}

#[derive(Deserialize)]
pub struct FinishForm {
    id: String,
    name: String,
    /// The file size the browser sent, checked against what arrived.
    size: u64,
    #[serde(default)]
    exp: String,
    #[serde(default)]
    password: String,
}

pub async fn upload_finish(
    State(st): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Form(f): Form<FinishForm>,
) -> Result<Response, AppError> {
    let part = take_partial(&st.partials, &f.id, user.id)?;
    // The partial is out of the map now, so this owns its file: dropped on any
    // error below, it deletes the file the same way a failed form upload does.
    let mut upload = PendingUpload {
        path: part.path,
        token: gen_token(32),
        orig_name: f.name,
        size: part.size as i64,
        keep: false,
    };
    if upload.orig_name.is_empty() || upload.orig_name.len() > MAX_NAME_FIELD {
        return Err(AppError::BadRequest("Invalid file name".into()));
    }
    if part.size != f.size {
        return Err(AppError::BadRequest("The upload is incomplete".into()));
    }
    let path = st.data_dir.join(format!("uploads/{}", upload.token));
    tokio::fs::rename(&upload.path, &path).await?;
    upload.path = path;

    let password = (!f.password.is_empty()).then_some(f.password);
    record_upload(&st, user.id, upload, &f.exp, password).await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

pub async fn delete_file(
    State(st): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<i64>,
) -> Result<Response, AppError> {
    let row = db::file_by_id(&st.pool, id)
        .await?
        .ok_or_else(|| AppError::NotFound("File not found".into()))?;
    if row.owner_id != user.id && user.role != "admin" {
        return Err(AppError::Forbidden(
            "You can only delete your own files".into(),
        ));
    }
    db::delete_file_row(&st.pool, id).await?;
    let _ = tokio::fs::remove_file(&row.stored_path).await;
    Ok(flash_redirect("/files", "ok", "file_deleted"))
}
