# Project agent instructions

## Project

kelner: a small self-hosted file-sharing service with expiring links (10m to
30d), optional per-file passwords, user accounts and an admin panel. Built for
the maintainer's personal server and not meant to grow big; it runs plain HTTP
on localhost behind a reverse proxy (Caddy) that does TLS and rate limiting.
Status: working, deployed for personal use. Part of the README was AI generated
and reviewed by the maintainer.

Know before touching code:

- Security-sensitive: file tokens are the capability. Keep the cookie flags,
  constant-time HMAC comparison, Argon2 concurrency cap, download headers
  (`nosniff`, `no-store`, CSP) and the "last admin cannot be removed" rule
  intact. README.md "Architecture" explains why each exists.
- `data/` (SQLite DB, `secret.key`, `uploads/`) is runtime state and
  git-ignored. Never commit it or print `secret.key`.

## Stack and layout

- Rust (edition 2024), axum 0.8, tokio, SQLite via sqlx 0.9 (migrations applied
  at startup), sailfish templates, Argon2id. One binary plus a data directory.
- `src/main.rs` entry point (config from env vars, admin seeding, expiry
  sweeper); `src/auth.rs` hashing, sessions, grant cookies, middleware;
  `src/db.rs` all SQLite access; `src/routes/` handlers (`auth`, `files`,
  `share`, `admin`, router in `mod.rs`); `src/templates.rs` plus `templates/*.stpl`;
  `src/fmt.rs` display helpers; `static/style.css` is compiled into the binary.
- `migrations/` numbered SQL files; add a new one rather than editing an
  applied one.
- `index.html` at the root is a standalone page, not part of the Rust build.
- Env vars: `DATA_DIR`, `BIND_ADDR`, `BASE_PATH`, `COOKIE_SECURE`,
  `ADMIN_USERNAME`, `ADMIN_PASSWORD` (see README.md).
- Do not edit by hand: `Cargo.lock`, `target/`.

## Commands

- Build: `cargo build --release`
- Run: `DATA_DIR=./data BIND_ADDR=127.0.0.1:9111 ./target/release/kelner`
  (or `cargo run`)
- Lint / typecheck: `cargo clippy --all-targets -- -D warnings`,
  `cargo fmt --all --check`
- Deploy: see DEPLOY.md (systemd unit plus Caddy with a rate-limit plugin).

Run the relevant checks before declaring work done. There is no test suite yet.

## Coding style and rules

- Follow existing patterns and match the surrounding code.
- Do not over-rely on OOP when a simpler structure fits.
- Do not add helper functions when an equivalent already exists in a library
  that is already in use.
- Prefer the standard library and existing dependencies over new ones.
- Do not add comments unless asked.
- Commit or push only when asked. Never add AI co-author trailers (e.g.
  `Co-Authored-By: Claude`) to commits.
- All SQL stays in `src/db.rs` and is parameterized; handlers do no raw queries.
- Redirect status messages (`?ok=` / `?err=`) must go through the fixed
  `fmt::flash_message` table, never echo user text.
- Keep the project small: no new services, frameworks or JS build steps.

## Testing and verification

- Write tests before implementation where practical.
- When a test fails, fix the code — not the test — unless the test asserts the
  wrong behavior. Never weaken a test just to make it pass.
- Static types, linters, and checkers are part of "done".
- With no automated tests, verify behavior changes by running the server
  against a throwaway `DATA_DIR` and exercising upload, share, unlock,
  expiry and download; say what you did and did not check.

## Output-heavy commands

- **Delegate output-heavy commands to a cheap model.** When a command's output
  is large but the answer you need is small (parsing logs, sifting build or CI
  output, scanning long dumps), prefer handing it to a cheap subagent and
  taking back only the conclusion: DeepSeek via the `deepseek` MCP
  (`run_task`) or Claude Haiku. Give it the exact command and what to report;
  it reads, it does not edit. This needs no explicit opt-in.
- **Test runs print failures, not passes.** Run suites in a mode that hides
  passing tests and shows only failures plus the summary: e.g. `cargo test -q`,
  `cargo nextest run --status-level fail`, `pytest -q`, `vitest --reporter=dot`,
  `go test ./...` without `-v`, `dotnet test -v q`. If the runner has no such
  mode, filter its output down to the failures. Never pull hundreds of passing
  lines into context.

## Planning

- For large tasks, plan first with a strong model, then implement with cheaper
  models to save tokens.
- State the goal and the stopping condition before starting.

## Subagent usage

These rules are always in effect, even when the `dispatching-parallel-agents`
skill is not loaded. If you do dispatch subagents, follow them; the skill has
the full workflow.

- **Explicit opt-in only.** Never dispatch, spawn, or delegate to subagents
  unless the developer explicitly asks for it in the current task (e.g. "use
  subagents", "dispatch these in parallel", "delegate this"). A task looking
  parallelizable is not authorization, and neither is a past instruction. If
  parallel work would clearly help, ask once; absent a yes, do the work yourself,
  sequentially. Exception: delegating an output-heavy command to a cheap model
  (see "Output-heavy commands") needs no opt-in.
- **Cheap models for subagents.** The coordinating session runs the expensive
  model; helpers run a cheap/fast one: ChatGPT Luna, DeepSeek v4.1 Flash, Claude
  Sonnet, or Muse-Spark. Pick the cheapest that can do the job, never silently a
  premium model, and state the chosen model in the dispatch and the summary.
- **Poll at the harness cadence.** Polling too often destroys prompt-cache
  retention. Claude Code: check every 4 minutes. Codex and opencode running
  OpenAI models: check every 25 minutes, otherwise wait for completion, and do
  not poll faster. Manual polling only — no tight auto-poll loops. If a result
  arrives earlier, use it immediately.
