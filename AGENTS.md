# AGENTS.md

Guidelines for contributing to `vsock-sshd`.

## Scope & Verification

- Keep code small, crisp, and fail-closed on security boundaries (`auth`, `platform`, `sftp_worker`). Keep changes strictly scoped to the task.
- Platform implementations live in `src/platform/unix.rs` and `src/platform/windows.rs`. Always review both platforms when changing auth, path, or process logic.
- CI runs on both `ubuntu-latest` and `windows-latest` (`.github/workflows/ci.yml`). Clippy (`-D warnings`), tests, and release builds run on both platforms. Formatting is checked on Linux.
- Before pushing, run:
  ```bash
  cargo fmt --all -- --check
  cargo clippy --all-targets -- -D warnings
  cargo test --all-targets
  ```

## Commits & Commit Messages

- PR changes can benefit from separate, logically meaningful, distinct, self-contained commits that make the implementation and review history easier to understand, rather than keeping fixup commits (`fix clippy`, `address review`, etc.).
- Follow Conventional Commits (`feat(scope): ...`, `fix(security): ...`, `test(scope): ...`) and reference issues (`Fixes #<id>` / `Closes #<id>`).
- A good commit message must be **short, crisp, and to the point**, explaining **both why the change was made and what changed**.

## Collaborating with PR Bots & GitHub CLI

1. **Wait for green CI before requesting re-reviews**, especially on `windows-latest` when `src/platform/windows.rs` was modified.
2. **Reply in-thread to every inline review comment**, citing the commit SHA, what changed, and verified checks, and explicitly ask the bot to resolve the thread if addressed:
   - Qodo: `@qodo please mark the comment as resolved, if the fix addressed your finding`
   - CodeRabbit: `@coderabbitai ... Please resolve this comment if your concerns are addressed.`
3. **Trigger PR-level re-reviews once open findings are fixed and CI is green**:
   - Qodo: `@qodo I pushed fixes for the open findings, can you review this PR again?`
   - CodeRabbit: `@coderabbitai review`
4. **Always check bot replies on existing review threads**, not only top-level issue comments, until all actionable feedback is resolved.
5. **GitHub CLI note**: `gh pr view` / `gh pr edit` may fail due to GraphQL classic-project deprecation; use `gh api` REST endpoints (`/repos/{owner}/{repo}/pulls/<n>`, `/repos/{owner}/{repo}/pulls/<n>/comments/<id>/replies`, `/repos/{owner}/{repo}/issues/<n>/comments`) or `gh api graphql` instead.
