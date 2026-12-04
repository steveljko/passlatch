# Git rules

Follow these rules for every commit, branch and pull request in this repository.

## Authorship

- Commits are authored by the repository owner only. Never change `git config user.name` or
  `user.email`, and never pass `--author`.
- Do not add any AI or tool attribution anywhere. No `Co-Authored-By:` trailers, no
  `Generated with …` lines, no session links, no signatures, no emoji. This applies to commit
  messages, pull request titles and descriptions, tags and release notes.

## Commit messages

Use [Conventional Commits 1.0.0](https://www.conventionalcommits.org/en/v1.0.0/):

```
<type>(<scope>): <subject>

[optional body]

[optional footer(s)]
```

### Subject line

- Imperative mood, lower case, no full stop: `add`, `fix`, `remove`, not `added` or `adds`.
- Say what changes, not how you got there. Maximum 72 characters including type and scope.
- One logical change per commit. If the subject needs "and", split the commit.

### Body: only when needed

- Leave the body out by default. The subject line is enough for most commits.
- Add a body only when the reason for the change is not obvious from the diff: a security
  decision, a trade-off, a workaround, a migration note.
- One blank line after the subject. Wrap at 72 characters. Plain sentences, no headings, no
  bullet lists of every file touched, no summaries of what the diff already shows.

### Footers

- `BREAKING CHANGE: <what breaks and what to do>` for incompatible changes, or add `!` before the
  colon (`feat(api)!: …`). Use one or both. Breaking changes are allowed on any type.
- `Refs: #123` or `Closes: #123` when an issue exists.
- Nothing else.

### Types

| Type | Use for |
|---|---|
| `feat` | A new feature for users or API clients |
| `fix` | A bug fix |
| `perf` | A performance improvement with no behaviour change |
| `refactor` | Code change that neither fixes a bug nor adds a feature |
| `test` | Adding or fixing tests only |
| `docs` | Documentation only |
| `build` | Build system, dependencies, Containerfile, Makefile |
| `ci` | CI configuration and scripts |
| `chore` | Maintenance that fits nowhere else (no source or test change) |
| `style` | Formatting only, no code meaning change |
| `revert` | Reverting a previous commit (footer: `Refs: <sha>`) |

Security fixes use `fix` with the `security` scope or the affected area, and must not describe
an exploit in detail before a fix is released.

### Scopes

Use the area of the codebase. Keep to this list; add a new scope only when a new area appears.

- Server: `server`, `config`, `store`, `migrations`, `auth`, `webauthn`, `sessions`, `items`,
  `sharing`, `admin`, `setup`, `audit`, `api`, `security`
- Front end: `web`, `ui`, `vault`, `crypto`, `settings`
- Delivery: `deploy`, `docker`, `deps`
- Leave the scope out only when a change truly spans the whole repository.

### Examples

```
feat(store): add sqlite implementation of item store
feat(auth): add opaque login start and finish endpoints
fix(sessions): reject expired tokens on idle timeout
perf(items): index items by owner and updated_at for sync
refactor(httpapi): extract rate limiter into middleware
test(store): run integration suite against postgres and sqlite
build(docker): run final image as non-root user 65532
ci: add govulncheck and golangci-lint jobs
docs(readme): document podman quadlet setup
chore(deps): bump pgx to v5.7.2
```

With a body, because the reason is not obvious:

```
fix(auth): return identical response for unknown emails

Login start previously answered faster for unknown accounts, which
let anyone check whether an email is registered.
```

Breaking change:

```
feat(api)!: require version on item updates

BREAKING CHANGE: PUT /api/v1/items/{id} now rejects requests without
a version field with 400. Clients must send the version they edited.
```

## Branches

- `main` is always releasable. Never commit to it directly and never force-push it.
- Branch names: `<type>/<short-kebab-description>`, for example `feat/opaque-login`,
  `fix/session-timeout`, `docs/podman-quadlet`.
- Rebase on `main` before opening a pull request; keep history linear. Squash fix-ups locally
  (`fixup!` commits are fine while working, but not in the final history).

## Pull requests

- Title: a single Conventional Commit subject, the same format as above.
- Description: only what a reviewer needs and cannot see in the diff (why, risks, how to test,
  migration steps). Leave it empty if there is nothing to add. No templates filled with
  "N/A", no lists of changed files, no attribution.

## Before every commit

- The build, `go test ./...` (or the front-end tests) and linters pass.
- No secrets, tokens, keys, `.env` files, database files or setup tokens are staged. Check
  `git diff --cached` before committing.
- Generated files are only committed when the project needs them (for example `sqlc` output),
  never build artefacts or the `data/` directory.
- Commit only when asked or at the end of a completed, green step. Never push, tag or open a
  pull request unless asked.
