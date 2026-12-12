Build the front end for **passlatch**, a zero-knowledge password manager. The Go server already
exists (see its `api/openapi.yaml` and `README.md`). The front end is a single-page app that does
**all encryption and decryption in the browser**, talks to the server only with ciphertext, and is
served by the Go server as static files.

Follow `GIT.md` for every commit.

## Stack

- Svelte 5 (runes) + Vite + TypeScript (strict). No UI framework or component library; plain
  scoped CSS built on CSS custom properties.
- Icons: an inline-SVG `<Icon name>` component. 24×24 viewBox, `stroke="currentColor"`,
  stroke-width 1.75, round caps and joins, no fill (the only exception is a filled favourite star).
- API client generated from the server's `api/openapi.yaml` (`openapi-typescript` +
  `openapi-fetch` or equivalent). Never hand-write request types.
- Crypto: **libsodium** (`libsodium-wrappers-sumo`, for Argon2id and XChaCha20-Poly1305) and the
  audited `@noble/*` packages (`@noble/curves`, `@noble/hashes`, `@noble/post-quantum` for ML-KEM).
  No other crypto libraries. Never write your own primitives.
- OPAQUE client: a maintained RFC 9807 implementation that **interoperates with the server's
  OPAQUE library**. Use exactly the same ciphersuite and configuration as the server, and prove
  it with an interop test against a running server before building anything on top of it.
- Fonts self-hosted in the build ("Instrument Sans" for body, "Bricolage Grotesque" for display).
  No runtime requests to Google Fonts or any other third party.
- Tests: Vitest (unit), Playwright (end-to-end against the real server container), axe for
  accessibility.

## Security rules for the front end (non-negotiable)

- **Keys live in memory only.** Master password, Secret Key, vault key and item keys are
  `Uint8Array`s held in one `lib/crypto/session` module, never in component state, never in
  stores that persist, never in logs. Zero them (`fill(0)`) on lock and sign-out.
- **No plaintext at rest.** IndexedDB may hold only what the server holds (ciphertext, wrapped
  keys) plus the protected Secret Key. No decrypted data in `localStorage`, `sessionStorage`,
  IndexedDB, the URL, or service-worker caches.
- **Works under a strict Content-Security-Policy**: no inline scripts, no `eval`, no
  `new Function`, `connect-src 'self'`, `require-trusted-types-for 'script'`. Verify the
  production build runs under the server's CSP with no violations in the console, and fix any
  style or script that needs `'unsafe-inline'`.
- **Never use `{@html}`** or `innerHTML` with vault data. Render everything as text.
- Links to stored URLs open with `rel="noopener noreferrer"` and only for `http:`/`https:` URLs.
- Minimal dependencies, pinned exact versions, lockfile committed, `npm audit` in CI.
- **Clipboard:** copying a secret writes it, shows a toast "Copied · clears in 30 s" (time from
  settings), then clears the clipboard if it still holds that value.
- **Auto-lock** after the configured idle time, on device sleep/visibility loss if enabled, and
  on sign-out in another tab (`BroadcastChannel`). Locking wipes keys and decrypted items from
  memory and shows the unlock screen.

## Crypto design (implement in `lib/crypto`, with unit tests and test vectors)

- **Sign-up (all on the device):**
  1. Generate a random 256-bit **vault key** and a random 128-bit **Secret Key**
     (displayed as `A3-XXXXXX-XXXXXX-…` groups).
  2. `wrappingKey = HKDF(Argon2id(masterPassword, salt, params) ‖ SecretKey)`. Argon2id params
     start at 64 MiB / 3 passes / parallelism 1 (tunable; stored with the account so they can be
     raised later). Run Argon2id in a **Web Worker** so the UI never freezes.
  3. Wrap the vault key with the wrapping key (XChaCha20-Poly1305).
  4. Generate the account key pair: X25519 + ML-KEM-768 (hybrid) for sharing, plus Ed25519 for
     signatures. Wrap the private keys with the vault key.
  5. Register with the server via OPAQUE (the master password never leaves the device) and send
     only the wrapped vault key, public keys, wrapped private keys and KDF params.
  6. Generate the **Emergency Kit** PDF on the device (email, server URL, Secret Key as text and
     QR code, a blank line to write the master password) and require the user to confirm it by
     typing 4 characters from the Secret Key before continuing.
- **Items:** each item gets a random item key. The whole item (name, username, password, URL,
  notes, folder, tags, TOTP secret, custom fields) is one JSON document encrypted with the item
  key. Bind `itemId` and `version` as associated data. The item key is wrapped with the vault key.
- **Folders and tags** are stored inside encrypted data, never as plaintext on the server.
- **Sharing (multi-user only):** fetch the recipient's public keys, wrap the item key for them
  with the hybrid KEM, and send it to the server. Revoking with "rotate key" re-encrypts the item
  with a new key and re-wraps it for the remaining users in one request.
- **Secret Key storage on a device:** saved after the first sign-in on that device, in IndexedDB,
  encrypted with a non-extractable WebCrypto AES-GCM key. If the user has a passkey with the
  WebAuthn **PRF** extension, encrypt it with a key derived from the PRF output instead, so it
  only opens with that passkey.
- **Master password change:** re-derive, re-wrap the vault key, and send a new OPAQUE record and
  the re-wrapped key together. Items are not re-encrypted.
- Every crypto function has unit tests, including tamper tests (a changed byte, a swapped item
  ID or a wrong version must fail to decrypt).

## Single and multi user

Read `GET /api/v1/server-info` at start-up and adapt:

- **Single user:** no sharing UI, no "Shared with me" filter, no permissions, no admin section,
  no invite or sign-up screens after setup.
- **Multi user:** sharing in the details panel, the "Shared with me" and "Owned by me" filters, and
  an **Admin** section in settings for admins (users, invites, sign-up policy, audit log). Sign-up
  and invite acceptance screens appear according to the sign-up policy.

## Screens and flows

### First-run setup (installer)

When `GET /api/v1/setup/status` says setup is needed, show a step-by-step wizard instead of the
app, using the empty-state layout (soft radial accent glow, huge accent wordmark):

1. Paste the **setup token** (explain it is in the server logs and `/data/setup-token`).
2. Choose **Just me** (single) or **Family or team** (multi), with one sentence each on what
   changes. Make clear this cannot be changed later.
3. Confirm the public URL (prefilled from the current origin) and, for multi user, the sign-up
   policy (invite-only by default).
4. Create the first account: the normal sign-up flow (master password with a strength meter and
   guidance, Secret Key, Emergency Kit confirmation, optional passkey).
5. Done: land in the empty vault with the import drop zone.

### Sign in

- Email → (new device only) **Secret Key**: typed in groups or scanned as a QR code from the
  Emergency Kit → **master password** → OPAQUE → **passkey or security key** if enrolled →
  unlock locally → vault.
- Remember the email on the device. Show a clear, calm error for wrong credentials (same message
  for unknown email and wrong password).
- **Unlock screen** (after auto-lock): huge accent wordmark "passlatch", muted lede, pill
  passphrase input with an accent "Unlock" button, and "Unlock with passkey" when available. No
  server round-trip is needed to unlock a locked session.
- **Forgot master password:** an honest screen explaining passlatch cannot reset it, and what the
  user can do (Emergency Kit, starting over).

### Vault (main screen)

The app shell from the prototype. Copy this structure exactly:

```
┌ shell (100dvh, bg --surface-2, overflow hidden, display flex) ─────────────────────────────┐
│ ┌ sidebar ─────┐┊┌ panel (floating, 24px radius) ───────────────────────────────────────┐ │
│ │ passlatch    │┊│ header: [⧉] Passwords / crumb   [ big central search ⌘K ]    [+ New] │ │
│ │              │┊│──────────────────────────────────────────────────────────────────────│ │
│ │ FILTERS      │┊│ ┌ list card (scrolls) ───────────┐ ┊ ┌ details card (scrolls) ────┐ │ │
│ │ FOLDERS      │┊│ │ rows                            │ ┊ │ details / edit form       │ │ │
│ │              │┊│ └─────────────────────────────────┘ ┊ └───────────────────────────┘ │ │
│ │ avatar · name│┊└──────────────────────────────────────────────────────────────────────┘ │
│ └──────────────┘┊                                                                         │
└────────────────────────────────────────────────────────────────────────────────────────────┘
```

- **Sidebar** sits directly on the shell colour with no border. Top: the accent wordmark
  "passlatch" (20px/700). Then the nav groups, then the account row at the bottom. There is no
  vault switcher, no search button and no notification bell.
  - Group headers are 11px uppercase muted. Their collapse chevron and "+" button (new folder)
    appear only on hover. Open/closed state is saved in preferences.
  - **Filters:** All items, Favorites, Recently modified, Shared with me*, Owned by me*, Expired
    (accent count badge), Weak passwords (accent count badge). (*multi user only.)
  - **Folders:** a nested tree with indent guide lines, folder icon (open-folder icon when
    selected), a faint count, and the expand chevron at the end of the row. Clicking a parent
    selects it and expands it; clicking it again collapses it. Rows can be dragged onto a folder
    to move them.
  - Nav items: height 32px, padding 0 10px, radius 8px, 17px icon + label, `--muted`, weight 500.
    Hover: neutral 6% tint and `--text`. **Active:** `--raised` background, `--text`, shadow
    `0 1px 2px rgba(0,0,0,.08)`, icon in accent.
  - **Account row:** avatar (inverted chip), name and email. Clicking opens a menu that opens
    upwards: Theme (Light / Dark / Auto segmented control), Settings, Sign out.
- **Resizable sidebar**: an invisible 8px `role="separator"` strip (negative margins, no layout
  space, `cursor: col-resize`, `touch-action: none`). On hover, focus or drag it shows a 2px
  accent line (opacity .7, inset 24px top and bottom). Drag with pointer capture. Width clamped
  to 200–360px (default 240px), saved. Dragging more than 60px past the minimum folds the sidebar
  away. Double-click resets. Keyboard: ←/→ step 10px (40px with Shift), Home/End jump to min/max.
  Exposes `aria-valuenow/min/max`. While dragging: no transitions, `user-select: none`, col-resize
  cursor on the whole shell.
- **Collapse:** the header's sidebar icon button toggles the sidebar to width 0 over 0.2s. The
  inner content keeps its full width so it does not squash while animating. The hidden sidebar
  gets `inert`.
- **Panel:** `margin: 8px 8px 8px 0; border: 1px solid var(--hairline); border-radius: 24px;
  background: var(--bg); overflow: hidden`. When the sidebar is collapsed, `margin-left: 8px`.
- **Header** (never scrolls, hairline bottom border, padding 10px 16px 10px 12px), a flex row:
  - left: the toggle button, an h1 (15px/600) and a muted "/ crumb" (current filter, folder,
    "Search" or settings section);
  - centre: the **global search**, a 38px pill up to 560px wide that shrinks before anything
    overlaps, with a ⌘K hint (Ctrl+K on other systems) and a clear button when filled;
  - right: the accent "+ New" pill button.
- **Global search** searches the whole vault regardless of the selected filter or folder: names,
  usernames, URLs, tags, notes and folder names (on decrypted data in memory). The crumb shows
  "Search" and the list title reads 'Results for "…"' with a count. ⌘K/Ctrl+K and `/` focus it,
  Enter opens the first result, ↓ selects it, Esc clears it.
- **List card** (one full-width card, 24px radius, own scroll with a thin scrollbar): the
  **minimal look is the only look**. Rows: a 28px neutral letter tile (or website icon when that
  setting is on), the name (13px/600) with the username below (12px muted), and the modified date
  (muted, tabular numbers). Copy-password and copy-username icon buttons appear on row hover.
  There are no checkboxes, star or password columns and no column header. Selected row: accent
  10% tint. ↑/↓ move the selection, Enter opens details, `c` copies the password, `u` copies the
  username, Esc closes details. `?` opens a small overlay listing the shortcuts.
- **Details card** sits beside the list card inside the panel, with a 16px gap. It is a card of
  the same height with its own scroll, so it stays in place while the list scrolls. A resize
  separator sits in the gap (280–480px, default 360px, saved). It opens when a row is selected
  and closes with ✕ or Esc.
  - Header: a 44px tile, the name in Bricolage Grotesque 20px, the muted URL, and ✕.
  - Action row: "Go to site", "Edit" and a "Favorite" toggle (outline star, filled accent star
    and "Favorited" when on).
  - **Information:** label/value rows that each have their own copy button: Username, Password
    (mono, hidden by default, reveal button, 4px strength bar in danger/warning/ok), One-time code
    (live TOTP with a seconds countdown pill, when a TOTP secret is stored), Website, Folder,
    Owner, Created, Modified, Expires. A "Copy all" link next to the section label.
  - Description (with copy), Tags (hairline pills), Shared with (multi user: avatars and
    Owner / Can edit / Can read pills, plus a Share button), Activity (vertical timeline).
- **Edit and New** open in the same details card, replacing the details:
  - Eyebrow "Editing" or "New password", the live name as title, ✕ to cancel.
  - Fields: Name (required), Username or email, Password (mono, show/hide, an accent
    "generate" button, live strength bar), Website, **Folder** and **Tags**, Description.
  - **Folder picker:** a pill button showing the full path ("Engineering / Production") that
    opens a popover with a focused search box. Typing filters instantly and shows full paths,
    Enter picks the first match, Esc closes it without leaving the form. "No folder" is an
    option; the current folder has a check mark. It opens upwards when there is no room below.
  - **Tags:** one input box with the chosen tags as removable chips inside it. Typing shows
    matching existing tags and "Create '…'". Enter or comma adds (Enter picks the first existing
    tag that starts with the text, otherwise creates it), Backspace in an empty box removes the
    last tag. Tags are saved lower case with dashes.
  - A sticky footer with Cancel and "Save changes" / "Create". Esc cancels. New items get a
    generated password if that setting is on, and inherit the selected folder or tag.
  - Saving sends the item with its version; on `409 Conflict` show the newer version and let the
    user keep theirs or take the server's.
- **Password generator** (used by the generate button, and openable as a dialog): big mono
  preview with regenerate, length slider, Password / Passphrase segmented control, switches for
  character sets, and an entropy bar.

### Settings

Choosing Settings swaps the sidebar to a settings list with **"← Back to vault"** at the top and
an 11px uppercase "Settings" heading. The header shows "Settings / <section>" and hides the
search and New button. The details card closes. Each section is a centred column (max 760px)
with a 26px title, a muted lede and cards whose rows are: title + muted description on the left,
control on the right (switch, segmented control, button, input or read-only value).

- **Account:** name, email, change master password, active sessions with "Sign out others",
  delete account (danger).
- **Security:** passkeys and security keys (list, add, remove), authenticator app, lock after
  inactivity (1 min / 5 min / 15 min / 1 hour), lock when the device sleeps, ask for the master
  password to reveal or copy, Emergency Kit download, and a read-only line showing the key
  derivation settings.
- **Appearance:** theme (Light / Dark / Auto), show website icons (fetched by the passlatch server
  only), highlight weak and expired passwords.
- **Clipboard and items:** clear copied secrets after (15 s / 30 s / 1 min / Never), generate a
  password for new items.
- **Import and export:** a dashed 24px-radius drop zone for CSV (browsers and other managers) and
  KeePass `.kdbx` files, parsed and encrypted on the device; encrypted export (`.json` protected
  by a password the user picks); unencrypted CSV export marked as dangerous with a confirmation.
- **Admin** (multi user, admins only): users (disable, delete), invites, sign-up policy, audit
  log. Make clear that admins cannot read anyone's vault.

## Design language

### Feel

Calm, warm-neutral and dense without being cramped. Hairline borders instead of heavy shadows.
Everything is rounded (pill buttons, 24px cards). One saturated accent used sparingly: active nav
icon, focus rings, badges, switches, the resize handle, favourite stars, the primary button.
Letter tiles and avatars are neutral, not colour-coded. Muted grey text does most of the work.

### Tokens (light, with dark overrides)

```css
:root {
  --accent: #ff6a1a;
  --bg: #f6f5f1;
  --surface: #ffffff;
  --surface-2: #efeee9;
  --divider: #e6e4de;
  --hairline: rgba(17,17,17,.07);
  --raised: #ffffff;
  --text: #111111;
  --muted: #6b6b6b;
  --faint: #bdbdbd;
  --ok: #1a7f4b;  --danger: #b5470b;  --warning: #b7870f;
  --chip-on: #111111;  --chip-on-text: #f2efe8;
  --accent-text: #111111;
}
dark: --bg #0b0b0b; --surface #141414; --surface-2 #1f1f1f; --divider #262626;
      --hairline rgba(242,239,232,.07); --raised #2e2e2e; --text #f2efe8; --muted #a3a09a;
      --faint #5c5a56; --danger #ff7b5c; --warning #facc15; --chip-on #f2efe8;
      --chip-on-text #111; --accent-text = --accent.
```

Theme follows `prefers-color-scheme` and can be overridden with `:root[data-theme='light'|'dark']`
(saved per device). Tints are `color-mix(in srgb, var(--accent) 14%, transparent)`; neutral
hovers are `color-mix(in srgb, var(--text) 6%, transparent)`; letter tiles are
`color-mix(in srgb, var(--text) 7%, var(--surface))`. Don't add extra hex colours.

### Type

- Body: Instrument Sans 14px / 1.45, antialiased, `font-feature-settings: 'tnum'`.
- Display (h1–h3, wordmark, big numbers): Bricolage Grotesque 700, letter-spacing -0.01em.
- Scale: 11px (badges, uppercase group labels, 0.04em), 12px (secondary), 13px (UI default),
  15px/600 (header title), 20px (details title), 26px/600 (dialog and settings titles), wordmark
  20px/700 in accent, lock-screen wordmark clamp(64px, 11vw, 112px).
- Card titles are small and quiet: 13px / 500 / `--muted`.
- Monospace (`ui-monospace, Menlo`) for passwords, revealed values and TOTP codes.

### Radii, spacing, motion, focus

- Radii: 999px pills (buttons, inputs, chips, segmented controls), 8px nav items and icon
  buttons, 10px list rows, 12–14px menus, 24px cards and the panel, 28px dialogs.
- Gaps 8 / 12 / 16px; card padding 22px 24px 24px (16px and a 20px radius under 600px).
- Focus: `outline: 2px solid var(--accent)`, offset 1px (−1px on inputs, −2px inside lists).
  Visible everywhere.
- Shadows only on floating things: menus `0 8px 24px rgba(0,0,0,.2)`, dialogs
  `0 24px 80px rgba(0,0,0,.28)`, selected chips `0 1px 2px rgba(0,0,0,.08)`.
- A global button reset must use zero specificity (`:where()`) so component padding is never
  overridden.

### Components

- **Icon button:** 32px (26px small), radius 8px, `--muted`; hover neutral tint and `--text`;
  disabled opacity .3.
- **Primary button:** 34px pill, accent background, white 13px/600 text. **Secondary:** pill,
  hairline border, `--surface-2` on hover.
- **Inputs:** 36px pills, `--surface-2` fill, hairline border; textarea 14px radius.
- **Segmented control:** inline-flex pill track in `--surface-2` with 3px padding; options are
  pills with 5px 13px padding, 13px/500, muted; selected gets `--raised`, `--text` and
  `0 1px 2px rgba(0,0,0,.08), 0 0 0 1px var(--hairline)`.
- **Switch:** 34×20 track in `--faint`, accent when on, 16px knob in `--surface`.
- **Menu:** `--raised`, 14px radius, hairline border, menu shadow; items 32px with a muted 16px
  icon and `--surface-2` hover. An invisible scrim behind closes it on click; Esc closes it.
- **Dialog:** native `<dialog>` with `showModal()`, width min(680px, 100vw − 32px), 28px radius,
  backdrop rgba(0,0,0,.32) with a 6px blur, header with optional eyebrow, 26px/600 title and a
  36px round close button. Bottom sheet (24px 24px 0 0) under 600px. Lock page scroll with
  `:root:has(dialog[open]) { overflow: hidden }`.
- **Toast:** an inverted chip (`--chip-on`) pill near the top of the panel.

### Responsive

- Under 768px: the sidebar becomes an off-canvas drawer (fixed, translateX(−100%) → 0 over 0.22s,
  shadow `0 0 32px rgba(0,0,0,.25)`, backdrop rgba(0,0,0,.32)). The panel goes edge to edge with
  no margin or radius. The details card becomes a bottom sheet dialog. The header keeps the
  toggle, the search and New.
- Only content areas scroll (`overflow-y: auto; overscroll-behavior: contain`), with a thin
  scrollbar: a 10px gutter with a 4px pill thumb in `color-mix(--text 14%)`, darker on hover.

## Data layer

- `lib/api`: the generated client, a fetch wrapper that sends the CSRF header, handles `401`
  (go to sign-in), `423` (go to setup) and `409` (conflict flow), and retries nothing that
  changes data.
- `lib/vault`: types, and a **store** (runes-based) that holds decrypted items in memory, syncs
  with `GET items?since=`, encrypts on save and decrypts on load. Keep an encrypted offline cache
  in IndexedDB so the vault opens offline and syncs when back online.
- A **mock backend** (same interface as the API client, in-memory, about 40 items across
  folders and tags, including weak, expired, shared and TOTP examples) for `npm run dev:mock`, so
  the UI can be developed without the server. The mock still goes through the real crypto code.

## Project layout

```
src/
  lib/ui/        Shell, Sidebar, Resizer, Icon, Segmented, Card, Modal, Menu, Switch, Toast,
                 TagInput, FolderPicker, StrengthBar
  lib/crypto/    kdf (worker), aead, keys, sharing, secret-key storage, opaque, emergency kit
  lib/api/       generated client + wrapper
  lib/vault/     types, store, sync, offline cache, mock backend
  lib/prefs/     per-device preferences
  pages/         Setup, SignIn, SignUp, Unlock, Vault, Settings
```

## Build and delivery

- `npm run build` outputs static files with hashed names to `dist/`, ready for the server's
  `PASSLATCH_WEB_DIR` or to be embedded in the Go binary. No absolute origins in the build.
- `npm run dev` proxies `/api` to a local server; `npm run dev:mock` uses the mock backend.
- CI: type check, lint, unit tests, a production build, and Playwright end-to-end tests against
  the server running with `compose.yaml` (once with SQLite, once with Postgres, in single and
  multi user mode). Include an end-to-end test that checks no plaintext secret ever reaches the
  network or IndexedDB (seed a unique marker string and search requests and storage for it).

## Order of work

Keep each step working and tested before the next:

1. Shell polish: resize, collapse and drawer must feel exactly right, in light and dark.
2. Design system components, then the vault screen on the mock backend.
3. Details, edit/new (folder picker, tag input), generator, settings screens.
4. `lib/crypto` with unit tests and test vectors, then the OPAQUE interop test against the server.
5. Setup wizard, sign-up with Emergency Kit, sign-in, unlock and auto-lock.
6. Real API, sync and offline cache; sharing and admin for multi user.
7. Import/export, accessibility pass, CSP check on the production build, end-to-end tests.
