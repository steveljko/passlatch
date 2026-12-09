# Security

## Threat model

passlatch is built so that **a full compromise of the server, its database
or its backups does not reveal vault contents.**

**What we protect against**

- *A curious or compromised server operator, or a database/backup leak.*
  Vault items, names, URLs, notes, folders and tags are encrypted on the
  client. The server stores ciphertext and wrapped keys and never receives
  the master password (OPAQUE, RFC 9807), the Secret Key or any usable key.
  An attacker with the database gets OPAQUE records, which allow offline
  guessing only by running the OPRF with the server's key, and wrapped keys
  that also need the Secret Key.
- *Online password guessing and account enumeration.* OPAQUE login answers
  unknown and disabled accounts with a fake record derived from the email,
  so they look like real ones. Sign-in, sign-up, setup and invite routes
  are rate limited per IP and per account, with exponential lockout.
- *Session theft and CSRF.* 256-bit session tokens stored only as SHA-256
  hashes, in `__Host-` cookies that are `HttpOnly`, `Secure` and
  `SameSite=Strict`; idle and absolute timeouts; a per-session CSRF header on
  every state-changing request; JSON-only bodies. The session token is
  replaced when the second factor completes. Authenticator codes are
  accepted once, within one 30-second step of drift, and count towards the
  same per-account lockout as passkeys. Changing the password signs
  out every other session.
- *Cross-user access bugs.* Access is checked in the API, again in the store
  layer, and on Postgres a third time by row-level security on `items` and
  `item_access` (when the server connects as a non-superuser role).
- *Hostile front-end injection.* Strict CSP with Trusted Types,
  `frame-ancestors 'none'`, COOP/CORP, no CORS unless configured.
- *A server that swaps public keys to read what is shared.* Sharing
  encrypts an item key to the recipient's public key, which the server
  hands out. Each key is pinned in the sharer's encrypted vault the first
  time it is used (by email, the address the sharer typed, never one the
  server returns), and any later change stops sharing and key rotation
  until the new key is accepted. Two people can verify each other once by
  comparing a safety number (8 groups of 5 digits, about 133 bits, the
  same on both sides) in person or on a call; a key verified this way
  cannot be swapped unnoticed. A key used only on trust is protected from
  later swaps but not from one at the very first share.
- *Someone keeping access after removal.* Removing a person re-encrypts the
  item under a new key for everyone who keeps access. What they already
  saw they may have kept, so change the password itself too.
- *Passkey sign-in* (opt in per passkey). A passkey allowed to sign in
  replaces the master password, the Secret Key and the second factor. The
  server keeps the vault key and the Secret Key wrapped (XChaCha20-Poly1305,
  bound to the credential id) with keys derived by HKDF from the passkey's
  PRF output, which the server never receives; a database or backup leak
  therefore still reveals nothing, and there is nothing to guess offline.
  The sign-in is a discoverable assertion with user verification required
  and checked on the server, so the request names no account and a passkey
  without Touch ID or a PIN is refused. Allowing it needs a fresh sign-in
  with the master password; turning it off does not. Such a passkey is an
  alternative to the master password, not a second factor after it: if it
  is the only one, the master password and Secret Key sign in without a
  second step (keep an authenticator app or a second-factor passkey for
  one). Anyone who has the
  passkey and can pass its verification (for example a synced passkey on a
  compromised Apple or Google account with the device passcode) gets the
  whole vault, as with the master password and Secret Key together.
- *Someone claiming a fresh server.* Setup requires a one-time token from the
  logs or the data volume, and is closed for good once done.

- *The browser extension.* It signs in with the same OPAQUE login, but gets
  its session token in the response instead of a cookie and sends it as a
  bearer token, so it needs no CSRF token. The server hands out a token only
  to a request with an extension `Origin` (`chrome-extension://`,
  `moz-extension://`); web pages cannot set that header, so script on the
  server's own pages cannot obtain one. While unlocked, the token and the
  vault keys are kept in the browser's session storage for the extension,
  which is held in memory and never written to disk; locking removes the
  keys. The extension has no standing access to web pages: opening
  its popup lets it read the current tab's address, and pressing Fill lets
  it fill that tab once (activeTab). It fills only when the page's host is
  the item's host or a subdomain of it, checked in the popup and again
  inside the page, only visible fields in the top frame, and never an https
  item into an http page. It talks only to the server address it is given
  permission for. Its code ships inside the extension,
  so a compromised server cannot change it, unlike the web app's.
- *In-page autofill in the extension* (off by default). Turning on the
  button in login fields or the save offer registers a script on every
  site, with the optional all-sites permission. That script never holds
  vault data: the menu and the save bar are extension pages in a frame,
  which the page cannot read, and they fill and save themselves through
  the browser. What the script does see is what you type into a login form,
  which on submit it hands to the background script; it is kept in the
  extension's in-memory session storage (not readable by in-page scripts),
  given only to that tab's save bar, and forgotten when answered, after 3
  minutes, when the tab closes and when the vault locks. The background
  checks who sent each message (in-page script, menu or save bar) and acts
  only on what that sender may ask for. Against clickjacking, the frames
  sit in the browser's top layer in a closed shadow root styled with
  `all: initial !important`; the page changing them closes them; a click
  acts only after the in-page script confirms the frame is opaque,
  unfiltered, untransformed, where it was put and has not moved for half a
  second, and in Chrome only when the frame itself reports that it is
  really visible (IntersectionObserver v2). A page can still tell that the
  extension is installed by loading its menu page, and can draw its own
  fake passlatch menu, as with any extension; the real one only fills the
  site an item is saved for.
- *PIN unlock in the extension.* A PIN wraps the vault key and the Secret
  Key on that browser only, in the extension's IndexedDB: Argon2id (64 MiB,
  3 passes) of the PIN, then again a non-extractable WebCrypto key. Each try
  is counted before it is checked, and five wrong tries erase it. It never
  signs in: it needs a live server session, whose token stays in memory, so
  after a browser restart or the session's end the master password is
  needed. While a PIN is on, the extension keeps that session alive while
  locked, up to the extension session lifetime
  (`PASSLATCH_EXTENSION_SESSION_MAX_LIFETIME`, 30 days by default; web
  sessions keep `PASSLATCH_SESSION_MAX_LIFETIME`, 12 hours). Only a request
  with an extension `Origin` gets that longer lifetime, and it still needs
  the full sign-in, second factor included. A PIN does not resist malware that copies the
  browser's files (it can try every PIN offline); that is a compromised
  device, which is out of scope below.

**What we do not protect against**

- A compromised client device or browser (malware, a malicious extension),
  or a server that is modified to serve a malicious front end. The front end
  is the trust anchor for the zero-knowledge property; serve it only from a
  build you trust.
- Weak master passwords combined with a stolen database *and* Secret Key.
- Metadata analysis: the server sees who has an account, how many items they
  have, their sizes, when they change, who shares with whom, and IP
  addresses.
- Website icons, when someone turns them on (off by default, per device):
  the browser then asks the server for the icon of each site's host name,
  so the server learns which domains are in that vault, though not which
  item each belongs to. Operators can disable the proxy with
  `PASSLATCH_ICONS=false`.

**Website icon proxy.** Browsers never contact the sites in a vault; the
server fetches icons itself. Because it fetches host names supplied by
users, it is built against server-side request forgery: only HTTPS on
port 443, only public unicast addresses (checked after DNS resolution on
every connection, redirects included), no environment proxy, at most three
redirects, 256 KiB and 10 s limits, and only PNG, ICO, GIF, JPEG and WebP
recognised by their bytes (never SVG). Icons are served with
`Content-Security-Policy: default-src 'none'; sandbox`. The host names are
not logged.
- Denial of service by locking out an account through repeated failed
  sign-ins (lockouts are capped at 15 minutes).
- Recovery: no one, including admins, can recover a vault without the master
  password and Secret Key.

**Server secrets.** The OPAQUE server key and the cookie key live in the data
directory (`0600`) or come from `_FILE` secrets. They cannot decrypt vaults.
A leaked OPAQUE key lets an attacker impersonate the server to clients and,
with the database, mount offline guessing; rotate it by re-registering
users. Logs never contain request bodies, tokens, cookies, OPAQUE messages
or blobs; the only secret ever logged is the one-time setup token, by
design, before setup.

**Authenticator-app secrets** are the one secret the server must be able to
read: it checks the codes. They are stored encrypted (AES-256-GCM, bound to
the user) with a key derived from the cookie key, so a database or backup
leak alone does not reveal them; the cookie key together with the database
does. They protect sign-in only and give no access to vault contents.

## Reporting a vulnerability

Please report vulnerabilities privately, not in public issues. Use the
repository's private vulnerability reporting ("Report a vulnerability"
under the Security tab) or contact the maintainer directly.

Include what you found, how to reproduce it and the impact you expect. We
will acknowledge reports within 3 working days, keep you informed, and
credit you in the release notes unless you prefer otherwise. Please give us
reasonable time to release a fix before disclosing.
