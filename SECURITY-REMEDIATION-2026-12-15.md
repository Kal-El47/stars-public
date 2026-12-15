# Waypoint / STARS-P — Security Remediation
**Date:** December 15, 2026 · **Authorization:** Michael — "Fix all of it that you can fix"
**Source:** SECURITY-REVIEW-2026-12-15.md · **Shell:** stars-shell-v134

## Fixed in code
1. **M1 casing bypass (fix first)** — case-sensitive routing enabled, held-gate regex case-insensitive, per-route held checks in shop buy/gift and scavenge handlers (incl. CREW_CARDS_HELD in scavenge). Regression-tested: mixed-case `/API/SHOP/BUY`, `/Api/Shop/Gift`, `/API/SCAVENGE`, `/API/CARDS` refused for non-admin; duty/trivia earning still open.
2. **M6 gift-bounce minting** — gifting transfers the sender's special card instead of minting a new one per bounce; mute + rate-limit checks added to gift handler.
3. **M7 scavenge brute-force** — persisted attempt cap per member per week; wrong guesses now cost attempts.
4. **M2/M8 throttling** — per-account (supplied-username, all IPs) escalating lockout added to per-IP limits; attempt maps pruned; same counters on password change; common-password blocklist for new passwords. Lockout response 423.
5. **CSRF on auth routes** — originOk applied to auth-registered profile/admin routes.
6. **Status/config innerHTML sinks escaped** (status activity/alert/defensive, docks, deck labels, plan titles); also fixed a latent ReferenceError in admin armory rendering (escDeck out of scope → escHtml).
7. **Headers/errors** — enforcing CSP (script/style 'unsafe-inline' retained for inline app code; object-src 'none', frame-ancestors 'none', base-uri/form-action 'self', img/connect/worker/manifest 'self'), HSTS on HTTPS requests, X-Powered-By removed, global error handler never leaks stack traces regardless of NODE_ENV, shop-buy 500 no longer returns raw error message.
8. **M4 sessions** — logout revokes the token server-side (jti denylist); pre-existing tokens without jti remain valid until expiry/renewal (no mass re-login; renewal after 24h upgrades them); sliding renewal; step-up password re-entry (10-min window, also granted by fresh login/setup/password-change) required for backup download, admin invite create/reissue/reset, and user deletion, with client prompt + single retry.
9. **H1 setup token** — if STARS_SETUP_TOKEN is set, first-run setup requires it; if unset on an empty instance, loud startup warning, behavior unchanged. Existing live instance (accounts exist) unaffected.
10. **H2 peer HMAC** — peer surface requires x-stars-peer-timestamp + x-stars-peer-signature (hex HMAC-SHA256, STARS_PEER_SECRET, message method\npath\ntimestamp\nrawBody, 300s window) in addition to address allowlist, enforced in both auth.js guard and server.js peer routes; outbound peerFetch signs. Peers configured without secret fail closed with loud warning. Standalone unchanged.
11. **Uploads** — magic-byte verification for png/jpeg/webp/gif against declared type; image responses carry nosniff/CSP-sandbox/disposition hardening.
12. **/api/config allowlist** — response built from allowlisted fields; weather coordinates/secrets no longer spread to crew.
13. **Service worker** — cache allowlist (shell/manifest/icons only), authenticated images never cached, invite-token query stripped from cache keys, caches purged on logout.
14. **scrypt** — new hashes at OWASP N=131072; old N=16384 hashes verify and transparently rehash on login; stored params bounded on verify. auth.json written 0600, secret hex-validated.
15. **Mute enforcement** extended to station log, shared reminders, peer thread, forum edits, calendar patch/RSVP. Quarters editing remains personal-space (deliberate).
16. **spendLatinum applied:false** handled; foreign_keys pragma enabled where DB opens (see code).

## Deferred / verify-only (plainly)
- **Live Render env vars** (STARS_TRUST_PROXY, STARS_SECURE_COOKIES, NODE_ENV, STARS_PEER_URLS): hosting checklist says trust-proxy + secure-cookies =1 and peer URLs unset on Render; live values could not be verified from code. Code is safe-by-default where possible (Secure cookie when proxied HTTPS detected; error handler safe regardless of NODE_ENV; peer surface fail-closed). Michael/operator should confirm in Render dashboard.
- **npm audit**: still blocked by registry policy in this environment (403 policy_denied) — no CVE list invented. Prod tree remains express 4.22.3 line; no dependency updates made blind. Electron 28 (dev-only, EOL) does not ship to Render; upgrade-or-retire remains a desktop-build decision.
- **Google Fonts** third-party load: self-hosting needs font files/design decision — Michael's call.
- **Invite/reset expiry + change notifications**: bearer-link design retained; no notification mechanism exists in-app.
- **Public endpoints** version/uptime/crew counts: intended widget trade-off, left as-is.
- **deckData hardcoded HTML** in client: not member/config-fed, left intentional.

## Tests
- New: test-security-remediation.js (casing bypass, earning open, step-up invite flow, per-account lockout 423, config allowlist, logout revocation, no stack leak, fake-PNG upload rejection, headers) — PASSED.
- Existing suite: 11 passed; 12 failures identical on pre-remediation v133 baseline (pre-existing stale tests, incl. shop-browse-by-design expectations) — no regressions introduced. Test clients updated to full cookie jars (session + step-up cookies).
- Held-gate behavior verified locally with real member/admin accounts; live verification limited to /api/health + /api/crew-aboard + headers (no crew credentials used against live).

## Addendum — December 15, 2026 (later same day) · Shell: stars-shell-v135
Two queued leftovers from the main remediation closed under the same authorization:
1. **Invite expiry aligned to 72h in the client** — the admin invite form's "Link expires" select now defaults to 72 hours (3 days) instead of 7 days, matching the server default (72h when omitted; server still accepts an explicit admin choice of 1 hour–30 days, and the longer options remain in the select as deliberate choices). Invite reissue, which hard-coded 168h with no UI choice, now sends 72h; password-reset already sent 72h. No client path sends 7 days by default any more.
2. **Setup-token client field** — the first-run setup form (public/login.html) now has a setup-token field, shown and required only when /api/auth/status advertises setupTokenRequired; it is sent once as setupToken in the setup request, never stored (no web storage) or logged, and cleared from the form on failure. When no token is configured, or on an already-set-up station, the field stays hidden/not required and behavior is unchanged.
- Tests: new test-setup-token-invite-expiry.js (client defaults/static checks; token-protected fresh instance refuses setup without/with wrong token and accepts with it; unprotected instance unchanged) PASSED; test-security-remediation.js PASSED. Full suite: same 12 pre-existing stale failures as the v133/v134 baseline, no new failures.
- Still deferred, unchanged: live Render env-var verification, npm audit (registry policy), Google Fonts self-hosting, bearer-link change notifications, public version/uptime/crew-count endpoints, deckData hardcoded HTML.
