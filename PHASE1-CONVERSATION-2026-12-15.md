# Waypoint Phase 1 — Conversation
**Date:** December 15, 2026 · **Authorization:** Michael — "Can we build it? Yes we can!"
**Version:** 1.5.0 · **Shell:** stars-shell-v136

Forum and DMs already existed in basic form; Phase 1 completes them to
platform grade, at the Dec 15 security-review bar.

## Shipped
- Boards: Announcements (admin starts, crew reply), Promenade, Engineering
  (staff starts), Operations + Archive & History (admin-gated), plus admin
  create/rename/archive boards (archived hidden from crew, never hard-deleted;
  admin renames survive restarts).
- Threads/replies: pagination, last-activity ordering, pin/lock, per-crew
  unread tracking (board + thread counts, nav badge), edit own with edited
  marker, soft-delete with tombstone (body withheld), admin hide/unhide.
- DMs: existing 1:1 + blocks/mute, now rate-limited; mentions notify.
- Mentions: @username in forum posts and DMs -> in-app notifications inbox
  (Comms landing), unread count, mark read / read-all. Push/email = Phase 3,
  hook is notifyUser() in server.js.
- Reactions: fixed set 👍 ❤️ 🖖 😄 🎉 🤔, toggle own.
- Moderation: report post -> admin queue (hide/delete/dismiss), audit_log for
  board/thread/post/report actions, admin audit endpoint.
- Search: /api/forum/search, crew-only, visibility-gated, LIKE-escaped,
  paginated. (FTS5 deferred; LIKE is fine at crew scale.)
- Rate limits: forum 20/10min, DM 30/min, reactions 60/min, reports 10/hr
  per user (env-tunable forum/DM).
- Schema (idempotent): forum_posts edited/deleted/hidden columns,
  forum_boards.archived, forum_threads.deleted_at, forum_thread_reads,
  forum_reactions, forum_reports, notifications, audit_log + indexes.

## Not in this phase
Websockets/realtime (Phase 2 attaches at post/DM write paths), push/email
(Phase 3 at notifyUser), media, public API/bots, federation, group DMs.

## Tests
test-phase1-conversation.js (in workspace/new-station): authz matrix, anon
401s, announcement permissions, unread lifecycle, XSS round-trip as data
(client escapes), edit-own-only incl. admin, reactions, report queue,
hide/unhide body withholding, soft-delete tombstone, search wildcard escape,
board create/archive, pin/lock, audit, DM mention, rate limits 429,
notifications read-all — PASSED. Crew-messaging, security-remediation, and
setup-token suites PASSED. Full suite: 13 passed, 12 failures identical to
the pre-existing stale baseline — no regressions.
