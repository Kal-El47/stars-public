# Waypoint design pass + Station Health — Dec 15, 2026

Design language: console geometry (rounded elbows, segmented bars/meters,
telemetry panels, condensed labels) in Waypoint palette only
(deep green/sage/cream/brass). Canonical 8-pointed star unchanged.
Schematic labels remain names-only. Text clean/high-contrast;
prefers-reduced-motion respected.

Steps (one deploy each):
1. Shared geometry tokens + panel/header elbows — shell v137
2. Duty/trivia/Gilded Stem Bolt meters — shell v138
3. Boards/DMs/notifications panels — shell v139
4. Deck schematics + Station Status telemetry — shell v140

Station Health (shell v141): admin-only GET /api/admin/station-health.
Aggregates only: active crew 7/30d vs total, board posts/threads 7/30d,
duty participation 7d, latinum earned vs aggregate cap 7/30d,
new-crew week-2 retention (joined 14-44d ago, seen at/after day 7),
notification unread/read totals. No per-person fields, leaderboards,
last-seen lists, reading-time, or new instrumentation. Transparency
note in Admin panel and crew FAQ ("What does the station measure?").
