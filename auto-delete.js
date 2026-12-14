'use strict';
/**
 * Phase 8 part C: account auto-delete, the pure planner only.
 *
 * NOT mounted in server.js and NOT a deletion. Two things must exist
 * first, in this order: (1) the full account-delete pass deferred in
 * Phase 6 (documents, media, Drive backups, Auth user, an honest
 * what-remains list) as ONE tested function this planner can call;
 * (2) a scheduled wake - Render's free tier sleeps, so the honest
 * shape is "checked whenever the server is awake for other work,
 * at most once a day", never a promised date. Shipping the setting
 * before either would be a name-only toggle.
 *
 * The phone side (Sessions.java) fixes the shape: only while the
 * user has auto-delete ON, their document carries
 *   autoDelete: { months: 3|6|12|18|24, setAt: epochMs }
 *   lastActiveDay: epoch day (coarse on purpose - a day, not a time;
 *                   plain because this server cannot read the user's
 *                   encrypted fields, and the screen must say so)
 * Off removes both. Months are 30 days; a 14-day grace keeps a
 * sleeping server and a holiday from racing. No evidence (missing
 * or nonsense fields) is never due.
 */

const MONTHS = [3, 6, 12, 18, 24];
const GRACE_DAYS = 14;

function epochDay(nowMs) { return Math.floor(nowMs / 86400000); }

/** One user document -> { due, reason }. Pure; the caller fetches. */
function planAutoDelete(doc, nowMs = Date.now()) {
  if (!doc || typeof doc !== 'object') return { due: false, reason: 'no doc' };
  const setting = doc.autoDelete;
  if (!setting || !MONTHS.includes(setting.months)) return { due: false, reason: 'off' };
  const day = doc.lastActiveDay;
  if (!Number.isInteger(day) || day <= 0) return { due: false, reason: 'no evidence' };
  const today = epochDay(nowMs);
  if (day > today) return { due: false, reason: 'future day, not evidence' };
  // A setting made yesterday cannot delete an account whose coarse
  // day is old because the phone has not written it yet: the span
  // runs from the later of last-active and the day it was switched on.
  const setDay = Number.isFinite(setting.setAt) ? epochDay(setting.setAt) : 0;
  const from = Math.max(day, setDay);
  const due = today - from > setting.months * 30 + GRACE_DAYS;
  return { due, reason: due ? 'span and grace passed' : 'within span', from, today };
}

/**
 * Which of a page of users are due, capped hard. The cap is the
 * quota and blast-radius rule in one number: even if a bug or a
 * poisoned page says everyone is due, one run can only ever hand
 * the (future) delete function a handful, and the run must log
 * counts, never uids-with-words, before deleting anything.
 */
function planRun(users, nowMs = Date.now(), cap = 5) {
  const due = [];
  for (const u of users || []) {
    if (!u || typeof u.uid !== 'string' || !u.uid) continue;
    if (planAutoDelete(u.doc, nowMs).due) due.push(u.uid);
    if (due.length >= Math.max(0, Math.min(cap, 20))) break;
  }
  return due;
}

module.exports = { planAutoDelete, planRun, epochDay, MONTHS, GRACE_DAYS };
