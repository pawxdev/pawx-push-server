'use strict';
/**
 * Pawx call ring push, the pure parts - no network, no secrets,
 * tested by call-notify-test.js with fakes. server.js does the
 * Firestore reads and the FCM sends; every decision lives here.
 *
 * The contract is PHASE5-A-API.md's server bill, exactly:
 * POST /call-notify {kind:"dm"|"group", docId} with a Firebase ID
 * token. The body is a claim, never a fact: the document is read
 * with the service account, the API caller must be the document's
 * caller (dm) or creator (group), the document must still be
 * ringing and no more than 60 seconds old - a sleeping free service
 * waking late must not ring a dead call - and the people to wake are
 * derived from Firestore (the callee; for a group, every member of
 * groups/{groupId} but the creator), never named by the phone.
 *
 * What rides the push is ids and flags only, field for field what
 * part B's IncomingHandler reads:
 *   {kind:"call", callId, room, callerId, video:"1"|"0",
 *    group:"1"|"0", sentAt:"<epoch ms>"}
 * No name, no words, no token. The woken phone re-reads the document
 * itself before anything rings (CallData.verifyIncoming), so this
 * push is a doorbell, not a call: replayed, invented or late, it is
 * silence there too. sentAt is the document's own birth time, not
 * this server's now - the ring window is measured from when the
 * call started, and pretending a late wake-up is a fresh call would
 * be exactly the lie the 60 s TTL exists to avoid.
 *
 * Honest limits: the notified-once memory and the rate limits are
 * in-process (a Render restart forgets them - the phone-side
 * verification and the 60 s freshness are the real fence), and FCM
 * HIGH priority is a request Android and the OEM may still delay.
 */

const ID_RE = /^[A-Za-z0-9_-]{1,200}$/;
/** The one ring window, the same 60 s as v10.9's incoming rule,
 *  CallData.RING_FRESH_MS and CallLogic.RING_TIMEOUT_MS. Connecting
 *  is exempt on the phone (a sleeping token server is not ringing),
 *  which is what makes 60 honest here; PHASE5.md records the call. */
const RING_FRESH_MS = 60000;
/** A document stamped a breath in the future is clock skew between
 *  Firestore and this host, not a time machine. */
const FUTURE_SKEW_MS = 15000;

function validateCallNotify(body) {
  if (!body || typeof body !== 'object') return { error: 'bad body' };
  const { kind, docId } = body;
  if (kind !== 'dm' && kind !== 'group') return { error: 'bad kind' };
  if (typeof docId !== 'string' || !ID_RE.test(docId)) return { error: 'bad id' };
  // Anything else in the body - recipients, a room, a name - is
  // ignored by never being read. The document says all of it.
  return { kind, docId };
}

/** Firestore timestampValue arrives as an ISO string through
 *  lib.fsFields; some writers use epoch ms. Same reading as
 *  token.js timeMs, kept in step on purpose. */
function timeMs(v) {
  if (typeof v === 'number' && v > 0) return v < 1e12 ? v * 1000 : v;
  if (typeof v === 'string') {
    const t = Date.parse(v);
    return Number.isNaN(t) ? null : t;
  }
  return null;
}

function strings(v) {
  return Array.isArray(v) ? v.filter((x) => typeof x === 'string' && ID_RE.test(x)) : [];
}

/**
 * The whole authorisation decision in one place, like planNotify
 * and planToken. In: the proven uid, the validated request, the
 * calls/confcalls document (or null), and for a group the
 * groups/{groupId} document (or null). Out:
 * { recipients, room, callerId, video, group, sentAt } or
 * { error, status } - 403 not yours, 404 no such document,
 * 409 no longer ringing (ended, answered, or older than the ring).
 */
function planCallNotify(uid, v, doc, group, nowMs = Date.now()) {
  if (!uid) return { error: 'no user', status: 401 };
  if (!doc) return { error: 'call not found', status: 404 };
  const groupCall = v.kind === 'group';
  const starter = groupCall ? doc.creator : doc.caller;
  if (starter !== uid) return { error: 'not your call', status: 403 };
  if (doc.state !== 'ringing') return { error: 'no longer ringing', status: 409 };
  const at = timeMs(doc.time);
  if (at === null) return { error: 'no longer ringing', status: 409 };
  if (nowMs - at > RING_FRESH_MS || at - nowMs > FUTURE_SKEW_MS) {
    return { error: 'no longer ringing', status: 409 };
  }
  if (typeof doc.room !== 'string' || !ID_RE.test(doc.room)) {
    return { error: 'bad room', status: 409 };
  }

  let recipients;
  let video;
  if (groupCall) {
    // Membership is the group document's word, re-read here - a
    // confcall naming a group the creator has left rings nobody.
    if (!group) return { error: 'group not found', status: 404 };
    const members = strings(group.members);
    if (!members.includes(uid)) return { error: 'not a member', status: 403 };
    recipients = [...new Set(members)].filter((m) => m !== uid);
    video = doc.type === 'video';   // confcalls carry type, calls carry a boolean
  } else {
    if (typeof doc.callee !== 'string' || !ID_RE.test(doc.callee) || doc.callee === uid) {
      return { error: 'bad callee', status: 409 };
    }
    recipients = [doc.callee];
    video = doc.video === true;
  }
  return { recipients, room: doc.room, callerId: uid, video, group: groupCall, sentAt: at };
}

/** FCM HTTP v1 body. Data-only, HIGH, a 60 s TTL because a ring
 *  delivered in ten minutes is a lie (the missed row is the truth),
 *  and the collapse key is the call itself so a duplicate doorbell
 *  replaces the first instead of stacking behind it. */
function callFcmMessage(token, docId, plan, to) {
  return {
    message: {
      token,
      data: {
        kind: 'call',
        callId: docId,
        room: plan.room,
        callerId: plan.callerId,
        video: plan.video ? '1' : '0',
        group: plan.group ? '1' : '0',
        sentAt: String(plan.sentAt),
        ...(to ? { to } : {}),
      },
      android: { priority: 'HIGH', ttl: '60s', collapse_key: docId },
    },
  };
}

/** One doorbell per call document. The client sends once, fire and
 *  forget; a loop re-posting the same fresh document would wake the
 *  callee's phone twenty times inside the ring window for nothing.
 *  In memory and short-lived, said plainly in the header. */
function makeNotifiedOnce(keepMs = 10 * 60000) {
  const seen = new Map();
  return function firstTime(kind, docId, now = Date.now()) {
    for (const [k, t] of seen) if (now - t > keepMs) seen.delete(k);
    const key = kind + '/' + docId;
    if (seen.has(key)) return false;
    seen.set(key, now);
    if (seen.size > 5000) seen.clear(); // free-tier memory, honest and simple
    return true;
  };
}

module.exports = {
  RING_FRESH_MS, FUTURE_SKEW_MS,
  validateCallNotify, planCallNotify, callFcmMessage, makeNotifiedOnce,
};
