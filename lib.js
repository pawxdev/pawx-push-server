'use strict';
/**
 * Pawx push, the pure parts - no network, no secrets, tested by
 * test.js with fakes.
 *
 * Why this server exists at all: a Firestore trigger (Cloud Functions)
 * needs the Blaze plan and a card. This is the free shape instead -
 * the sender's phone, after its message write lands, calls POST
 * /notify with its Firebase ID token and three ids. The server checks
 * the token, checks in Firestore that this person really sent that
 * message in a chat they belong to, finds the other members' FCM
 * tokens, and sends a data-only push: kind, coll, chatId, mid. No
 * message words ever pass through here - the receiving phone fetches
 * the cipher and decrypts it with its own key.
 */

const ID_RE = /^[A-Za-z0-9_\-]{1,200}$/;

function validateRequest(body) {
  if (!body || typeof body !== 'object') return { error: 'bad body' };
  const { coll, chatId, mid } = body;
  if (coll !== 'chats' && coll !== 'groups') return { error: 'bad coll' };
  if (!ID_RE.test(chatId || '') || !ID_RE.test(mid || '')) return { error: 'bad id' };
  return { coll, chatId, mid };
}

/** Firestore REST value -> plain JS (only the shapes Pawx writes). */
function fsValue(v) {
  if (!v || typeof v !== 'object') return null;
  if ('stringValue' in v) return v.stringValue;
  if ('booleanValue' in v) return v.booleanValue;
  if ('integerValue' in v) return Number(v.integerValue);
  if ('doubleValue' in v) return v.doubleValue;
  if ('timestampValue' in v) return v.timestampValue;
  if ('nullValue' in v) return null;
  if ('arrayValue' in v) return (v.arrayValue.values || []).map(fsValue);
  if ('mapValue' in v) return fsFields(v.mapValue.fields || {});
  return null;
}

function fsFields(fields) {
  const out = {};
  for (const k of Object.keys(fields || {})) out[k] = fsValue(fields[k]);
  return out;
}

/**
 * The whole authorisation decision in one place:
 * the caller must be a member, the message must be theirs, a Saved
 * self-chat notifies nobody, and the recipients are the other members.
 */
function planNotify(uid, chat, message) {
  if (!uid) return { error: 'no user', status: 401 };
  if (!chat) return { error: 'chat not found', status: 404 };
  if (!message) return { error: 'message not found', status: 404 };
  const members = Array.isArray(chat.members) ? chat.members.filter((m) => typeof m === 'string') : [];
  if (!members.includes(uid)) return { error: 'not a member', status: 403 };
  if (message.sender !== uid) return { error: 'not your message', status: 403 };
  const recipients = members.filter((m) => m !== uid);
  // Phase 7 silent messages: the flag is read off the verified
  // document, never off the request, so nobody can claim silence for
  // a message that does not carry it. Exactly boolean true - a string
  // or a number parked there by a bent client is not a request.
  return { recipients, silent: message.silent === true };
}

/** FCM HTTP v1 body. Data-only on purpose: a notification payload
 *  would put words on Google's wire and on the lock screen before the
 *  phone could check its locks. High priority so a closed app wakes. */
function fcmMessage(token, coll, chatId, mid, silent, to) {
  const data = { kind: 'msg', coll, chatId, mid };
  if (to) data.to = to;  // recipient's OWN uid, to their own phone (multi-account)
  if (silent === true) data.silent = '1';
  return {
    message: {
      token,
      data,
      // HIGH even when silent: quiet means no sound on the phone, not
      // a NORMAL push sitting in Doze for hours. The phone re-reads
      // the flag from the document before it decides how to buzz.
      android: { priority: 'HIGH', ttl: '86400s' },
    },
  };
}

/** In-memory per-user rate limit: a real person cannot send 120
 *  messages a minute, a loop with a stolen token should not either. */
function makeRateLimit(limit = 120, windowMs = 60000) {
  const hits = new Map();
  return function allow(uid, now = Date.now()) {
    const list = (hits.get(uid) || []).filter((t) => now - t < windowMs);
    if (list.length >= limit) { hits.set(uid, list); return false; }
    list.push(now);
    hits.set(uid, list);
    if (hits.size > 5000) hits.clear(); // free-tier memory, honest and simple
    return true;
  };
}

/** Firebase ID token claims, checked the way Google documents:
 *  audience is the project, issuer is securetoken for that project,
 *  not expired, issued in the past, subject present. The signature
 *  itself is verified in server.js against Google's certificates. */
function checkClaims(claims, projectId, nowSec = Math.floor(Date.now() / 1000)) {
  if (!claims) return 'no claims';
  if (claims.aud !== projectId) return 'wrong audience';
  if (claims.iss !== 'https://securetoken.google.com/' + projectId) return 'wrong issuer';
  if (!claims.sub || typeof claims.sub !== 'string') return 'no subject';
  if (typeof claims.exp !== 'number' || claims.exp <= nowSec) return 'expired';
  if (typeof claims.iat !== 'number' || claims.iat > nowSec + 300) return 'issued in future';
  return null;
}

module.exports = { validateRequest, fsValue, fsFields, planNotify, fcmMessage, makeRateLimit, checkClaims };
