'use strict';
/**
 * Pawx Chat call tokens, the pure parts - no network, no secrets,
 * tested by token-test.js with fakes. server.js wires this to
 * POST /call-token.
 *
 * Why this exists: today (v10.9) the LiveKit project secret ships
 * inside the APK and the phone mints its own token, so anyone who
 * unpacks the APK can mint a token for ANY room as ANY identity -
 * walk into a stranger's call, or burn the project's free minutes.
 * The fix is this endpoint: the phone sends its Firebase ID token,
 * the server proves who is asking, checks in Firestore that this
 * person really belongs in that room, and only then signs a short
 * token for that one room, as that one person. The secret lives in
 * Render's environment and nowhere else.
 *
 * Two honest consequences, stated here so nobody rediscovers them:
 *  1. The OLD secret is already out (it is in every v10.9 APK).
 *     Moving it to the server unchanged buys nothing. The owner must
 *     create a NEW LiveKit API key/secret and, at the right moment,
 *     delete the old key. PHASE5-C-API.md has the order, because
 *     deleting the old key is exactly the moment old-app calls stop.
 *  2. A room name pattern alone proves nothing - "call_<id>" is
 *     guessable in shape. Every room kind below is therefore backed
 *     by a Firestore document check, never by the pattern alone.
 *
 * Why in the push server and not a third service: this service
 * already verifies Firebase ID tokens against Google's public
 * certificates and already holds the service account that can read
 * Firestore for the membership check. A separate token service
 * would need a SECOND copy of that master key in a second place,
 * and would be asleep on Render's free tier at exactly the moment
 * someone taps the call button. Push traffic keeps this one awake
 * more often. The OTP server stays separate on purpose: it is live
 * today and nothing here should be able to break signup.
 */
const crypto = require('crypto');

/** Firestore auto-ids and uids: no slash, no dot, no surprises. */
const ID_RE = /^[A-Za-z0-9_-]{1,200}$/;

/** Token life. The old client token lived 1 hour. 30 minutes is long
 *  enough to ring, join and rejoin after a network drop, short
 *  enough that a leaked token is a small, one-room, one-person
 *  problem. A call that outlives it must re-ask this endpoint when
 *  it reconnects (the client hook is in PHASE5-C-API.md) - whether
 *  LiveKit Cloud itself refreshes a connected session is a
 *  live-only check, not something claimed here. */
const TTL_SEC = 1800;

/** A group/event room carries its birth time: grp_<gid>_<epochMs>.
 *  Fresh rooms only - yesterday's room name copied out of a log is
 *  not a standing invitation. 24 h back (a long call can still be
 *  rejoined), 15 min forward (the caller's phone clock can be a
 *  little fast; more than that is not a clock, it is a forgery). */
const ROOM_PAST_MS = 24 * 3600 * 1000;
const ROOM_FUTURE_MS = 15 * 60 * 1000;

/** A calls/{id} document is never cleaned up (BACKEND-COMPAT 1.7),
 *  so an old document must not mint tokens forever either. */
const CALL_DOC_MAX_MS = 24 * 3600 * 1000;

/**
 * Parse and shape-check a room name. Returns
 *   { kind:'call',  room, docId }            call_<calls doc id>
 *   { kind:'group', room, docId, bornMs }    grp_<gid>_<epochMs>
 *   { kind:'event', room, docId, bornMs }    evt_<gid>_<epochMs>
 *   { kind:'link',  room, docId }            link_<callLinks doc id>
 * or { error }.
 *
 * The gid split is from the RIGHT (the last _<digits>), because a
 * Firestore id may itself contain underscores.
 *
 * transfer_<tid> is refused on purpose: native v1 drops LiveKit P2P
 * file transfer (BACKEND-COMPAT 5.3, everything big goes through
 * Drive), and an endpoint that signs rooms nobody should be in is
 * how free minutes disappear. If P2P ever comes back it gets its
 * own document check here, not a pattern-only door.
 */
function parseRoom(room, nowMs = Date.now()) {
  if (typeof room !== 'string' || room.length > 260) return { error: 'bad room' };
  let m = /^call_([A-Za-z0-9_-]{1,200})$/.exec(room);
  if (m) return { kind: 'call', room, docId: m[1] };
  m = /^link_([A-Za-z0-9_-]{1,200})$/.exec(room);
  if (m) return { kind: 'link', room, docId: m[1] };
  m = /^(grp|evt)_([A-Za-z0-9_-]{1,200})_([0-9]{10,16})$/.exec(room);
  if (m) {
    const bornMs = Number(m[3]);
    if (bornMs < nowMs - ROOM_PAST_MS) return { error: 'room too old' };
    if (bornMs > nowMs + ROOM_FUTURE_MS) return { error: 'room from the future' };
    return { kind: m[1] === 'grp' ? 'group' : 'event', room, docId: m[2], bornMs };
  }
  if (room.startsWith('transfer_')) return { error: 'transfer rooms are not signed' };
  return { error: 'bad room' };
}

/** Request body: { room, ref? }. `ref` exists for one real case -
 *  "add person" invites someone into a live call by writing a NEW
 *  calls document that reuses the CURRENT room (BACKEND-COMPAT 1.7),
 *  so the invitee's authorising document id is not the room suffix.
 *  The document still has to name this exact room and this exact
 *  person; ref only says where to look. Identity is never taken
 *  from the body - a body that asks for one is ignored, not obeyed. */
function validateTokenRequest(body, nowMs = Date.now()) {
  if (!body || typeof body !== 'object') return { error: 'bad body' };
  const parsed = parseRoom(body.room, nowMs);
  if (parsed.error) return parsed;
  if (body.ref !== undefined && body.ref !== null && body.ref !== '') {
    if (parsed.kind !== 'call') return { error: 'ref is only for calls' };
    if (typeof body.ref !== 'string' || !ID_RE.test(body.ref)) return { error: 'bad ref' };
    parsed.refId = body.ref;
  }
  return parsed;
}

/** Which Firestore document decides this room. */
function docPath(parsed) {
  if (parsed.kind === 'call') return 'calls/' + (parsed.refId || parsed.docId);
  if (parsed.kind === 'link') return 'callLinks/' + parsed.docId;
  return 'groups/' + parsed.docId; // groups, channels and events are one collection (1.4)
}

function strings(v) {
  return Array.isArray(v) ? v.filter((x) => typeof x === 'string') : [];
}

/** Firestore timestampValue arrives as an ISO string through
 *  lib.fsFields; some writers use epoch ms. Both, or null. */
function timeMs(v) {
  if (typeof v === 'number' && v > 0) return v < 1e12 ? v * 1000 : v;
  if (typeof v === 'string') {
    const t = Date.parse(v);
    return Number.isNaN(t) ? null : t;
  }
  return null;
}

/**
 * The whole authorisation decision in one place, like planNotify.
 * In: the proven uid, the parsed room, the Firestore document (or
 * null). Out: { admin, canPublish } or { error, status }.
 *
 *  - call: the document must name this room, the caller must be its
 *    caller or callee, the call must not already be over or a day
 *    old. Nobody is "admin" of a 1-1 call - there is no one to mute.
 *  - group/event: members only. Admins are the document's admins,
 *    defaulting to [createdBy] when missing/empty, exactly as the
 *    old app reads it (BACKEND-COMPAT 1.4); an event's host counts
 *    too. A channel is a group document where only admins may post,
 *    so a channel call keeps that shape: admins publish, members
 *    listen and can still send data (reactions, raised hand).
 *  - link: a callLinks document (shape fixed in PHASE5-C-API.md -
 *    the link UI is another part of Phase 5, this is the contract
 *    it writes to). Revoked or expired links sign nothing. If the
 *    document names members, only they (and the owner) get in; if
 *    it does not, any logged-in Pawx user holding the link does -
 *    that is what a call link is, and guest-without-account is
 *    deliberately not built. The owner is the host: admin grant.
 */
function planToken(uid, parsed, doc, nowMs = Date.now()) {
  if (!uid) return { error: 'no user', status: 401 };
  if (!doc) return { error: 'room not found', status: 404 };

  if (parsed.kind === 'call') {
    if (doc.room !== parsed.room) return { error: 'room does not match call', status: 403 };
    if (doc.caller !== uid && doc.callee !== uid) return { error: 'not your call', status: 403 };
    if (['ended', 'rejected', 'cancelled', 'missed'].includes(doc.state)) {
      return { error: 'call is over', status: 403 };
    }
    const at = timeMs(doc.time);
    if (at !== null && at < nowMs - CALL_DOC_MAX_MS) return { error: 'call too old', status: 403 };
    return { admin: false, canPublish: true };
  }

  if (parsed.kind === 'link') {
    if (doc.revoked === true) return { error: 'link revoked', status: 403 };
    const until = timeMs(doc.expiresAt);
    if (until !== null && until <= nowMs) return { error: 'link expired', status: 403 };
    const owner = doc.createdBy || doc.owner || null;
    const members = strings(doc.members);
    if (members.length && uid !== owner && !members.includes(uid)) {
      return { error: 'not on this link', status: 403 };
    }
    return { admin: uid === owner, canPublish: true };
  }

  // group / event
  const members = strings(doc.members);
  const admins = strings(doc.admins);
  const adminList = admins.length ? admins : (doc.createdBy ? [doc.createdBy] : []);
  const isAdmin = adminList.includes(uid) || (parsed.kind === 'event' && doc.host === uid);
  if (!members.includes(uid) && !isAdmin) return { error: 'not a member', status: 403 };
  const channel = doc.type === 'channel';
  return { admin: isAdmin, canPublish: !channel || isAdmin };
}

function b64url(buf) {
  return Buffer.from(buf).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/**
 * The LiveKit access token: HS256 JWT, iss = API key, sub = the
 * Firebase uid (identity is how call tiles find names and DPs,
 * BACKEND-COMPAT 6.1 - unchanged), one room, short life.
 *
 * Grants, deliberately:
 *  - roomJoin + canSubscribe: be in this room, hear and see it.
 *  - canPublish with canPublishSources naming camera, microphone
 *    AND screen_share / screen_share_audio: screen share is a
 *    publish source of its own in LiveKit, and a token that forgets
 *    it makes the share button fail at the SFU, not in the UI.
 *    Naming the sources also means nothing else can be published.
 *  - canPublishData: raised hand, in-call reactions, the
 *    cooperative mute request - data channel, not media.
 *  - canUpdateOwnMetadata: own hand/state, nobody else's.
 *  - roomAdmin ONLY for a group/event admin or a link host. That is
 *    the grant LiveKit's RoomService checks for mute-a-participant
 *    and remove-a-participant, i.e. what mute-all is made of. A
 *    plain member's token simply does not carry it - a modified
 *    client cannot add a grant to a signed token.
 *  - No roomCreate, no roomList, no roomRecord, no ingress: joining
 *    one named room is the whole of it. (LiveKit creates the room
 *    itself on first join; roomCreate is the admin API, not this.)
 *
 * nbf is 10 s in the past so a second of clock difference between
 * Render and LiveKit does not bounce a fresh token.
 */
function livekitJwt(apiKey, secret, uid, room, plan, nowSec = Math.floor(Date.now() / 1000)) {
  const video = {
    room,
    roomJoin: true,
    canSubscribe: true,
    canPublish: !!plan.canPublish,
    canPublishData: true,
    canUpdateOwnMetadata: true,
  };
  if (plan.canPublish) {
    video.canPublishSources = ['camera', 'microphone', 'screen_share', 'screen_share_audio'];
  }
  if (plan.admin) video.roomAdmin = true;
  const head = b64url(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const body = b64url(JSON.stringify({
    iss: apiKey,
    sub: uid,
    iat: nowSec,
    nbf: nowSec - 10,
    exp: nowSec + TTL_SEC,
    video,
  }));
  const sig = b64url(crypto.createHmac('sha256', secret).update(head + '.' + body).digest());
  return { token: head + '.' + body + '.' + sig, expiresAt: (nowSec + TTL_SEC) * 1000 };
}

/** The numbers server.js enforces, kept here so the tests test the
 *  real limits and not a copy of them. Reasoning in server.js. */
const LIMITS = {
  burst: [20, 60000],          // per uid per minute
  day: [240, 24 * 3600000],    // per uid per day
  global: [3000, 3600000],     // whole project per hour
  ip: [240, 60000],            // per address per minute, before auth
};

module.exports = {
  TTL_SEC, ROOM_PAST_MS, ROOM_FUTURE_MS, LIMITS,
  parseRoom, validateTokenRequest, docPath, planToken, livekitJwt,
};
