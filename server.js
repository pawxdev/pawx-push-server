'use strict';
/**
 * Pawx Chat push server - one file, zero dependencies, Node 18+.
 * Render free tier, same as the OTP server. See README.md for the
 * console steps; the short version: FIREBASE_SERVICE_ACCOUNT in the
 * environment (the service account JSON, pasted into Render by the
 * owner - never in code, never in chat), deploy, done.
 *
 * Phase 5 added a second job to this same service: POST /call-token
 * signs LiveKit call tokens so the project secret leaves the APK
 * (token.js has the why and the rules; PHASE5-C-API.md has the
 * owner's console steps and the rotation order). Same service on
 * purpose: the Firebase ID-token check and the Firestore-reading
 * service account are already here, a separate service would need
 * a second copy of that master key and would be asleep at exactly
 * the moment someone taps the call button. LIVEKIT_API_KEY and
 * LIVEKIT_API_SECRET join the environment - a NEW key pair, never
 * the one that shipped in v10.9 - and LIVEKIT_URL optionally, so
 * the app can be told the wss address by the server. Without them
 * /call-token answers 503 and push carries on exactly as before.
 *
 * Honest free-tier note: Render free services sleep. The first message
 * after a quiet spell can wait ~50 seconds for its push while the
 * service wakes; the message itself is in Firestore instantly and the
 * chat is never blocked. For a call that same sleep is worse - it is
 * a person staring at "Connecting" - so the app warms this service
 * up before the call button is tapped (CallToken.warmUp) and waits
 * a cold start out instead of failing fast. That is the price of no
 * card, stated plainly.
 */
const http = require('http');
const crypto = require('crypto');
const { validateRequest, fsFields, planNotify, fcmMessage, makeRateLimit, checkClaims } = require('./lib');
const { validateTokenRequest, docPath, planToken, livekitJwt, LIMITS } = require('./token');
const { validateCallNotify, planCallNotify, callFcmMessage, makeNotifiedOnce } = require('./call-notify');
const { handleBotRequest, fsDocument, LIMITS: BOT_LIMITS } = require('./bots');
const { validateSecretNotify, planSecretNotify, secretFcmMessage } = require('./secret-notify');
const { handleDeleteBotData } = require('./account-delete');
const SL = require('./signup-limit');

const PORT = process.env.PORT || 3000;
let SA = null;
try {
  SA = JSON.parse(process.env.FIREBASE_SERVICE_ACCOUNT || 'null');
} catch (e) {
  console.error('FIREBASE_SERVICE_ACCOUNT is not valid JSON');
}
const PROJECT = (SA && SA.project_id) || process.env.FIREBASE_PROJECT_ID;
const LK_KEY = process.env.LIVEKIT_API_KEY || '';
const LK_SECRET = process.env.LIVEKIT_API_SECRET || '';
const LK_URL = process.env.LIVEKIT_URL || '';
const allow = makeRateLimit();
/** Call-token limits. A person joins a call, maybe rejoins after a
 *  drop, maybe retries through a cold start: 20 a minute and 240 a
 *  day is far above a human and far below "mint tokens in a loop and
 *  burn the free minutes". The global line is a circuit breaker for
 *  the whole project (many throwaway accounts are still many uids);
 *  the per-IP line runs BEFORE the token check so junk requests
 *  cannot make this service verify signatures all day - generous,
 *  because mobile networks put many phones behind one address.
 *  All in memory: a Render sleep or restart forgets them. That is
 *  the honest free-tier shape - it stops loops, it is not a quota
 *  system, and LiveKit's own project limits are the backstop. */
const allowTokenBurst = makeRateLimit(LIMITS.burst[0], LIMITS.burst[1]);
const allowTokenDay = makeRateLimit(LIMITS.day[0], LIMITS.day[1]);
const allowTokenGlobal = makeRateLimit(LIMITS.global[0], LIMITS.global[1]);
const allowIp = makeRateLimit(LIMITS.ip[0], LIMITS.ip[1]);
/** /call-notify limits, the token numbers for the same reason: a
 *  call loop is a harassment tool and a quota fire. Separate
 *  counters from tokens, so joining calls never eats the right to
 *  start one; one doorbell per document on top (call-notify.js). */
const allowRingBurst = makeRateLimit(LIMITS.burst[0], LIMITS.burst[1]);
const allowRingDay = makeRateLimit(LIMITS.day[0], LIMITS.day[1]);
const ringOnce = makeNotifiedOnce();
const allowBotBurst = makeRateLimit(BOT_LIMITS.burst[0], BOT_LIMITS.burst[1]);
const allowBotDay = makeRateLimit(BOT_LIMITS.day[0], BOT_LIMITS.day[1]);
const allowBotGlobal = makeRateLimit(BOT_LIMITS.global[0], BOT_LIMITS.global[1]);

function b64url(buf) {
  return Buffer.from(buf).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function b64urlJson(part) {
  return JSON.parse(Buffer.from(part.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8'));
}

// ------------------------------------------------- Firebase ID tokens
let certs = null;
let certsAt = 0;
async function googleCerts() {
  if (certs && Date.now() - certsAt < 3600000) return certs;
  const r = await fetch('https://www.googleapis.com/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com');
  if (!r.ok) throw new Error('cert fetch ' + r.status);
  certs = await r.json();
  certsAt = Date.now();
  return certs;
}

async function verifyIdToken(token) {
  const parts = String(token || '').split('.');
  if (parts.length !== 3) throw new Error('bad token');
  const head = b64urlJson(parts[0]);
  const claims = b64urlJson(parts[1]);
  if (head.alg !== 'RS256' || !head.kid) throw new Error('bad token header');
  const all = await googleCerts();
  const cert = all[head.kid];
  if (!cert) throw new Error('unknown signing key');
  const ok = crypto.verify('RSA-SHA256', Buffer.from(parts[0] + '.' + parts[1]),
    crypto.createPublicKey(cert),
    Buffer.from(parts[2].replace(/-/g, '+').replace(/_/g, '/'), 'base64'));
  if (!ok) throw new Error('bad signature');
  const problem = checkClaims(claims, PROJECT);
  if (problem) throw new Error(problem);
  return claims.sub;
}

// ------------------------------------------------- service account OAuth
let accessToken = null;
let accessUntil = 0;
async function googleToken() {
  if (accessToken && Date.now() < accessUntil - 60000) return accessToken;
  const now = Math.floor(Date.now() / 1000);
  const head = b64url(JSON.stringify({ alg: 'RS256', typ: 'JWT' }));
  const body = b64url(JSON.stringify({
    iss: SA.client_email,
    scope: 'https://www.googleapis.com/auth/datastore https://www.googleapis.com/auth/firebase.messaging'
      + ' https://www.googleapis.com/auth/identitytoolkit https://www.googleapis.com/auth/firebase',
    aud: 'https://oauth2.googleapis.com/token',
    iat: now, exp: now + 3600,
  }));
  const sig = b64url(crypto.sign('RSA-SHA256', Buffer.from(head + '.' + body), SA.private_key));
  const r = await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: 'grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion='
      + head + '.' + body + '.' + sig,
  });
  if (!r.ok) throw new Error('oauth ' + r.status);
  const j = await r.json();
  accessToken = j.access_token;
  accessUntil = Date.now() + (j.expires_in || 3600) * 1000;
  return accessToken;
}

async function fsGet(path) {
  const t = await googleToken();
  const r = await fetch('https://firestore.googleapis.com/v1/projects/' + PROJECT
    + '/databases/(default)/documents/' + path,
    { headers: { Authorization: 'Bearer ' + t } });
  if (r.status === 404) return null;
  if (!r.ok) throw new Error('firestore ' + r.status);
  const j = await r.json();
  return fsFields(j.fields || {});
}

async function fcmSendBody(body) {
  const t = await googleToken();
  const r = await fetch('https://fcm.googleapis.com/v1/projects/' + PROJECT + '/messages:send', {
    method: 'POST',
    headers: { Authorization: 'Bearer ' + t, 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  // 404/400 here usually means a dead token (app uninstalled). The next
  // login on that phone writes a fresh one; nothing to fix from here.
  return r.ok;
}

// ------------------------------------------------- http
function reply(res, status, obj) {
  const s = JSON.stringify(obj);
  res.writeHead(status, { 'Content-Type': 'application/json' });
  res.end(s);
}

/** Small JSON body or a reply already sent (null). */
async function readJson(req, res) {
  let raw = '';
  for await (const chunk of req) {
    raw += chunk;
    if (raw.length > 4096) { reply(res, 413, { error: 'too big' }); return null; }
  }
  try { return JSON.parse(raw); } catch (e) { reply(res, 400, { error: 'bad json' }); return null; }
}

/** The proven uid behind the Bearer Firebase ID token, or null with
 *  the 401 already sent. Verification needs no service account -
 *  Google's public certificates plus the project id (verifyIdToken
 *  above). The service account is for reading Firestore afterwards,
 *  which both endpoints must do and a phone's own token must not be
 *  trusted to do for them (rules change; a member check that depends
 *  on the asker's own read permission is not a check). */
async function bearerUid(req, res) {
  const auth = req.headers.authorization || '';
  if (!auth.startsWith('Bearer ')) { reply(res, 401, { error: 'no token' }); return null; }
  try {
    return await verifyIdToken(auth.slice(7));
  } catch (e) {
    reply(res, 401, { error: 'bad token' });
    return null;
  }
}

/** POST /call-token  { room, ref? }  ->  { token, room, identity,
 *  admin, canPublish, expiresAt, url? }
 *  Identity is ALWAYS the uid inside the verified ID token. There is
 *  no field in the request that can name somebody else, on purpose:
 *  the old in-APK secret let anyone be anyone, this is the opposite. */
async function callToken(req, res) {
  if (!SA || !LK_KEY || !LK_SECRET) return reply(res, 503, { error: 'calls not configured' });
  const ip = String(req.headers['x-forwarded-for'] || req.socket.remoteAddress || '?').split(',')[0].trim();
  if (!allowIp(ip)) return reply(res, 429, { error: 'slow down' });
  const body = await readJson(req, res);
  if (body === null) return undefined;
  const parsed = validateTokenRequest(body);
  if (parsed.error) return reply(res, 400, { error: parsed.error });
  const uid = await bearerUid(req, res);
  if (!uid) return undefined;
  if (!allowTokenBurst(uid) || !allowTokenDay(uid) || !allowTokenGlobal('all')) {
    return reply(res, 429, { error: 'slow down' });
  }
  const doc = await fsGet(docPath(parsed));
  const plan = planToken(uid, parsed, doc);
  if (plan.error) return reply(res, plan.status || 403, { error: plan.error });
  const signed = livekitJwt(LK_KEY, LK_SECRET, uid, parsed.room, plan);
  const out = {
    token: signed.token, room: parsed.room, identity: uid,
    admin: plan.admin, canPublish: plan.canPublish, expiresAt: signed.expiresAt,
  };
  if (LK_URL) out.url = LK_URL;
  return reply(res, 200, out);
}

/** POST /call-notify  { kind:"dm"|"group", docId }  ->  { woken }
 *  Phase 5's ringing closed app (PHASE5-A-API.md server bill,
 *  decisions in call-notify.js). The phone names a document and
 *  nothing else; this service reads it, checks the caller really
 *  started it, that it is still ringing inside the 60 s window,
 *  derives who to wake from Firestore, and sends each a data-only
 *  HIGH push with a 60 s TTL. Links ring nobody - the link is the
 *  invitation - so there is no third kind. No LiveKit env is needed
 *  here: ringing a phone and signing a room are different jobs, and
 *  a half-configured deploy should say so at /call-token, not by
 *  silently swallowing doorbells. The client treats every failure
 *  as a log line, never a failed call (CallPush.java). */
async function callNotify(req, res) {
  if (!SA) return reply(res, 503, { error: 'server not configured' });
  const ip = String(req.headers['x-forwarded-for'] || req.socket.remoteAddress || '?').split(',')[0].trim();
  if (!allowIp(ip)) return reply(res, 429, { error: 'slow down' });
  const body = await readJson(req, res);
  if (body === null) return undefined;
  const v = validateCallNotify(body);
  if (v.error) return reply(res, 400, { error: v.error });
  const uid = await bearerUid(req, res);
  if (!uid) return undefined;
  if (!allowRingBurst(uid) || !allowRingDay(uid)) {
    return reply(res, 429, { error: 'slow down' });
  }
  const doc = await fsGet((v.kind === 'group' ? 'confcalls/' : 'calls/') + v.docId);
  // The group document only when the confcall names a sane one;
  // planCallNotify refuses the rest without a second read.
  let group = null;
  if (v.kind === 'group' && doc && typeof doc.groupId === 'string'
      && /^[A-Za-z0-9_-]{1,200}$/.test(doc.groupId)) {
    group = await fsGet('groups/' + doc.groupId);
  }
  const plan = planCallNotify(uid, v, doc, group);
  if (plan.error) return reply(res, plan.status || 403, { error: plan.error });
  if (!ringOnce(v.kind, v.docId)) return reply(res, 409, { error: 'already ringing' });
  let woken = 0;
  await Promise.all(plan.recipients.map(async (other) => {
    const user = await fsGet('users/' + other);
    const token = user && typeof user.fcmToken === 'string' ? user.fcmToken : null;
    if (token && await fcmSendBody(callFcmMessage(token, v.docId, plan, other))) woken++;
  }));
  return reply(res, 200, { woken });
}

async function fsWrite(method, path, obj) {
  const t = await googleToken();
  const r = await fetch('https://firestore.googleapis.com/v1/projects/' + PROJECT
    + '/databases/(default)/documents/' + path, {
      method,
      headers: { Authorization: 'Bearer ' + t, 'Content-Type': 'application/json' },
      body: obj ? JSON.stringify(fsDocument(obj)) : undefined,
    });
  if (!r.ok && r.status !== 404) throw new Error('firestore ' + r.status);
}
/** Phase 8 bots: identity from the token only; botData is reachable
 *  ONLY here (rules deny every client - owner console step). */
async function bot(req, res) {
  if (!SA) return reply(res, 503, { error: 'server not configured' });
  const ip = String(req.headers['x-forwarded-for'] || req.socket.remoteAddress || '?')
    .split(',')[0].trim();
  if (!allowIp(ip)) return reply(res, 429, { error: 'slow down' });
  const body = await readJson(req, res);
  if (body === null) return undefined;
  const uid = await bearerUid(req, res);
  if (!uid) return undefined;
  if (!allowBotBurst(uid) || !allowBotDay(uid) || !allowBotGlobal('all')) {
    return reply(res, 429, { error: 'slow down' });
  }
  const out = await handleBotRequest(uid, body, {
    get: (u) => fsGet('botData/' + u),
    set: (u, st) => fsWrite('PATCH', 'botData/' + u, st),
    wipe: (u) => fsWrite('DELETE', 'botData/' + u, null),
  });
  return reply(res, out.status, out.json);
}
/** Phase 9: account delete bot data; uid from token only, body ignored. */
async function deleteBotData(req, res) {
  if (!SA) return reply(res, 503, { error: 'server not configured' });
  const ip = String(req.headers['x-forwarded-for'] || req.socket.remoteAddress || '?').split(',')[0].trim();
  if (!allowIp(ip)) return reply(res, 429, { error: 'slow down' });
  const body = await readJson(req, res);
  if (body === null) return undefined;
  const uid = await bearerUid(req, res);
  if (!uid) return undefined;
  if (!allowBotBurst(uid) || !allowBotDay(uid)) return reply(res, 429, { error: 'slow down' });
  const out = await handleDeleteBotData(uid, body,
    { wipe: (u) => fsWrite('DELETE', 'botData/' + u, null) });
  return reply(res, out.status, out.json);
}
/** Phase 8 secret push: verified member + own message, generic data. */
async function secretNotify(req, res) {
  if (!SA) return reply(res, 503, { error: 'server not configured' });
  const body = await readJson(req, res);
  if (body === null) return undefined;
  const v = validateSecretNotify(body);
  if (v.error) return reply(res, 400, { error: v.error });
  const uid = await bearerUid(req, res);
  if (!uid) return undefined;
  if (!allow(uid)) return reply(res, 429, { error: 'slow down' });
  const [chat, message] = await Promise.all([
    fsGet('secretchats/' + v.chatId),
    v.mid ? fsGet('secretchats/' + v.chatId + '/messages/' + v.mid) : null,
  ]);
  const plan = planSecretNotify(uid, v, chat, message);
  if (plan.error) return reply(res, plan.status || 403, { error: plan.error });
  const user = await fsGet('users/' + plan.recipient);
  const token = user && typeof user.fcmToken === 'string' ? user.fcmToken : null;
  const sent = token && await fcmSendBody(secretFcmMessage(token, v.chatId, plan)) ? 1 : 0;
  return reply(res, 200, { ok: true, sent });
}

/** 3-account limit (signup-limit.js). Account creation lives HERE,
 *  not in the app: check -> OTP verify (existing OTP server) ->
 *  reserve slot on device+IP docs -> Auth admin create -> profile
 *  docs -> custom token. The owner console step "disable client
 *  sign-up" is what makes this the only door; without it the public
 *  API key could still create accounts directly. */
const OTP_SERVER = process.env.OTP_SERVER_URL || 'https://pawx-otp-server.onrender.com';
const IP_SALT = process.env.IP_HASH_SALT || (SA && SA.project_id) || 'pawx';
const allowSignup = makeRateLimit(10, 3600000);

function clientIp(req) {
  return String(req.headers['x-forwarded-for'] || req.socket.remoteAddress || '?')
    .split(',')[0].trim();
}

/** Raw doc + updateTime, for optimistic-concurrency commits. */
async function fsGetRaw(path) {
  const t = await googleToken();
  const r = await fetch('https://firestore.googleapis.com/v1/projects/' + PROJECT
    + '/databases/(default)/documents/' + path,
    { headers: { Authorization: 'Bearer ' + t } });
  if (r.status === 404) return { doc: null, updateTime: null };
  if (!r.ok) throw new Error('firestore ' + r.status);
  const j = await r.json();
  return { doc: fsFields(j.fields || {}), updateTime: j.updateTime || null };
}

/** Write both limit docs in one commit, each guarded by the
 *  updateTime we read (or must-not-exist). A lost race answers 409
 *  and the caller re-reads - two parallel 3rd signups cannot both
 *  win. */
async function fsCommitLimit(devPath, devDoc, devTime, ipPath, ipDoc, ipTime) {
  const t = await googleToken();
  const base = 'projects/' + PROJECT + '/databases/(default)/documents/';
  const write = (path, doc, time) => ({
    update: { name: base + path, fields: fsDocument(doc).fields },
    currentDocument: time ? { updateTime: time } : { exists: false },
  });
  const r = await fetch('https://firestore.googleapis.com/v1/projects/' + PROJECT
    + '/databases/(default)/documents:commit', {
      method: 'POST',
      headers: { Authorization: 'Bearer ' + t, 'Content-Type': 'application/json' },
      body: JSON.stringify({ writes: [
        write(devPath, devDoc, devTime), write(ipPath, ipDoc, ipTime)] }),
    });
  if (r.status === 409 || r.status === 400) return false;
  if (!r.ok) throw new Error('firestore commit ' + r.status);
  return true;
}

async function limitDocs(deviceHash, ip) {
  const devPath = 'deviceAccounts/' + deviceHash;
  const ipPath = 'ipAccounts/' + SL.ipHash(ip, IP_SALT);
  const [dev, ipd] = await Promise.all([fsGetRaw(devPath), fsGetRaw(ipPath)]);
  return { devPath, ipPath, dev, ipd };
}

/** POST /signup/check { deviceHash } -> { ok, allowed, error? }
 *  The app asks BEFORE sending an OTP, so a blocked phone never
 *  burns a code. Advisory only - /signup re-checks under the
 *  reservation, which is the real gate. */
async function signupCheck(req, res) {
  if (!SA) return reply(res, 503, { error: 'server not configured' });
  const body = await readJson(req, res);
  if (body === null) return undefined;
  const v = SL.validateCheck(body);
  if (v.error) return reply(res, 400, { error: v.error });
  const { dev, ipd } = await limitDocs(v.deviceHash, clientIp(req));
  const plan = SL.planLimit(dev.doc, ipd.doc);
  return reply(res, 200, { ok: true, allowed: plan.allowed,
    error: plan.error || null });
}

async function verifyOtpWithServer(email, code) {
  const r = await fetch(OTP_SERVER + '/verify-otp', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email, code, purpose: 'signup' }),
  });
  const j = await r.json().catch(() => ({}));
  return { ok: r.ok && j.ok === true, error: j.error || 'server error' };
}

/** Auth admin create (Identity Toolkit, service-account OAuth).
 *  This is the call the disabled client sign-up can no longer make
 *  for itself. */
async function authCreateUser(email, password, name) {
  const t = await googleToken();
  const r = await fetch('https://identitytoolkit.googleapis.com/v1/projects/'
    + PROJECT + '/accounts', {
      method: 'POST',
      headers: { Authorization: 'Bearer ' + t, 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, password, displayName: name,
        emailVerified: true, disabled: false }),
    });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) {
    const msg = (j.error && j.error.message) || '';
    if (/EMAIL_EXISTS/.test(msg)) return { error: 'This Gmail already has an account. Sign in instead', status: 409 };
    throw new Error('auth create ' + r.status + ' ' + msg);
  }
  return { uid: j.localId };
}

function customToken(uid) {
  const now = Math.floor(Date.now() / 1000);
  const head = b64url(JSON.stringify({ alg: 'RS256', typ: 'JWT' }));
  const body = b64url(JSON.stringify({
    iss: SA.client_email, sub: SA.client_email,
    aud: 'https://identitytoolkit.googleapis.com/google.identity.identitytoolkit.v1.IdentityToolkit',
    iat: now, exp: now + 3600, uid,
  }));
  const sig = b64url(crypto.sign('RSA-SHA256', Buffer.from(head + '.' + body), SA.private_key));
  return head + '.' + body + '.' + sig;
}

/** POST /signup { name, email, userId, password, code, deviceHash }
 *  -> { ok, uid, customToken } | { error } (403 = limit reached).
 *  Order matters: limit first (no OTP burned on a blocked phone is
 *  /signup/check's job; here the reservation is the gate), OTP
 *  second, account last. Any failure after reserving releases the
 *  slot - a server error never eats one of the three. */
async function signup(req, res) {
  if (!SA) return reply(res, 503, { error: 'server not configured' });
  const ip = clientIp(req);
  if (!allowIp(ip) || !allowSignup(ip)) return reply(res, 429, { error: 'slow down' });
  const body = await readJson(req, res);
  if (body === null) return undefined;
  const v = SL.validateSignup(body);
  if (v.error) return reply(res, 400, { error: v.error });

  const taken = await fsGet('userids/' + v.userId);
  if (taken) return reply(res, 409, { error: 'This User ID is already taken' });

  // Reserve a slot under optimistic concurrency (retry a lost race).
  const reservation = 'r' + crypto.randomBytes(8).toString('hex');
  let docs = null;
  for (let attempt = 0; attempt < 4 && !docs; attempt++) {
    const cur = await limitDocs(v.deviceHash, ip);
    const plan = SL.planLimit(cur.dev.doc, cur.ipd.doc);
    if (!plan.allowed) return reply(res, plan.status, { error: plan.error });
    const okCommit = await fsCommitLimit(
      cur.devPath, SL.reserveDoc(cur.dev.doc, reservation, v.model), cur.dev.updateTime,
      cur.ipPath, SL.reserveDoc(cur.ipd.doc, reservation), cur.ipd.updateTime);
    if (okCommit) docs = cur;
  }
  if (!docs) return reply(res, 409, { error: 'Try again' });

  const settle = async (uid) => {
    for (let attempt = 0; attempt < 4; attempt++) {
      const cur = await limitDocs(v.deviceHash, ip);
      const done = await fsCommitLimit(
        cur.devPath, SL.confirmDoc(cur.dev.doc, reservation, uid), cur.dev.updateTime,
        cur.ipPath, SL.confirmDoc(cur.ipd.doc, reservation, uid), cur.ipd.updateTime);
      if (done) return;
    }
  };

  try {
    const otp = await verifyOtpWithServer(v.email, v.code);
    if (!otp.ok) {
      await settle(null);
      return reply(res, 400, { error: otp.error });
    }
    const created = await authCreateUser(v.email, v.password, v.name);
    if (created.error) {
      await settle(null);
      return reply(res, created.status || 400, { error: created.error });
    }
    const uid = created.uid;
    const code6 = String(Math.floor(100000 + Math.random() * 900000));
    await fsWrite('PATCH', 'users/' + uid, {
      name: v.name, dpUrl: '', about: '', online: true,
      code: 'PX' + code6, userId: v.userId, contacts: [], email: v.email,
    });
    await fsWrite('PATCH', 'userids/' + v.userId, {
      uid, name: v.name, dpUrl: '',
      loginEmail: Buffer.from(v.email, 'utf8').toString('base64'),
    });
    await settle(uid);
    return reply(res, 200, { ok: true, uid, customToken: customToken(uid) });
  } catch (e) {
    await settle(null).catch(() => {});
    throw e;
  }
}

const server = http.createServer(async (req, res) => {
  try {
    if (req.method === 'GET' && (req.url === '/' || req.url === '/health')) {
      // Booleans only - a health check must never describe a secret.
      return reply(res, 200, { ok: true, configured: !!SA, calls: !!(SA && LK_KEY && LK_SECRET), bots: !!SA, signup: !!SA });
    }
    if (req.method === 'POST' && req.url === '/signup/check') return await signupCheck(req, res);
    if (req.method === 'POST' && req.url === '/signup') return await signup(req, res);
    if (req.method === 'POST' && req.url === '/call-token') return await callToken(req, res);
    if (req.method === 'POST' && req.url === '/call-notify') return await callNotify(req, res);
    if (req.method === 'POST' && req.url === '/bot') return await bot(req, res);
    if (req.method === 'POST' && req.url === '/account/delete-bot-data') return await deleteBotData(req, res);
    if (req.method === 'POST' && req.url === '/notify-secret') return await secretNotify(req, res);
    if (req.method !== 'POST' || req.url !== '/notify') return reply(res, 404, { error: 'not found' });
    if (!SA) return reply(res, 503, { error: 'server not configured' });

    const body = await readJson(req, res);
    if (body === null) return undefined;
    const v = validateRequest(body);
    if (v.error) return reply(res, 400, v);

    const uid = await bearerUid(req, res);
    if (!uid) return undefined;
    if (!allow(uid)) return reply(res, 429, { error: 'slow down' });

    const [chat, message] = await Promise.all([
      fsGet(v.coll + '/' + v.chatId),
      fsGet(v.coll + '/' + v.chatId + '/messages/' + v.mid),
    ]);
    const plan = planNotify(uid, chat, message);
    if (plan.error) return reply(res, plan.status || 400, { error: plan.error });

    let sent = 0;
    await Promise.all(plan.recipients.map(async (other) => {
      const user = await fsGet('users/' + other);
      const token = user && typeof user.fcmToken === 'string' ? user.fcmToken : null;
      if (token && await fcmSendBody(fcmMessage(token, v.coll, v.chatId, v.mid, plan.silent, other))) sent++;
    }));
    return reply(res, 200, { ok: true, sent });
  } catch (e) {
    console.error('request failed:', req.url, e.message);
    return reply(res, 500, { error: 'server error' });
  }
});

if (require.main === module) {
  server.listen(PORT, () => console.log('pawx push on ' + PORT + (SA ? '' : ' (NOT CONFIGURED)')));
}
module.exports = { server };
