'use strict';
/**
 * 3-account limit (owner order 2026-12-14: "1 ip pe bss 3 accounts
 * allow kar usse jyada banege bhi nhi try karne ke baad bhi kuch bhi
 * karlo").
 *
 * Why not IP alone: mobile IPs change and are shared (CGNAT puts a
 * whole area behind one address), so an IP-only count both lets one
 * person through after a reconnect and blocks strangers who share
 * the address. The count therefore lives on TWO server documents:
 *
 *   deviceAccounts/{deviceHash}  - SHA-256 of the phone's Android ID
 *                                  (survives uninstall/reinstall for
 *                                  the same signing key + user;
 *                                  changes on factory reset - stated
 *                                  honestly in ACCOUNT-LIMIT.md)
 *   ipAccounts/{ipHash}          - SHA-256 of the source IP + salt,
 *                                  the owner's literal ask
 *
 * Either one at 3 stops a new account. Existing accounts are never
 * touched: login, forgot-password and OTP for old accounts do not
 * pass through here at all.
 *
 * The rok is pakki only because account CREATION moved to this
 * server (POST /signup in server.js): the app no longer calls
 * Firebase createUser itself, and the owner console step "disable
 * client sign-up" closes the direct-API bypass with the public web
 * API key. A count checked only in the app would be decoration -
 * anyone with the APK could skip it.
 *
 * This file is the pure decision logic; server.js owns Firestore,
 * the OTP check, the Auth admin call and the custom token.
 */
const crypto = require('crypto');

const LIMIT = 3;
const MSG_DEVICE = 'Is phone par 3 account ban chuke hai';
const MSG_IP = 'Is network par 3 account ban chuke hai';

function sha256hex(s) {
  return crypto.createHash('sha256').update(String(s), 'utf8').digest('hex');
}

/** The app sends a 64-char hex hash, never the raw Android ID. */
function validDeviceHash(h) {
  return typeof h === 'string' && /^[0-9a-f]{64}$/.test(h);
}

/** IP is hashed with a server salt so the stored doc id is not a
 *  reversible list of user addresses. */
function ipHash(ip, salt) {
  return sha256hex('pawx-ip|' + (salt || '') + '|' + String(ip || '?'));
}

function countOf(doc) {
  if (!doc || typeof doc !== 'object') return 0;
  const uids = Array.isArray(doc.uids) ? doc.uids.filter((u) => typeof u === 'string') : [];
  const pending = Array.isArray(doc.pending) ? doc.pending.filter((u) => typeof u === 'string') : [];
  return uids.length + pending.length;
}

/**
 * May this device+IP create one more account?
 * Returns { allowed, deviceCount, ipCount, error?, status? }.
 * Device is reported first: it is the message the owner asked for
 * and the one a real user can act on.
 */
function planLimit(deviceDoc, ipDoc) {
  const deviceCount = countOf(deviceDoc);
  const ipCount = countOf(ipDoc);
  if (deviceCount >= LIMIT) {
    return { allowed: false, deviceCount, ipCount, error: MSG_DEVICE, status: 403 };
  }
  if (ipCount >= LIMIT) {
    return { allowed: false, deviceCount, ipCount, error: MSG_IP, status: 403 };
  }
  return { allowed: true, deviceCount, ipCount };
}

/** Shape-check a /signup body. Mirrors the app's own validation so a
 *  bent client gets the same refusals the honest one shows. */
function validateSignup(body) {
  if (!body || typeof body !== 'object') return { error: 'bad request' };
  const name = typeof body.name === 'string' ? body.name.trim() : '';
  const email = typeof body.email === 'string' ? body.email.trim().toLowerCase() : '';
  const userId = typeof body.userId === 'string'
    ? body.userId.trim().toLowerCase().replace(/^@/, '') : '';
  const password = typeof body.password === 'string' ? body.password : '';
  const code = typeof body.code === 'string' ? body.code.trim() : '';
  if (!name || name.length > 60) return { error: 'Enter a username' };
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email) || email.length > 254) {
    return { error: 'Enter a valid Gmail' };
  }
  if (!/^[a-z0-9_.]{3,30}$/.test(userId)) return { error: 'Invalid User ID' };
  if (password.length < 6 || password.length > 128) {
    return { error: 'Password must be at least 6 characters' };
  }
  if (!/^[0-9]{6}$/.test(code)) return { error: 'Enter the 6-digit code' };
  if (!validDeviceHash(body.deviceHash)) return { error: 'bad device' };
  const model = typeof body.model === 'string'
    ? body.model.trim().slice(0, 60) : '';
  return { name, email, userId, password, code, deviceHash: body.deviceHash, model };
}

function validateCheck(body) {
  if (!body || !validDeviceHash(body.deviceHash)) return { error: 'bad device' };
  const model = typeof body.model === 'string'
    ? body.model.trim().slice(0, 60) : '';
  return { deviceHash: body.deviceHash, model };
}

/** Doc after reserving a slot: the reservation id sits in `pending`
 *  until the account exists, so two parallel signups on one phone
 *  cannot both slip through as the 3rd. */
function reserveDoc(doc, reservationId, model) {
  const out = Object.assign({}, doc || {});
  out.uids = doc && Array.isArray(doc.uids) ? doc.uids.slice() : [];
  out.pending = doc && Array.isArray(doc.pending) ? doc.pending.slice() : [];
  if (!out.pending.includes(reservationId)) out.pending.push(reservationId);
  if (model) {
    out.model = model;
    const models = Array.isArray(out.models) ? out.models.slice() : [];
    if (!models.includes(model)) models.push(model);
    out.models = models.slice(-5);
  }
  return out;
}

/** Reservation becomes a real uid (account created). */
function confirmDoc(doc, reservationId, uid) {
  const out = Object.assign({}, doc || {});
  out.uids = doc && Array.isArray(doc.uids) ? doc.uids.slice() : [];
  out.pending = (doc && Array.isArray(doc.pending) ? doc.pending : [])
    .filter((p) => p !== reservationId);
  if (uid && !out.uids.includes(uid)) out.uids.push(uid);
  return out;
}

/** Creation failed: give the slot back, nobody loses a count to a
 *  server error. */
function releaseDoc(doc, reservationId) {
  return confirmDoc(doc, reservationId, null);
}

module.exports = {
  LIMIT, MSG_DEVICE, MSG_IP,
  sha256hex, validDeviceHash, ipHash, countOf, planLimit,
  validateSignup, validateCheck, reserveDoc, confirmDoc, releaseDoc,
};
