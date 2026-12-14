'use strict';
/**
 * Phase 9 part A: POST /account/delete-bot-data - the ONE server-only
 * step of account delete.
 *
 * Why this endpoint exists and why it does so little: botData/{uid}
 * (bot notes and reminders, plaintext because the server must read
 * them back - bots.js) is deny-all to every client, so the phone
 * deleting its own account cannot reach it. Everything else in the
 * delete pass runs on the phone under the person's own session
 * (AccountDeleteEngine.java), on purpose: this service holds no
 * Auth-admin scope, sleeps on the free tier, and can never touch a
 * phone's keys. There is deliberately NO "delete this account"
 * endpoint here - a master-key road that erases a person on one
 * request is a bigger risk than the problem it solves, and a
 * scheduled/grace or inactivity deletion built on a sleeping server
 * would be a date nobody controls (auto-delete.js keeps its planner
 * and its warnings; PHASE9-A-API.md has the decision).
 *
 * Identity is ALWAYS the uid inside the verified ID token (server.js
 * bearerUid). The body is ignored whole - there is no field that can
 * name somebody else, and the tests beg with one anyway. Idempotent:
 * no document is success, because the phone's journal resumes this
 * step after a dead network and "already gone" must not strand a
 * deletion. A Firestore failure is a 502 the phone shows in words and
 * stops on, before any group is left - never a quiet ok.
 *
 * Mount (integration, server.js - exact lines in PHASE9-A-API.md):
 * rate-limited like /bot, SA required, io.wipe = fsWrite DELETE
 * botData/{uid} (fsWrite already treats 404 as gone).
 */

const UID_RE = /^[A-Za-z0-9_-]{6,128}$/;

/** uid (verified, server.js) + io {wipe(uid)} -> {status, json}. */
async function handleDeleteBotData(uid, body, io) {
  if (!uid || typeof uid !== 'string' || !UID_RE.test(uid)) {
    return { status: 401, json: { error: 'bad token' } };
  }
  // body is not read. Not "validated" - not read. A request that
  // carries a victim's uid, a path or a collection name changes
  // nothing about which document dies.
  try {
    await io.wipe(uid);
  } catch (e) {
    return { status: 502, json: { error: 'bot data not deleted' } };
  }
  return { status: 200, json: { ok: true } };
}

module.exports = { handleDeleteBotData, UID_RE };
