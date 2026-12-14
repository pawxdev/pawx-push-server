'use strict';
/** Secret push planning (Phase 8). Ids only, generic on the phone:
 *  no name, no words, no cipher. Caller must be a member; with a mid
 *  the message must be the caller's own; without one it is the invite
 *  and only the starter may ring it. Ended/declined chats push nobody. */
const ID = /^[A-Za-z0-9_-]{1,200}$/;
function validateSecretNotify(body) {
  if (!body || typeof body !== 'object') return { error: 'bad body' };
  if (typeof body.chatId !== 'string' || !ID.test(body.chatId)) return { error: 'bad chatId' };
  if (body.mid !== undefined && (typeof body.mid !== 'string' || !ID.test(body.mid)))
    return { error: 'bad mid' };
  return { chatId: body.chatId, mid: body.mid || null };
}
function planSecretNotify(uid, v, chat, message) {
  if (!chat) return { error: 'not found', status: 404 };
  const members = Array.isArray(chat.members) ? chat.members.filter((m) => typeof m === 'string') : [];
  if (members.length !== 2 || !members.includes(uid)) return { error: 'not a member', status: 403 };
  if (chat.state !== 'active' && chat.state !== 'invited') return { error: 'chat over', status: 409 };
  if (v.mid) {
    if (!message || message.sender !== uid) return { error: 'not your message', status: 403 };
  } else if (chat.startedBy !== uid || chat.state !== 'invited') {
    return { error: 'not an invite', status: 403 };
  }
  return { recipient: members.find((m) => m !== uid), invite: !v.mid };
}
function secretFcmMessage(token, chatId, plan) {
  const data = { kind: 'secret', chatId, to: plan.recipient };
  if (plan.invite) data.invite = '1';
  return { message: { token, data, android: { priority: 'HIGH', ttl: '86400s' } } };
}
module.exports = { validateSecretNotify, planSecretNotify, secretFcmMessage };
