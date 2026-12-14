'use strict';
const hinglish = require('./hinglish-time');
/**
 * Pawx official bots (Phase 8-B) - the pure parts plus one async
 * request handler that takes its storage as an argument, so
 * bots-test.js runs the whole thing with fakes. No network here, no
 * secrets here, zero dependencies, same service as push and call
 * tokens (PHASE8-B-API.md has the six-line server.js hook and why
 * this is not a fourth free service that is asleep on its own).
 *
 * THE HONEST LINE, stated in the app on every bot screen: a bot chat
 * is NOT end-to-end encrypted. It cannot be. The bot is a program on
 * this server; to answer "remind me tomorrow" it has to read the
 * words. Telegram's bot chats are the same. What Pawx does about it:
 *
 *   - Only OFFICIAL bots exist. The registry below is hardcoded; there
 *     is no token, no webhook, no polling API and no way for anybody
 *     else's code to receive a Pawx message. No Mini Apps, no guest
 *     bots, no chat automation (inventory C-17) - a bot can never be
 *     added to a group, never read a DM, and never reply as you.
 *   - A bot sees only what a person types INTO that bot's own chat.
 *     This file never reads chats/, groups/ or users/; its whole
 *     storage is botData/{uid}, one document per person, and only the
 *     notes and reminders bots touch even that. Help, Translate and
 *     Tools keep nothing at all - the words pass through memory and
 *     are gone when the reply is sent.
 *   - Notes and reminder words ARE stored in the clear in
 *     botData/{uid}, because the server must read them back to list
 *     them. The screen says so before the first message, /wipe deletes
 *     the document, and the Firestore rules step in PHASE8-B-API.md
 *     denies every client read and write on botData (only this
 *     service account reaches it).
 *   - Translation itself never happens here. The Translate bot works
 *     out the target language and hands the sentence back to the
 *     phone, where ML Kit does it on the device (Phase 7). No third
 *     party sees the words; this server did, because the person typed
 *     them into a bot, and the bot's own /start says that the
 *     Translate button inside a real chat keeps words on the phone.
 *   - A reminder's alarm is the PHONE's (the Phase 7 Reminders alarm,
 *     encrypted at rest). This free server sleeps and has no cron, so
 *     it could never promise to wake at 9 AM; it parses the sentence,
 *     remembers the list, and the phone rings. Phone off at the time
 *     means the reminder shows when it next starts, same as every
 *     Pawx reminder.
 *
 * Protocol (POST /bot, Firebase ID token like every other route):
 *   in   { bot, text?, cb?, tz? }   tz = minutes east of UTC (IST 330)
 *   out  { ok:true, messages:[{ text, buttons?:[[{label,cb}]],
 *                               action?:{...} }] }
 * Buttons are rows of inline buttons; a tap sends the cb back. An
 * action is a job for the phone (set this alarm, translate this),
 * never a command the server can use to reach into a chat: the client
 * accepts exactly four action kinds and ignores the rest.
 *
 * Quota, before anybody asks: Help/Translate/Tools = 0 Firestore
 * operations. Notes/Reminders = 1 read, plus 1 write only when
 * something changed. Rate limits are in the hook (30/min and 500/day
 * per person, a global circuit breaker, IP before auth) - a bot loop
 * is a quota fire with a friendly face.
 */

const LIMITS = {
  // [count, windowMs] for lib.makeRateLimit, used by the server hook.
  burst: [30, 60 * 1000],
  day: [500, 24 * 3600 * 1000],
  global: [5000, 24 * 3600 * 1000],
  text: 2000,          // one bot message, characters
  note: 1000,
  notes: 100,
  reminders: 50,       // still in the future
  task: 200,           // reminder words
  translate: 400,      // so a re-translate button fits the 4 KB body
};

const BOTS = [
  {
    id: 'pawx_help', name: 'Pawx Help', userId: 'pawx_help_bot',
    about: 'Answers about Pawx Chat itself - privacy, backup, calls, storage.',
    commands: [['start', 'Start'], ['privacy', 'What is encrypted'],
      ['backup', 'Backup and a new phone'], ['bots', 'About bots'],
      ['limits', 'What Pawx cannot do']],
  },
  {
    id: 'pawx_remind', name: 'Reminders', userId: 'pawx_remind_bot',
    about: 'Type it like you would say it. Your phone rings at the time.',
    commands: [['start', 'Start'], ['list', 'Your reminders'],
      ['wipe', 'Delete my bot data']],
  },
  {
    id: 'pawx_notes', name: 'Notes', userId: 'pawx_notes_bot',
    about: 'Quick notes you can search. Kept on the Pawx server, not encrypted.',
    commands: [['start', 'Start'], ['list', 'Your notes'],
      ['search', 'Find a note'], ['wipe', 'Delete my bot data']],
  },
  {
    id: 'pawx_translate', name: 'Translate', userId: 'pawx_translate_bot',
    about: 'Hindi, English, Marathi and more. Translated on your phone.',
    commands: [['start', 'Start'], ['languages', 'Languages']],
  },
  {
    id: 'pawx_tools', name: 'Tools', userId: 'pawx_tools_bot',
    about: 'Calculator, units, EMI and days left. Nothing is stored.',
    commands: [['start', 'Start'], ['examples', 'What you can ask']],
  },
];

function botById(id) {
  return BOTS.find((b) => b.id === id) || null;
}

/** The line every bot screen carries. One wording, client mirrors it. */
const NOT_E2E = 'Bot chats are not end-to-end encrypted. '
  + 'The Pawx server reads what you type here so the bot can answer. '
  + 'Your chats with people stay encrypted, and no bot can see them.';

function validateBotRequest(body) {
  if (!body || typeof body !== 'object') return { error: 'bad body' };
  const bot = botById(body.bot);
  if (!bot) return { error: 'unknown bot' };
  const text = typeof body.text === 'string' ? body.text.trim() : '';
  const cb = typeof body.cb === 'string' ? body.cb : '';
  if (!text && !cb) return { error: 'empty' };
  if (text && cb) return { error: 'text or button, not both' };
  if (text.length > LIMITS.text) return { error: 'too long' };
  // A button is something this server sent. Short, printable, no
  // control characters - the per-bot handlers still check the shape,
  // this just keeps junk out of them.
  if (cb.length > 3000 || /[\u0000-\u001f\u007f]/.test(cb)) return { error: 'bad button' };
  let tz = Number(body.tz);
  if (!Number.isFinite(tz)) tz = 330;             // IST, where Pawx lives
  tz = Math.max(-720, Math.min(840, Math.round(tz)));
  return { bot: bot.id, text, cb, tz };
}

// ------------------------------------------------------------ small helpers

function msg(text, buttons, action) {
  const m = { text };
  if (buttons && buttons.length) m.buttons = buttons;
  if (action) m.action = action;
  return m;
}
function btn(label, cb) { return { label, cb }; }

/** /start, /list extra words, plain text -> {cmd|null, rest}. A slash
 *  word with @bot on it (Telegram habit) still counts. */
function commandOf(text) {
  const m = /^\/([a-z][a-z0-9_]{0,24})(?:@[A-Za-z0-9_]+)?(?:\s+([\s\S]*))?$/.exec(text.trim());
  if (!m) return { cmd: null, rest: text.trim() };
  return { cmd: m[1].toLowerCase(), rest: (m[2] || '').trim() };
}

let idCounter = 0;
function newId(now) {
  idCounter = (idCounter + 1) % 46656;
  return now.toString(36) + idCounter.toString(36)
    + Math.floor(Math.random() * 46656).toString(36);
}

// Time in the person's zone without a timezone database: shift the
// epoch by the offset the phone sent and read it with UTC getters.
// DST is the phone's business - it sends today's offset, and a
// reminder months away in a DST country can be an hour out. India
// has no DST; the limit is stated in PHASE8-B-API.md, not hidden.
function localParts(ms, tz) {
  const d = new Date(ms + tz * 60000);
  return {
    y: d.getUTCFullYear(), mo: d.getUTCMonth(), d: d.getUTCDate(),
    h: d.getUTCHours(), mi: d.getUTCMinutes(), dow: d.getUTCDay(),
  };
}
function fromLocal(p, tz) {
  return Date.UTC(p.y, p.mo, p.d, p.h || 0, p.mi || 0, 0, 0) - tz * 60000;
}
const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
const DAYS = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'];

function clockWords(h, mi) {
  const ap = h < 12 ? 'AM' : 'PM';
  const h12 = h % 12 === 0 ? 12 : h % 12;
  return h12 + ':' + String(mi).padStart(2, '0') + ' ' + ap;
}
function whenWords(ms, now, tz) {
  const p = localParts(ms, tz);
  const n = localParts(now, tz);
  const dayMs = 86400000;
  const startOf = (q) => Date.UTC(q.y, q.mo, q.d);
  const diff = Math.round((startOf(p) - startOf(n)) / dayMs);
  const clock = clockWords(p.h, p.mi);
  if (diff === 0) return 'today at ' + clock;
  if (diff === 1) return 'tomorrow at ' + clock;
  if (diff > 1 && diff < 7) return DAYS[p.dow] + ' at ' + clock;
  return p.d + ' ' + MONTHS[p.mo] + (p.y !== n.y ? ' ' + p.y : '') + ' at ' + clock;
}

// ------------------------------------------------------------ reminders

/**
 * "remind me to call Aman tomorrow at 9", "in 2 hours pay the bill",
 * "tonight 8:30 revise", "on 23 Dec at 10 AM form reaches Delhi",
 * "next week check the result", "at 7:30 pm gym".
 *
 * A small honest parser, not a language model: the phrases below are
 * the whole of it, and when it cannot find a time it says so with
 * examples instead of guessing a time somebody would trust. A time
 * already past today means tomorrow (nobody sets a reminder for
 * yesterday); a date already past this year means next year only
 * when no year was typed.
 */
function parseReminder(raw, now, tz) {
  const h9 = hinglish.parse(raw, now, tz);
  if (h9 && h9.at) return { at: h9.at, text: h9.text, repeat: ['daily','weekdays','weekly','monthly'].includes(h9.repeat) ? h9.repeat : null,
    note: h9.note || null, confirm: h9.confirm };
  if (h9 && h9.error) return { error: h9.error }; // refusal never falls through
  let s = ' ' + String(raw || '').trim() + ' ';
  const low = () => s.toLowerCase();
  let at = 0;
  let dayShift = null;      // days from today, when a day word was used
  let date = null;          // {y,mo,d}
  let clock = null;         // {h,mi}
  let pmHint = false;       // tonight/evening/night: "8:30" means 20:30
  let matched = false;

  const eat = (re) => {
    const m = re.exec(low());
    if (!m) return null;
    s = s.slice(0, m.index) + ' ' + s.slice(m.index + m[0].length);
    matched = true;
    return m;
  };

  // in 30 minutes / in 2 hours / in 3 days / after 1 hour
  let m = eat(/\b(?:in|after)\s+(\d{1,4})\s*(minutes?|mins?|hours?|hrs?|days?|weeks?)\b/);
  if (m) {
    const n = Number(m[1]);
    const unit = m[2][0] === 'm' ? 60000 : m[2][0] === 'h' ? 3600000
      : m[2][0] === 'd' ? 86400000 : 7 * 86400000;
    if (n <= 0) return { error: 'That time is already here. Try "in 30 minutes".' };
    at = now + n * unit;
  }

  if (!at) {
    // on 23 Dec / 23 December 2026 / Dec 23
    const monthRe = '(jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|jun(?:e)?|jul(?:y)?|aug(?:ust)?|sep(?:t(?:ember)?)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)';
    const monthOf = (w) => ['jan', 'feb', 'mar', 'apr', 'may', 'jun', 'jul', 'aug', 'sep', 'oct', 'nov', 'dec']
      .indexOf(w.slice(0, 3));
    m = eat(new RegExp('\\b(?:on\\s+)?(\\d{1,2})(?:st|nd|rd|th)?\\s+' + monthRe + '(?:\\s+(\\d{4}))?\\b'));
    if (m) date = { d: Number(m[1]), mo: monthOf(m[2]), y: m[3] ? Number(m[3]) : null };
    if (!date) {
      m = eat(new RegExp('\\b(?:on\\s+)?' + monthRe + '\\s+(\\d{1,2})(?:st|nd|rd|th)?(?:\\s+(\\d{4}))?\\b'));
      if (m) date = { d: Number(m[2]), mo: monthOf(m[1]), y: m[3] ? Number(m[3]) : null };
    }
    if (date && (date.d < 1 || date.d > 31)) return { error: 'That date does not exist.' };

    if (!date) {
      if (eat(/\bday after tomorrow\b/)) dayShift = 2;
      else if (eat(/\btomorrow\b/)) dayShift = 1;
      else if (eat(/\btonight\b/)) { dayShift = 0; clock = { h: 20, mi: 0 }; pmHint = true; }
      else if (eat(/\btoday\b/)) dayShift = 0;
      else if (eat(/\bnext week\b/)) dayShift = 7;
      else {
        m = eat(/\b(?:on\s+)?(sunday|monday|tuesday|wednesday|thursday|friday|saturday)\b/);
        if (m) {
          const want = DAYS.findIndex((d) => d.toLowerCase() === m[1]);
          const today = localParts(now, tz).dow;
          dayShift = (want - today + 7) % 7 || 7;   // "Monday" on Monday = next Monday
        }
      }
      if (eat(/\bmorning\b/) && !clock) clock = { h: 9, mi: 0 };
      else if (eat(/\bafternoon\b/) && !clock) clock = { h: 15, mi: 0 };
      else if (eat(/\bevening\b/) && !clock) { clock = { h: 18, mi: 0 }; pmHint = true; }
      else if (eat(/\bnight\b/) && !clock) { clock = { h: 21, mi: 0 }; pmHint = true; }
    }

    // at 9 / 9:30 am / 21:15 / 7 pm - an explicit clock beats a word
    m = eat(/\b(?:at\s+)?(\d{1,2})(?::(\d{2}))?\s*(am|pm)\b/);
    if (!m) m = eat(/\bat\s+(\d{1,2})(?::(\d{2}))?\b/);
    if (!m) m = eat(/\b(\d{1,2}):(\d{2})\b/);
    if (m) {
      let h = Number(m[1]);
      const mi = m[2] ? Number(m[2]) : 0;
      const ap = m[3];
      if (mi > 59 || h > 23 || (ap && (h < 1 || h > 12))) return { error: 'That time does not exist.' };
      if (ap === 'pm' && h < 12) h += 12;
      if (!ap && pmHint && h < 12) h += 12;
      if (ap === 'am' && h === 12) h = 0;
      clock = { h, mi };
    }

    if (!matched) return { error: null };       // no time found at all
    const n = localParts(now, tz);
    if (date) {
      const c = clock || { h: 9, mi: 0 };
      const typedYear = date.y !== null;
      let y = typedYear ? date.y : n.y;
      at = fromLocal({ y, mo: date.mo, d: date.d, h: c.h, mi: c.mi }, tz);
      // 31 Feb rolls into March in Date.UTC; refuse it instead.
      const back = localParts(at, tz);
      if (back.d !== date.d || back.mo !== date.mo) return { error: 'That date does not exist.' };
      if (at <= now && !typedYear) {
        y += 1;
        at = fromLocal({ y, mo: date.mo, d: date.d, h: c.h, mi: c.mi }, tz);
      }
      if (at <= now) return { error: 'That date has already gone.' };
    } else {
      const c = clock || { h: 9, mi: 0 };
      const shift = dayShift === null ? 0 : dayShift;
      at = fromLocal({ y: n.y, mo: n.mo, d: n.d + shift, h: c.h, mi: c.mi }, tz);
      // "at 7 pm" typed at 8 pm, "tonight" typed at 10 pm: tomorrow,
      // never an alarm in the past. A named future day stays put.
      if (at <= now && shift === 0) at += 86400000;
      if (at <= now) return { error: 'That time has already gone.' };
    }
  }

  if (at - now > 3 * 365 * 86400000) return { error: 'That is more than 3 years away.' };
  const text = s
    .replace(/\b(remind me|remind|please|reminder)\b/gi, ' ')
    .replace(/^\s*(to|that|about|for)\b/i, ' ')
    .replace(/\s+(at|on|in)\s*$/i, ' ')
    .replace(/\s+/g, ' ').trim()
    .replace(/^(to|that|about)\s+/i, '');
  return { at, text: (text || 'Reminder').slice(0, LIMITS.task) };
}

// ------------------------------------------------------------ tools

/** A calculator that is a parser, never eval: numbers, + - * / % ^,
 *  brackets, sqrt(), and "15% of 2000". Anything else is refused in
 *  words. Division by zero is a sentence, not Infinity. */
function calc(raw) {
  let s = String(raw || '').trim().toLowerCase()
    .replace(/,/g, '').replace(/×/g, '*').replace(/÷/g, '/')
    .replace(/\bx\b/g, '*');
  const pct = /^([\d.]+)\s*%\s*of\s+([\d.]+)$/.exec(s);
  if (pct) return finish(Number(pct[1]) / 100 * Number(pct[2]));
  // "2000 - 10%" means 1800 to a shopkeeper and 1999.9 to a parser.
  // Refusing beats answering the wrong one confidently; "10% of 2000"
  // above is the unambiguous shape.
  if (s.includes('%')) return null;
  if (!/^[\d.+\-*/^()\s sqrt]+$/.test(s) || s.length > 200) return null;
  let i = 0;
  const peek = () => s[i];
  const skip = () => { while (s[i] === ' ') i++; };
  function expr() {
    let v = term();
    for (;;) {
      skip();
      if (peek() === '+') { i++; v += term(); }
      else if (peek() === '-') { i++; v -= term(); }
      else return v;
    }
  }
  function term() {
    let v = power();
    for (;;) {
      skip();
      if (peek() === '*') { i++; v *= power(); }
      else if (peek() === '/') {
        i++;
        const d = power();
        if (d === 0) throw new Error('zero');
        v /= d;
      } else return v;
    }
  }
  function power() {
    const base = unary();
    skip();
    if (peek() === '^') { i++; return Math.pow(base, power()); }
    return base;
  }
  function unary() {
    skip();
    if (peek() === '-') { i++; return -unary(); }
    if (peek() === '+') { i++; return unary(); }
    return atom();
  }
  function atom() {
    skip();
    if (s.startsWith('sqrt', i)) {
      i += 4;
      const v = atom();
      if (v < 0) throw new Error('sqrt');
      return Math.sqrt(v);
    }
    if (peek() === '(') {
      i++;
      const v = expr();
      skip();
      if (peek() !== ')') throw new Error('bracket');
      i++;
      return v;
    }
    const m = /^\d+(?:\.\d+)?|^\.\d+/.exec(s.slice(i));
    if (!m) throw new Error('number');
    i += m[0].length;
    return Number(m[0]);
  }
  function finish(v) {
    if (!Number.isFinite(v)) return null;
    return Math.abs(v) >= 1e15 || (v !== 0 && Math.abs(v) < 1e-9)
      ? v.toExponential(6).replace(/\.?0+e/, 'e')
      : String(Math.round(v * 1e10) / 1e10);
  }
  try {
    const v = expr();
    skip();
    if (i < s.length) return null;
    return finish(v);
  } catch (e) {
    return e.message === 'zero' ? 'Division by zero has no answer' : null;
  }
}

const UNITS = {
  // to the family base: metres, grams, litres, bytes, square metres
  mm: ['m', 0.001], cm: ['m', 0.01], m: ['m', 1], metre: ['m', 1], metres: ['m', 1],
  meter: ['m', 1], meters: ['m', 1], km: ['m', 1000], inch: ['m', 0.0254],
  inches: ['m', 0.0254], ft: ['m', 0.3048], feet: ['m', 0.3048], foot: ['m', 0.3048],
  mile: ['m', 1609.344], miles: ['m', 1609.344], mi: ['m', 1609.344],
  g: ['g', 1], gram: ['g', 1], grams: ['g', 1], kg: ['g', 1000],
  quintal: ['g', 100000], tonne: ['g', 1000000], ton: ['g', 1000000],
  lb: ['g', 453.59237], lbs: ['g', 453.59237], pound: ['g', 453.59237], pounds: ['g', 453.59237],
  ml: ['l', 0.001], l: ['l', 1], litre: ['l', 1], litres: ['l', 1], liter: ['l', 1], liters: ['l', 1],
  kb: ['b', 1024], mb: ['b', 1024 ** 2], gb: ['b', 1024 ** 3], tb: ['b', 1024 ** 4],
  sqft: ['a', 0.09290304], sqm: ['a', 1], acre: ['a', 4046.8564224], acres: ['a', 4046.8564224],
  hectare: ['a', 10000], hectares: ['a', 10000], guntha: ['a', 101.17141056],
};

function convert(raw) {
  const s = String(raw || '').trim().toLowerCase().replace(/,/g, '');
  const temp = /^(-?[\d.]+)\s*(?:°\s*)?([cf])\b(?:\s+(?:to|in)\s+(?:°\s*)?([cf]))?$/.exec(s);
  if (temp) {
    const v = Number(temp[1]);
    const from = temp[2];
    const to = temp[3] || (from === 'c' ? 'f' : 'c');
    if (from === to) return v + '°' + from.toUpperCase();
    const out = from === 'c' ? v * 9 / 5 + 32 : (v - 32) * 5 / 9;
    return v + '°' + from.toUpperCase() + ' = ' + trimNum(out) + '°' + to.toUpperCase();
  }
  const m = /^(-?[\d.]+)\s*([a-z]+)\s+(?:to|in|=)\s*([a-z]+)$/.exec(s);
  if (!m) return null;
  const a = UNITS[m[2]];
  const b = UNITS[m[3]];
  if (!a || !b) return null;
  if (a[0] !== b[0]) return 'Those measure different things - ' + m[2] + ' cannot become ' + m[3] + '.';
  return m[1] + ' ' + m[2] + ' = ' + trimNum(Number(m[1]) * a[1] / b[1]) + ' ' + m[3];
}
function trimNum(v) {
  if (!Number.isFinite(v)) return String(v);
  const r = Math.abs(v) >= 100 ? Math.round(v * 100) / 100 : Math.round(v * 10000) / 10000;
  return String(r);
}

/** "emi 500000 9% 5 years" / "emi 2 lakh 10.5 36 months". The plain
 *  reducing-balance formula, with the total interest said out loud -
 *  the number a loan pitch leaves out. */
function emi(raw) {
  const s = String(raw || '').trim().toLowerCase().replace(/,/g, '');
  const m = /^emi\s+([\d.]+)\s*(lakh|lac|crore|cr|k|thousand)?\s+([\d.]+)\s*%?\s+(\d+)\s*(years?|yrs?|months?|mo)$/.exec(s);
  if (!m) return null;
  const scale = { lakh: 100000, lac: 100000, crore: 10000000, cr: 10000000, k: 1000, thousand: 1000 };
  const principal = Number(m[1]) * (scale[m[2]] || 1);
  const yearly = Number(m[3]);
  const months = /^m/.test(m[5]) ? Number(m[4]) : Number(m[4]) * 12;
  if (!(principal > 0) || yearly < 0 || yearly > 60 || months < 1 || months > 600) {
    return 'Check those numbers - amount, yearly interest under 60%, up to 50 years.';
  }
  const r = yearly / 1200;
  const pay = r === 0 ? principal / months
    : principal * r * Math.pow(1 + r, months) / (Math.pow(1 + r, months) - 1);
  const total = pay * months;
  const rupees = (v) => '₹' + Math.round(v).toLocaleString('en-IN');
  return 'EMI ' + rupees(pay) + ' a month for ' + months + ' months.\n'
    + 'You repay ' + rupees(total) + ' in all - ' + rupees(total - principal)
    + ' of it is interest.\n'
    + 'Reducing balance, no fees or insurance. A bank\'s own figure can differ a little.';
}

/** "days to 23 Dec" / "how many days to 2026-12-23". */
function daysTo(raw, now, tz) {
  const s = String(raw || '').trim().toLowerCase();
  const m = /^(?:how many\s+)?days?\s+(?:to|till|until|left(?:\s+to)?)\s+(.+)$/.exec(s);
  if (!m) return null;
  const iso = /^(\d{4})-(\d{2})-(\d{2})$/.exec(m[1].trim());
  let at;
  if (iso) at = fromLocal({ y: Number(iso[1]), mo: Number(iso[2]) - 1, d: Number(iso[3]), h: 9, mi: 0 }, tz);
  else {
    const p = parseReminder('on ' + m[1].trim(), now, tz);
    if (!p.at) return 'Give me a date, like "days to 23 Dec".';
    at = p.at;
  }
  const n = localParts(now, tz);
  const t = localParts(at, tz);
  const diff = Math.round((Date.UTC(t.y, t.mo, t.d) - Date.UTC(n.y, n.mo, n.d)) / 86400000);
  if (diff < 0) return 'That date has already gone.';
  if (diff === 0) return 'That is today.';
  return diff + (diff === 1 ? ' day' : ' days') + ' to ' + t.d + ' ' + MONTHS[t.mo] + ' ' + t.y + '.';
}

// ------------------------------------------------------------ translate

// The languages ML Kit actually carries that Pawx people ask for.
// The phone is the authority (TranslateLogic); an unknown code here
// is refused before it can become a confusing phone error.
const LANGS = {
  hi: 'Hindi', en: 'English', mr: 'Marathi', gu: 'Gujarati', kn: 'Kannada',
  ta: 'Tamil', te: 'Telugu', bn: 'Bengali', ur: 'Urdu', ar: 'Arabic',
  es: 'Spanish', fr: 'French', de: 'German', ja: 'Japanese', ko: 'Korean',
  ru: 'Russian', zh: 'Chinese', pt: 'Portuguese', it: 'Italian',
};
const LANG_WORDS = {};
for (const [code, name] of Object.entries(LANGS)) LANG_WORDS[name.toLowerCase()] = code;

/** "/hi good morning", "to marathi: thank you", "mr: hello", or plain
 *  words (Devanagari becomes English, anything else becomes Hindi -
 *  the two directions people here actually need). */
function translateAsk(raw) {
  let s = String(raw || '').trim();
  let target = null;
  // A bare two letters need a slash or a colon: "it is raining" is a
  // sentence, not an order to translate "is raining" into Italian.
  let m = /^(?:\/([a-z]{2})\s+|([a-z]{2})\s*:\s*)([\s\S]+)$/.exec(s);
  if (m) m = [m[0], m[1] || m[2], m[3]];
  if (m && LANGS[m[1]]) { target = m[1]; s = m[2].trim(); }
  if (!target) {
    m = /^(?:to|in)\s+([a-z]+)\s*[:\-]?\s+([\s\S]+)$/i.exec(s);
    if (m && LANG_WORDS[m[1].toLowerCase()]) { target = LANG_WORDS[m[1].toLowerCase()]; s = m[2].trim(); }
  }
  if (!s) return null;
  if (!target) target = /[\u0900-\u097f]/.test(s) ? 'en' : 'hi';
  return { target, text: s };
}

function translateMessage(ask) {
  if (ask.text.length > LIMITS.translate) {
    return msg('That is long for this bot - keep it under ' + LIMITS.translate
      + ' characters, or use Translate inside a chat.');
  }
  const packed = Buffer.from(ask.text, 'utf8').toString('base64');
  const others = ['hi', 'en', 'mr'].filter((c) => c !== ask.target);
  return msg('To ' + LANGS[ask.target] + ' - translated on your phone:',
    [others.map((c) => btn(LANGS[c], 'tr:' + c + ':' + packed))],
    { kind: 'translate', target: ask.target, text: ask.text });
}

// ------------------------------------------------------------ help

// Answers are the app's real behaviour, kept short. Nothing here
// mentions anything hidden, promises a lifetime, or sells a limit as
// a feature. If the app changes, this table changes with it.
const HELP = {
  privacy: 'Chats with people are end-to-end encrypted: the server holds '
    + 'ciphertext and has no key, so it cannot read your messages, photos or '
    + 'voice notes. Screenshots are always blocked in Pawx - there is no '
    + 'setting, for anybody.\n\nTwo honest exceptions: bot chats (the bot must '
    + 'read what you type to it) and things you publish on purpose, like a '
    + 'business catalog or a channel post. Each of those screens says so.',
  backup: 'Settings → Chats → Chat backup keeps an encrypted backup in your '
    + 'own Google Drive, locked with a password only you know. On a new phone, '
    + 'sign in and restore with that password - chats and keys come back.\n\n'
    + 'Without a backup, a lost phone means old chats cannot be opened. '
    + 'Nobody at Pawx can reset that password or read the backup.',
  calls: 'Voice and video calls work one-to-one and in groups, with call '
    + 'links you can share. If a call takes a while to connect after a quiet '
    + 'spell, that is the free server waking up - the call itself is direct '
    + 'and encrypted between phones.',
  storage: 'Settings → Storage shows what each chat is using and clears the '
    + 'big files first. Media you received stays in the chat on the server as '
    + 'ciphertext, so clearing your phone does not delete the conversation.',
  locked: 'A locked chat needs your PIN or fingerprint, stays out of search, '
    + 'and its notifications show no name and no words. The PIN is never sent '
    + 'anywhere - forget it and that chat stays locked, because there is no '
    + 'copy to recover from.',
  bots: 'Bots here are Pawx\'s own five, and no others can exist: there is no '
    + 'bot token, no Mini Apps and no way to add a bot to a group. A bot sees '
    + 'only what you type into its own chat.\n\n' + NOT_E2E + '\n\nNotes and '
    + 'reminders are kept on the server so the bot can list them; /wipe in '
    + 'either bot deletes them. Help, Translate and Tools store nothing.',
  business: 'Business is free and optional: a catalog, opening hours, labels, '
    + 'quick replies and an away message. Orders arrive as ordinary encrypted '
    + 'chat messages.\n\nPawx never touches money. You can show your own UPI '
    + 'QR or link, and the payment happens in the customer\'s UPI app - Pawx '
    + 'has no wallet, no balance and no way to see whether anyone paid.',
  limits: 'What Pawx cannot do, plainly:\n'
    + '• Real payments - that needs a bank licence. A UPI QR you show yourself is as far as it goes.\n'
    + '• Phone-number signup - every SMS costs money, so Pawx uses email and a user ID.\n'
    + '• Millions of users on free servers - Pawx is built for you and your people.\n'
    + '• Instant notifications after a long quiet spell - the free server sleeps and can take about a minute to wake.\n'
    + '• Recovering a forgotten backup password or chat PIN - there is no copy anywhere.',
  report: 'Open the person\'s profile → Report, or Block to stop them '
    + 'reaching you at all. A report sends the reason you pick, never your '
    + 'encrypted messages - the server could not read them anyway.',
};

function helpMenu() {
  return [
    [btn('Privacy', 'help:privacy'), btn('Backup', 'help:backup')],
    [btn('Calls', 'help:calls'), btn('Storage', 'help:storage')],
    [btn('Locked chats', 'help:locked'), btn('Bots', 'help:bots')],
    [btn('Business', 'help:business'), btn('Limits', 'help:limits')],
    [btn('Report someone', 'help:report')],
  ];
}

// ------------------------------------------------------------ the five bots

function emptyState() { return { notes: [], reminders: [] }; }
function cleanState(raw) {
  const st = emptyState();
  if (!raw || typeof raw !== 'object') return st;
  if (Array.isArray(raw.notes)) {
    st.notes = raw.notes.filter((n) => n && typeof n.id === 'string' && typeof n.text === 'string')
      .slice(0, LIMITS.notes)
      .map((n) => ({ id: n.id, text: n.text.slice(0, LIMITS.note), at: Number(n.at) || 0, pinned: !!n.pinned }));
  }
  if (Array.isArray(raw.reminders)) {
    st.reminders = raw.reminders
      .filter((r) => r && typeof r.id === 'string' && typeof r.text === 'string' && Number(r.at) > 0)
      .slice(0, LIMITS.reminders * 2)
      .map((r) => ({ id: r.id, text: r.text.slice(0, LIMITS.task), at: Number(r.at), created: Number(r.created) || 0, repeat: ['daily','weekdays','weekly','monthly'].includes(r.repeat) ? r.repeat : null }));
  }
  return st;
}

function wipeAsk() {
  return msg('Delete everything the bots keep for you - all notes and the '
    + 'reminder list? Alarms already set on your phone stay until you cancel '
    + 'them there. This cannot be undone.',
    [[btn('Delete my bot data', 'wipe:yes')], [btn('Keep it', 'wipe:no')]]);
}

function runHelp(req) {
  if (req.cb) {
    const m = /^help:([a-z]+)$/.exec(req.cb);
    if (m && HELP[m[1]]) return { messages: [msg(HELP[m[1]], helpMenu())] };
    return { messages: [msg('Pick a topic:', helpMenu())] };
  }
  const { cmd, rest } = commandOf(req.text);
  if (cmd && HELP[cmd]) return { messages: [msg(HELP[cmd], helpMenu())] };
  if (cmd === 'start' || cmd === 'help' || !cmd) {
    // Plain words: match a topic by its own words, never invent one.
    const words = (rest || req.text).toLowerCase();
    if (!cmd && words) {
      const topics = [
        ['backup', /backup|new phone|restore|lost/], ['calls', /call|video|ring/],
        ['storage', /storage|space|full|delete media/], ['locked', /lock|pin|fingerprint/],
        ['bots', /bot/], ['business', /business|catalog|shop|upi|payment|money/],
        ['report', /report|block|spam|scam/], ['privacy', /privacy|encrypt|screenshot|safe|read my/],
        ['limits', /limit|cannot|can'?t|why not/],
      ];
      for (const [key, re] of topics) {
        if (re.test(words)) return { messages: [msg(HELP[key], helpMenu())] };
      }
      return { messages: [msg('I only know Pawx itself, and I would rather say '
        + 'so than guess. Pick a topic:', helpMenu())] };
    }
    return { messages: [msg('Pawx Help. Straight answers about the app, '
      + 'including what it cannot do.\n\n' + NOT_E2E, helpMenu())] };
  }
  return { messages: [msg('Pick a topic:', helpMenu())] };
}

function runRemind(req, st, now) {
  const living = st.reminders.filter((r) => r.at > now || r.repeat).sort((a, b) => a.at - b.at);
  const list = () => living.length === 0
    ? msg('No reminders coming. Try "remind me to call Aman tomorrow at 9".')
    : msg('Your reminders:\n' + living.map((r, i) =>
        (i + 1) + '. ' + r.text + ' - ' + hinglish.confirmLine(r.at, r.repeat, req.tz)).join('\n'),
      living.slice(0, 10).map((r, i) => [btn('Cancel ' + (i + 1), 'rem:del:' + r.id)]));
  if (req.cb) {
    const del = /^rem:del:([A-Za-z0-9]{1,40})$/.exec(req.cb);
    if (del) {
      const gone = st.reminders.find((r) => r.id === del[1]);
      if (!gone) return { messages: [msg('That reminder is already gone.')] };
      st.reminders = st.reminders.filter((r) => r.id !== del[1]);
      return {
        state: st,
        messages: [msg('Cancelled: ' + gone.text, null,
          { kind: 'reminder-cancel', id: gone.id })],
      };
    }
    if (req.cb === 'rem:list') return { messages: [list()] };
    return { messages: [list()] };
  }
  const { cmd, rest } = commandOf(req.text);
  if (cmd === 'start') {
    return { messages: [msg('Type a reminder like you would say it:\n'
      + '• remind me to call Aman tomorrow at 9\n'
      + '• in 2 hours pay the bill\n'
      + '• tonight 8:30 revise the paper\n'
      + '• on 23 Dec at 10 AM form must reach\n• kal subah gym jana hai yaad dilana\n• roz 9 baje dawa\n• 10 minute baad call karna\n\n'
      + 'Your phone sets the alarm, so it rings even while this server '
      + 'sleeps. Phone off at the time means it shows when the phone '
      + 'starts again.\n\n' + NOT_E2E,
      [[btn('My reminders', 'rem:list')]])] };
  }
  if (cmd === 'list') return { messages: [list()] };
  const words = cmd === 'remind' ? rest : req.text;
  const p = parseReminder(words, now, req.tz);
  if (!p.at) {
    return { messages: [msg(p.error || 'I could not find a time in that. Try '
      + '"tomorrow at 9", "in 30 minutes", "tonight", or "on 23 Dec".')] };
  }
  if (living.length >= LIMITS.reminders) {
    return { messages: [msg('You already have ' + LIMITS.reminders
      + ' reminders coming. Cancel one first.', [[btn('My reminders', 'rem:list')]])] };
  }
  const r = { id: newId(now), text: p.text, at: p.at, created: now, repeat: p.repeat || null };
  st.reminders = living.concat([r]);          // the past is not kept
  return {
    state: st,
    messages: [msg('Set for ' + (p.confirm || whenWords(r.at, now, req.tz)) + ':\n' + r.text + (p.note ? '\n' + p.note : ''),
      [[btn('Cancel', 'rem:del:' + r.id)], [btn('My reminders', 'rem:list')]],
      { kind: 'reminder', id: r.id, at: r.at, text: r.text, repeat: r.repeat })],
  };
}

function noteLines(notes, now, tz) {
  return notes.map((n, i) => (i + 1) + '. ' + (n.pinned ? 'Pinned · ' : '')
    + (n.text.length > 160 ? n.text.slice(0, 160) + '…' : n.text)).join('\n');
}

function runNotes(req, st, now) {
  const sorted = () => st.notes.slice().sort((a, b) =>
    (b.pinned - a.pinned) || (b.at - a.at));
  const list = () => {
    const notes = sorted();
    if (!notes.length) return msg('No notes yet. Type one and send it - that is the whole system.');
    return msg('Your notes (' + notes.length + '):\n' + noteLines(notes.slice(0, 20), now, req.tz)
      + (notes.length > 20 ? '\n…and ' + (notes.length - 20) + ' more. /search finds them.' : ''),
      notes.slice(0, 10).map((n, i) => [
        btn((n.pinned ? 'Unpin ' : 'Pin ') + (i + 1), 'note:pin:' + n.id),
        btn('Delete ' + (i + 1), 'note:del:' + n.id),
      ]));
  };
  if (req.cb) {
    const m = /^note:(pin|del):([A-Za-z0-9]{1,40})$/.exec(req.cb);
    if (m) {
      const note = st.notes.find((n) => n.id === m[2]);
      if (!note) return { messages: [msg('That note is already gone.')] };
      if (m[1] === 'del') st.notes = st.notes.filter((n) => n.id !== m[2]);
      else note.pinned = !note.pinned;
      return { state: st, messages: [list()] };
    }
    return { messages: [list()] };
  }
  const { cmd, rest } = commandOf(req.text);
  if (cmd === 'start') {
    return { messages: [msg('Send me a note and I keep it. /list shows them, '
      + '/search bill finds one, pin the ones that matter.\n\n'
      + 'Plainly: these notes sit in the clear on the Pawx server, because '
      + 'the bot has to read them back to you. For anything private, Saved '
      + 'Messages in Pawx is encrypted and only your phone can open it.\n\n'
      + NOT_E2E, [[btn('My notes', 'note:list')]])] };
  }
  if (cmd === 'list') return { messages: [list()] };
  if (cmd === 'search') {
    if (!rest) return { messages: [msg('Search for what? Like /search bill')] };
    const q = rest.toLowerCase();
    const found = sorted().filter((n) => n.text.toLowerCase().includes(q));
    return { messages: [found.length
      ? msg(found.length + (found.length === 1 ? ' note' : ' notes') + ' with "' + rest + '":\n'
          + noteLines(found.slice(0, 20), now, req.tz))
      : msg('No note has "' + rest + '" in it.')] };
  }
  const words = (cmd === 'add' || cmd === 'note') ? rest : req.text;
  if (!words) return { messages: [msg('Type the note itself and send it.')] };
  if (words.length > LIMITS.note) {
    return { messages: [msg('That note is over ' + LIMITS.note
      + ' characters. Saved Messages in Pawx takes long text, encrypted.')] };
  }
  if (st.notes.length >= LIMITS.notes) {
    return { messages: [msg('You have ' + LIMITS.notes + ' notes, the most this '
      + 'bot keeps. Delete a few first.', [[btn('My notes', 'note:list')]])] };
  }
  const note = { id: newId(now), text: words, at: now, pinned: false };
  st.notes.push(note);
  return {
    state: st,
    messages: [msg('Saved. ' + st.notes.length + (st.notes.length === 1 ? ' note' : ' notes') + ' in all.',
      [[btn('Pin it', 'note:pin:' + note.id), btn('Delete', 'note:del:' + note.id)],
       [btn('My notes', 'note:list')]])],
  };
}

function runTranslate(req) {
  if (req.cb) {
    const m = /^tr:([a-z]{2}):([A-Za-z0-9+/=]+)$/.exec(req.cb);
    if (m && LANGS[m[1]]) {
      let text = '';
      try { text = Buffer.from(m[2], 'base64').toString('utf8'); } catch (e) { text = ''; }
      if (text) return { messages: [translateMessage({ target: m[1], text })] };
    }
    return { messages: [msg('Send me a sentence.')] };
  }
  const { cmd } = commandOf(req.text);
  if (cmd === 'start') {
    return { messages: [msg('Send a sentence and I hand it to your phone to '
      + 'translate - Hindi becomes English, anything else becomes Hindi. '
      + 'Name the language to choose: "to marathi: thank you", "/hi good morning".\n\n'
      + 'The translation runs on your phone and no company sees it, but the '
      + 'sentence did pass through this bot. Inside a real chat, the Translate '
      + 'button keeps the words on your phone the whole way.\n\n' + NOT_E2E)] };
  }
  if (cmd === 'languages') {
    return { messages: [msg('Languages this bot can ask your phone for:\n'
      + Object.entries(LANGS).map(([c, n]) => n + ' (/' + c + ')').join(', ')
      + '\n\nEach language is a one-time download on your phone, about 35 MB. '
      + 'Punjabi, Malayalam, Odia and Assamese are not in the on-device engine - '
      + 'that is the engine\'s limit, not a Pawx setting.')] };
  }
  const ask = translateAsk(req.text);
  if (!ask) return { messages: [msg('Send me a sentence.')] };
  return { messages: [translateMessage(ask)] };
}

const TOOL_EXAMPLES = 'What you can ask:\n'
  + '• 1250 * 3 + 499\n• 15% of 2000\n• sqrt(144)\n'
  + '• 5 km to miles · 70 kg to lb · 32 c to f\n'
  + '• 2 acre to sqft · 10 guntha to sqm · 1.5 gb to mb\n'
  + '• emi 5 lakh 9% 5 years\n• days to 23 Dec\n\n'
  + 'Nothing you type here is stored.';

function runTools(req, now) {
  if (req.cb) return { messages: [msg(TOOL_EXAMPLES)] };
  const { cmd } = commandOf(req.text);
  if (cmd === 'start') {
    return { messages: [msg('Calculator, units, EMI and days left.\n\n'
      + TOOL_EXAMPLES + '\n\n' + NOT_E2E)] };
  }
  if (cmd === 'examples' || cmd === 'help') return { messages: [msg(TOOL_EXAMPLES)] };
  const s = req.text.trim();
  const answer = emi(s) || daysTo(s, now, req.tz) || convert(s) || calc(s);
  if (answer === null || answer === undefined) {
    return { messages: [msg('I could not work that out. I do sums, units, EMI '
      + 'and days - no words, no guessing.', [[btn('Examples', 'tools:examples')]])] };
  }
  return { messages: [msg(String(answer))] };
}

/** Which bots touch storage. The other three must never cause a
 *  Firestore operation - bots-test.js counts. */
const STATEFUL = { pawx_remind: true, pawx_notes: true };

/**
 * One bot turn, pure: (request, state-or-null, now) ->
 * { messages, state?, wipe? }. state comes back only when something
 * changed, so reading a list costs no write.
 */
function runBot(req, rawState, now) {
  const at = now || Date.now();
  if (req.cb === 'wipe:yes' && STATEFUL[req.bot]) {
    return { wipe: true, messages: [msg('Done. The bots keep nothing for you now - '
      + 'notes and the reminder list are deleted from the server.')] };
  }
  if (req.cb === 'wipe:no') return { messages: [msg('Kept.')] };
  const { cmd } = req.text ? commandOf(req.text) : { cmd: null };
  if (cmd === 'wipe' && STATEFUL[req.bot]) return { messages: [wipeAsk()] };
  switch (req.bot) {
    case 'pawx_help': return runHelp(req);
    case 'pawx_remind': return runRemind(req, cleanState(rawState), at);
    case 'pawx_notes': return runNotes(req, cleanState(rawState), at);
    case 'pawx_translate': return runTranslate(req);
    case 'pawx_tools': return runTools(req, at);
    default: return { messages: [msg('That bot does not exist.')] };
  }
}

/**
 * The request, with storage handed in: io = { get(uid), set(uid, st),
 * wipe(uid) }. Identity is the uid from the verified ID token and
 * nothing in the body can name somebody else - there is no uid field
 * to forge. A storage failure is a 500 in words, never a bot that
 * says "Saved" over a write that did not land.
 */
async function handleBotRequest(uid, body, io, now) {
  if (!uid) return { status: 401, json: { error: 'no user' } };
  const req = validateBotRequest(body);
  if (req.error) return { status: 400, json: { error: req.error } };
  let state = null;
  if (STATEFUL[req.bot]) state = await io.get(uid);
  const out = runBot(req, state, now);
  if (out.wipe) await io.wipe(uid);
  else if (out.state) await io.set(uid, out.state);
  return { status: 200, json: { ok: true, bot: req.bot, messages: out.messages } };
}

// ------------------------------------------------------------ Firestore REST

/** Plain JS -> Firestore REST value, the write twin of lib.fsValue.
 *  Only the shapes botData holds; undefined and functions are a bug
 *  in the caller and become null rather than a malformed request. */
function fsEncode(v) {
  if (v === null || v === undefined) return { nullValue: null };
  if (typeof v === 'string') return { stringValue: v };
  if (typeof v === 'boolean') return { booleanValue: v };
  if (typeof v === 'number') {
    return Number.isInteger(v) ? { integerValue: String(v) } : { doubleValue: v };
  }
  if (Array.isArray(v)) return { arrayValue: { values: v.map(fsEncode) } };
  const fields = {};
  for (const k of Object.keys(v)) fields[k] = fsEncode(v[k]);
  return { mapValue: { fields } };
}
function fsDocument(obj) {
  const fields = {};
  for (const k of Object.keys(obj || {})) fields[k] = fsEncode(obj[k]);
  return { fields };
}

module.exports = {
  BOTS, LIMITS, NOT_E2E, STATEFUL, LANGS,
  botById, validateBotRequest, commandOf, parseReminder, whenWords,
  calc, convert, emi, daysTo, translateAsk, cleanState, runBot,
  handleBotRequest, fsEncode, fsDocument,
};
