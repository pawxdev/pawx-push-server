'use strict';
/**
 * Hinglish time parser (Phase 9-C) - the server twin of
 * src/com/pawx/chat/HinglishTime.java. One spec, two implementations,
 * ONE set of test vectors (tests/hinglish-vectors.tsv) run against
 * both, so "kal subah 7 baje" means the same thing typed to the
 * Reminders bot and typed inside the app.
 *
 * A small honest parser, not a language model. The phrases in this
 * file are the whole of it. Three rules outrank coverage:
 *  1. Never silently wrong. A default ("kal subah" has no clock), a
 *     heuristic ("kal 5 baje" is taken as evening) or a roll ("15
 *     tarikh" already gone this month) comes back confidence
 *     "assumed" with the assumption in words, and confirmLine always
 *     carries the exact day, date and time for the person to check
 *     BEFORE anything is set.
 *  2. Vague is refused, not guessed. "Thodi der me", "baad me",
 *     "kabhi" get a sentence asking for a real time, because a
 *     reminder set for an invented fifteen minutes is a lie with an
 *     alarm on it.
 *  3. An explicit past is refused. "Aaj subah 7" typed at 3 PM does
 *     not quietly become tomorrow; it says so. Only a time with NO
 *     day word rolls to its next occurrence, and "kal"/"parso" in a
 *     reminder are always the future ones.
 *
 * tz is minutes east of UTC, exactly as bots.js already receives it
 * from the phone (India 330, no DST; the same stated limit applies).
 * The Java twin takes the device TimeZone instead.
 */

// Devanagari digits and the common time words, mapped to the roman
// forms below so one grammar serves both keyboards. Only time words
// are mapped; the task itself stays in whatever script it was typed.
const DEVA = [
  ['परसों', 'parso'], ['परसो', 'parso'], ['कल', 'kal'], ['आज', 'aaj'],
  ['सुबह', 'subah'], ['सवेरे', 'subah'], ['शाम', 'shaam'], ['रात', 'raat'],
  ['दोपहर', 'dopahar'], ['बजे', 'baje'], ['बजकर', 'bajkar'],
  ['घंटे', 'ghante'], ['घंटा', 'ghanta'], ['मिनट', 'minute'],
  ['बाद', 'baad'], ['तारीख', 'tarikh'], ['तारीख़', 'tarikh'],
  ['रोज', 'roz'], ['रोज़', 'roz'], ['हर', 'har'], ['अगले', 'agle'],
  ['हफ्ते', 'hafte'], ['सोमवार', 'somvar'], ['मंगलवार', 'mangalvar'],
  ['बुधवार', 'budhvar'], ['गुरुवार', 'guruvar'], ['शुक्रवार', 'shukravar'],
  ['शनिवार', 'shanivar'], ['रविवार', 'ravivar'], ['साढ़े', 'sade'],
  ['पौने', 'paune'], ['सवा', 'sava'], ['दिन', 'din'], ['महीने', 'mahine'],
];

const WORD_NUM = {
  ek: 1, do: 2, teen: 3, tin: 3, chaar: 4, char: 4, paanch: 5, panch: 5,
  chhe: 6, chheh: 6, che: 6, saat: 7, sat: 7, aath: 8, ath: 8, nau: 9,
  das: 10, gyarah: 11, gyara: 11, barah: 12, bara: 12, terah: 13,
  chaudah: 14, pandrah: 15, solah: 16, satrah: 17, atharah: 18,
  unnees: 19, bees: 20, pachees: 25, pachis: 25, tees: 30, tis: 30,
  paintalis: 45, pachaas: 50, pachas: 50, saath: 60,
  one: 1, two: 2, three: 3, four: 4, five: 5, six: 6, seven: 7,
  eight: 8, nine: 9, ten: 10, eleven: 11, twelve: 12, fifteen: 15,
  twenty: 20, thirty: 30, forty: 40, fifty: 50, sixty: 60,
};
// Longest first, so "paanch" is not eaten as "paan" and "satrah" not "sat".
const NUM = '(?:\\d{1,4}|' + Object.keys(WORD_NUM)
  .sort((a, b) => b.length - a.length).join('|') + ')';
function numOf(w) {
  if (w == null) return null;
  const t = String(w).toLowerCase();
  return /^\d+$/.test(t) ? Number(t) : (t in WORD_NUM ? WORD_NUM[t] : null);
}

// Weekday spellings people actually type, Hindi, Marathi and English.
// 0 = Sunday, as Date and Calendar-1 both count.
const WEEKDAYS = [
  ['ravivar|raviwaar|itwar|itvaar|aitwar|sunday|ravivaar', 0],
  ['somvar|somwaar|somvaar|monday', 1],
  ['mangalvar|mangalwaar|mangalvaar|tuesday', 2],
  ['budhvar|budhwaar|budhvaar|wednesday', 3],
  ['guruvar|guruwar|guruwaar|veerwar|brihaspativar|thursday', 4],
  ['shukravar|shukrawar|shukravaar|friday', 5],
  ['shanivar|shaniwar|shanivaar|saturday', 6],
];
const WEEKDAY_RE = WEEKDAYS.map((w) => w[0]).join('|');
function weekdayOf(word) {
  for (const [re, n] of WEEKDAYS) if (new RegExp('^(?:' + re + ')$', 'i').test(word)) return n;
  return -1;
}

const MONTHS_RE = '(jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|jun(?:e)?'
  + '|jul(?:y)?|aug(?:ust)?|sep(?:t(?:ember)?)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)';
const MONTH_NAMES = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
const DAY_NAMES = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'];
const MARK = '\u0001';   // where the day-part word stood, for "subah 7"

// Day parts: word -> [default hour, default minute, label]
const PARTS = [
  ['subah|subha|savera|savere|sakali|sakaal|morning', 'subah', 8, 0],
  ['dopahar|dupahar|dupari|afternoon|noon', 'dopahar', 13, 0],
  ['shaam|sham|sandhya|sandhyakali|evening', 'shaam', 18, 0],
  ['raat|ratri|night', 'raat', 21, 0],
];

function localParts(ms, tz) {
  const d = new Date(ms + tz * 60000);
  return { y: d.getUTCFullYear(), mo: d.getUTCMonth(), d: d.getUTCDate(),
    h: d.getUTCHours(), mi: d.getUTCMinutes(), dow: d.getUTCDay() };
}
function fromLocal(y, mo, d, h, mi, tz) {
  return Date.UTC(y, mo, d, h || 0, mi || 0, 0, 0) - tz * 60000;
}
function clockWords(h, mi) {
  const ap = h < 12 ? 'AM' : 'PM';
  return (h % 12 === 0 ? 12 : h % 12) + ':' + String(mi).padStart(2, '0') + ' ' + ap;
}
/** The exact line shown before anything is set. Never "tomorrow" alone. */
function confirmLine(at, repeat, tz) {
  const p = localParts(at, tz);
  let s = DAY_NAMES[p.dow] + ', ' + p.d + ' ' + MONTH_NAMES[p.mo] + ' ' + p.y
    + ', ' + clockWords(p.h, p.mi);
  if (repeat && repeat !== 'none') {
    s += ' · ' + ({ daily: 'every day', weekdays: 'Monday to Friday',
      weekly: 'every week', monthly: 'every month' }[repeat] || repeat);
  }
  return s;
}

function parse(rawIn, now, tz) {
  let raw = String(rawIn == null ? '' : rawIn);
  raw = raw.replace(/[०-९]/g, (ch) => String(ch.charCodeAt(0) - 0x966));
  for (const [deva, roman] of DEVA) raw = raw.split(deva).join(' ' + roman + ' ');
  let s = ' ' + raw.trim().replace(/\s+/g, ' ') + ' ';
  if (s.trim().length === 0) return { error: 'Type a time, like "kal subah 7 baje".' };

  const notes = [];
  let assumed = false;
  let repeat = 'none';
  const eat = (re, replacement) => {
    const m = re.exec(s);
    if (!m) return null;
    s = s.slice(0, m.index) + (replacement == null ? ' ' : replacement)
      + s.slice(m.index + m[0].length);
    return m;
  };
  const fail = (error) => ({ error });
  const n = localParts(now, tz);

  // ---- vague, refused before anything can guess at it. Only when it
  // is the time being offered: "kal subah thodi der gym" still parses,
  // because a real day is present.
  const hasReal = new RegExp('\\b(kal|parso|parson|aaj|udya|parwa|tomorrow|today|tonight'
    + '|baje|bajkar|tarikh|tareekh|tarekh|roz|' + WEEKDAY_RE + '|\\d{1,2}:\\d{2}'
    + '|\\d+\\s*(minute|ghant|hour|din|haft))', 'i').test(s);
  if (!hasReal && /\b(thodi der|thoda time|kuch der|baad me|baad mein|kabhi|jald|jaldi|later|sometime|soon)\b/i.test(s)) {
    return fail('That is not a time I can set. Say it like "10 minute baad", '
      + '"kal subah 7 baje" or "aaj raat 9 baje".');
  }
  // "meeting se 1 ghanta pehle" needs the meeting's time, which is not
  // in the sentence. Refused, not turned into "1 ghante baad".
  if (new RegExp('\\b' + NUM + '\\s*(minute|minutes|minut|min|ghanta|ghante|hour|hours|din)\\s+pehle\\b', 'i').test(s)) {
    return fail('I cannot count backwards from another time yet. '
      + 'Give me the time itself, like "kal shaam 4 baje".');
  }

  // ---- repeat words. "Har somvar" is read with the weekday below.
  if (eat(/\b(roz|har din|har roz|daily|every day|darroj|darroz)\b/i)) repeat = 'daily';
  else if (eat(/\b(har weekday|weekdays|somvar se shukravar|monday to friday)\b/i)) repeat = 'weekdays';
  else if (eat(/\b(har mahine|har mahina|monthly|every month)\b/i)) repeat = 'monthly';
  else if (eat(/\b(har hafte|har hafta|weekly|every week)\b/i)) repeat = 'weekly';

  // ---- relative: "10 minute baad", "abhi se 2 ghante baad", "dedh
  // ghanta baad", "1 ghanta 30 minute baad", "in 2 hours", "3 din baad".
  const UNIT = '(seconds?|secs?|minutes?|minuts?|mins?|mints?|ghanta|ghante|ghanton|ganta|gante'
    + '|hours?|hrs?|din|dino|days?|hafta|hafte|hafton|weeks?|mahina|mahine|mahino|months?)';
  const unitMs = (u) => {
    u = u.toLowerCase();
    if (/^(sec)/.test(u)) return 1000;
    if (/^(min|mint)/.test(u)) return 60000;
    if (/^(ghant|gant|hour|hr)/.test(u)) return 3600000;
    if (/^(din|day)/.test(u)) return 86400000;
    if (/^(haft|week)/.test(u)) return 7 * 86400000;
    return 30 * 86400000;   // mahina in a relative phrase; dates use the calendar
  };
  let at = 0;
  let m = eat(new RegExp('\\b(?:abhi se\\s+|ab se\\s+|aaj se\\s+)?(aadha|aadhe|dedh|dhai|sava)\\s+'
    + '(ghanta|ghante|hour|hours|din|hafta|hafte|mahina|mahine)\\s*(?:baad|bad|mein|me|later)\\b', 'i'));
  if (m) {
    const f = { aadha: 0.5, aadhe: 0.5, dedh: 1.5, dhai: 2.5, sava: 1.25 }[m[1].toLowerCase()];
    at = now + Math.round(f * unitMs(m[2]));
  }
  if (!at) {
    // two units first: "1 ghanta 30 minute baad". Baad/in/after is in
    // the regex itself, or "2 ghante 30 minute ki film kal" would
    // become a timer.
    m = eat(new RegExp('\\b(?:abhi se\\s+|ab se\\s+)?(' + NUM + ')\\s*' + UNIT
      + '\\s+(?:aur\\s+|and\\s+)?(' + NUM + ')\\s*' + UNIT + '\\s*(?:baad|bad|mein|me|later)\\b', 'i'))
      || eat(new RegExp('\\b(?:in|after)\\s+(' + NUM + ')\\s*' + UNIT
      + '\\s+(?:aur\\s+|and\\s+)?(' + NUM + ')\\s*' + UNIT + '\\b', 'i'));
    if (m) {
      const a = numOf(m[1]) * unitMs(m[2]) + numOf(m[3]) * unitMs(m[4]);
      if (!(a > 0)) return fail('That time is already here. Try "10 minute baad".');
      at = now + a;
    }
  }
  if (!at) {
    m = eat(new RegExp('\\b(?:abhi se\\s+|ab se\\s+|aaj se\\s+)?(' + NUM + ')\\s*' + UNIT
      + '\\s*(?:baad|bad|mein|me|later)\\b', 'i'))
      || eat(new RegExp('\\b(?:in|after)\\s+(' + NUM + ')\\s*' + UNIT + '\\b', 'i'));
    if (m) {
      const v = numOf(m[1]);
      if (!(v > 0)) return fail('That time is already here. Try "10 minute baad".');
      at = now + v * unitMs(m[2]);
    }
  }
  if (at) {
    if (repeat !== 'none') {
      return fail('A repeat needs a time of day, like "roz subah 6 baje" - '
        + '"roz 2 ghante baad" would drift every day.');
    }
    return finish(at, repeat, assumed, notes, s, now, tz);
  }

  // ---- calendar date: 15 tarikh, agle mahine ki 15, 23 Dec, 23/12
  let date = null;          // {y, mo, d, rolled}
  let monthShift = null;    // agle mahine / is mahine, when said
  if (eat(/\b(agle|agla|aglay|next)\s+(mahine|mahina|month)(?:\s+ki|\s+ke|\s+ko)?\b/i)) monthShift = 1;
  else if (eat(/\b(is|isi|this)\s+(mahine|mahina|month)(?:\s+ki|\s+ke|\s+ko)?\b/i)) monthShift = 0;

  m = eat(new RegExp('\\b(' + NUM + ')\\s*(?:tarikh|tareekh|tarekh|tarik)(?:\\s+ko)?\\b', 'i'))
    || eat(new RegExp('\\b(?:tarikh|tareekh|tarekh)\\s+(' + NUM + ')(?:\\s+ko)?\\b', 'i'));
  if (m) {
    const d = numOf(m[1]);
    if (!(d >= 1 && d <= 31)) return fail('That date does not exist.');
    date = { d, mo: null, y: null, tarikh: true };
  }
  if (!date) {
    m = eat(new RegExp('\\b(?:on\\s+)?(\\d{1,2})(?:st|nd|rd|th)?\\s+' + MONTHS_RE + '(?:\\s+(\\d{4}))?(?:\\s+ko)?\\b', 'i'));
    if (m) date = { d: Number(m[1]), mo: monthOf(m[2]), y: m[3] ? Number(m[3]) : null };
    else {
      m = eat(new RegExp('\\b(?:on\\s+)?' + MONTHS_RE + '\\s+(\\d{1,2})(?:st|nd|rd|th)?(?:\\s+(\\d{4}))?\\b', 'i'));
      if (m) date = { d: Number(m[2]), mo: monthOf(m[1]), y: m[3] ? Number(m[3]) : null };
    }
    if (!date) {
      // 23/12 or 23-12-2026, day first as India writes it. Only with a
      // separator, so a score or a price in the task is left alone as
      // far as any parser can manage; the confirm line is the guard.
      m = eat(/\b(?:on\s+)?(\d{1,2})[\/\-](\d{1,2})(?:[\/\-](\d{2,4}))?(?:\s+ko)?\b/);
      if (m) {
        const d = Number(m[1]), mo = Number(m[2]) - 1;
        if (d < 1 || d > 31 || mo < 0 || mo > 11) return fail('That date does not exist.');
        let y = m[3] ? Number(m[3]) : null;
        if (y != null && y < 100) y += 2000;
        date = { d, mo, y };
      }
    }
    if (date && (date.d < 1 || date.d > 31)) return fail('That date does not exist.');
  }

  // ---- day word / weekday
  let dayShift = null;      // days from today
  let weekday = null;       // {dow, strict} strict = after today
  let explicitToday = false;
  if (!date) {
    m = eat(new RegExp('\\b(har|agle|agla|aglay|is|isi|next|this|every)?\\s*'
      + '(?:hafte\\s+|hafta\\s+|week\\s+)?(' + WEEKDAY_RE + ')(?:\\s+ko)?\\b', 'i'));
    if (m && weekdayOf(m[2]) >= 0) {
      const lead = (m[1] || '').toLowerCase();
      weekday = { dow: weekdayOf(m[2]),
        strict: /^(agle|agla|aglay|next)$/.test(lead) || /hafte|hafta|week/.test(m[0].toLowerCase()) };
      if (lead === 'har' || lead === 'every') { repeat = 'weekly'; weekday.strict = false; }
    } else if (eat(/\b(agle|agla|next)\s+(hafte|hafta|week)(?:\s+ko)?\b/i)) {
      dayShift = 7; assumed = true;
      notes.push('Next week taken as the same day next week');
    } else if (eat(/\b(day after tomorrow|parso|parson|parson ko|parwa)(?:\s+ko)?\b/i)) {
      dayShift = 2;
    } else if (eat(/\b(tomorrow|kal|udya)(?:\s+ko)?\b/i)) {
      dayShift = 1;    // kal in a reminder is always the future kal
    } else if (eat(/\b(tonight)\b/i)) {
      dayShift = 0; explicitToday = true; s = s.replace(' ', ' raat ');
    } else if (eat(/\b(today|aaj)(?:\s+ko)?\b/i)) {
      dayShift = 0; explicitToday = true;
    }
  }
  if (!date && dayShift === null && !weekday && monthShift !== null) {
    // "agle mahine" with no tarikh: same date next month, said out loud.
    date = { d: n.d, mo: null, y: null, tarikh: true };
    assumed = true; notes.push('No date given, taken as the same date');
  }

  // ---- day part (its place is marked, so "subah 7" keeps its 7)
  let part = null;
  if (eat(/\b(aadhi raat|midnight)\b/i)) part = { name: 'raat', dh: 0, dmi: 0, midnight: true };
  for (const [re, name, dh, dmi] of PARTS) {
    if (part) break;
    if (eat(new RegExp('\\b(?:' + re + ')(?:\\s+(?:' + re + '))?\\b', 'i'), ' ' + MARK + ' ')) {
      part = { name, dh, dmi }; break;
    }
  }
  if (eat(/\b(din me|din mein|din ko)\b/i) && !part) part = { name: 'dopahar', dh: 13, dmi: 0 };

  // ---- clock
  let clock = null;   // {h12, mi, ap: 'am'|'pm'|null, h24: number|null}
  const clockFail = () => fail('That time does not exist.');
  m = eat(new RegExp('\\b(sade|saadhe|saade|paune|poune|sava|sawa)\\s+(' + NUM + ')(?:\\s+baje)?\\b', 'i'));
  if (m) {
    const w = m[1].toLowerCase(); let h = numOf(m[2]); let mi;
    if (/^s(a|aa)de$/.test(w)) mi = 30;
    else if (/^p(a|o)une$/.test(w)) { mi = 45; h = h - 1; if (h === 0) h = 12; }
    else mi = 15;
    if (!(h >= 1 && h <= 12)) return clockFail();
    clock = { h12: h, mi, ap: null };
  }
  if (!clock && eat(/\bdedh\s+baje\b/i)) clock = { h12: 1, mi: 30, ap: null };
  if (!clock && eat(/\bdhai\s+baje\b/i)) clock = { h12: 2, mi: 30, ap: null };
  if (!clock) {
    // 9 bajkar 20 (minute), 9 baje 20 minute par
    m = eat(new RegExp('\\b(' + NUM + ')\\s*(?:bajkar|baje)\\s+(' + NUM + ')\\s*(?:minute|minutes|minut|min)(?:\\s+par)?\\b', 'i'));
    if (m) {
      const h = numOf(m[1]), mi = numOf(m[2]);
      if (!(h >= 1 && h <= 12) || mi > 59) return clockFail();
      clock = { h12: h, mi, ap: null };
    }
  }
  if (!clock) {
    // 9:30 always; 9.30 only with baje/am/pm/at or a day part, because
    // a bare 9.30 in a task is as likely money as a time.
    m = eat(/\b(?:at\s+)?(\d{1,2}):(\d{2})\s*(am|pm|baje)?\b/i)
      || eat(/\b(?:at\s+)?(\d{1,2})\.(\d{2})\s*(am|pm|baje)\b/i)
      || (part ? eat(/\b(\d{1,2})\.(\d{2})\b/) : null);
    if (m) {
      const h = Number(m[1]), mi = Number(m[2]);
      const ap = /^(am|pm)$/i.test(m[3] || '') ? m[3].toLowerCase() : null;
      if (mi > 59 || h > 23 || (ap && (h < 1 || h > 12))) return clockFail();
      clock = h > 12 || h === 0 ? { h24: h, mi, ap } : { h12: h, mi, ap };
    }
  }
  if (!clock) {
    m = eat(new RegExp('\\b(?:at\\s+)?(' + NUM + ')\\s*(am|pm)\\b', 'i'))
      || eat(new RegExp('\\b(' + NUM + ')\\s+baje(?:\\s+par)?\\b', 'i'))
      || eat(new RegExp('\\bat\\s+(' + NUM + ')\\b', 'i'));
    if (m) {
      const h = numOf(m[1]);
      const ap = m[2] ? m[2].toLowerCase() : null;
      if (h > 23 || h < 0 || (ap && (h < 1 || h > 12))) return clockFail();
      if (h === 0 || h > 12) {
        if (!ap && !/\bat\b/i.test(m[0])) return clockFail();   // "25 baje", "13 baje"
        clock = { h24: h, mi: 0, ap };
      } else clock = { h12: h, mi: 0, ap };
    }
  }
  if (!clock && part) {
    // "subah 7", "7 subah" - a bare 1-12 touching the day-part word,
    // and not a quantity ("subah 5 km daudna" stays a task).
    m = eat(new RegExp(MARK + '\\s*(\\d{1,2})\\b(?!\\s*(?:km|kilo|kg|gram|rupay|rupaye|rs|log|din|minute|ghant|%|saal|sal|baar|bar))', 'i'), ' ' + MARK + ' ')
      || eat(new RegExp('\\b(\\d{1,2})\\s*' + MARK, 'i'), ' ' + MARK + ' ');
    if (m) {
      const h = numOf(m[1]);
      if (h >= 1 && h <= 12) clock = { h12: h, mi: 0, ap: null };
      else s = s.replace(MARK, ' ' + m[1] + ' ' + MARK + ' ');
    }
  }
  s = s.split(MARK).join(' ');

  if (!date && dayShift === null && !weekday && !part && !clock && repeat === 'none') {
    return { error: null };    // no time at all; the caller shows examples
  }

  // ---- clock + day part -> hour(s) of day
  // Returns candidate {h, mi, plusDays} list, or {error}.
  function hours() {
    if (!clock) {
      if (part && part.midnight) return [{ h: 0, mi: 0, plus: 1 }];  // midnight IS a time
      assumed = true;
      const dh = part ? part.dh : 9, dmi = part ? part.dmi : 0;
      notes.push('No time given, taken as ' + clockWords(dh, dmi));
      return [{ h: dh, mi: dmi, plus: 0 }];
    }
    if (clock.h24 != null) return [{ h: clock.h24, mi: clock.mi, plus: 0 }];
    const h = clock.h12, mi = clock.mi;
    if (clock.ap) {
      const h24 = clock.ap === 'pm' ? (h === 12 ? 12 : h + 12) : (h === 12 ? 0 : h);
      if (part && !part.midnight) {
        const okPart = { subah: h24 < 12, dopahar: h24 >= 11 && h24 <= 17,
          shaam: h24 >= 15 && h24 <= 21, raat: h24 >= 19 || h24 <= 4 }[part.name];
        if (!okPart) return { error: 'That time and that part of the day do not match. '
          + 'Say one of them, like "subah 7 baje" or "7 PM".' };
      }
      return [{ h: h24, mi, plus: 0 }];
    }
    if (part) {
      if (part.name === 'subah') {
        if (h === 12) return { error: '12 in the morning is unclear - say "dopahar 12 baje" '
          + 'for noon or "raat 12 baje" for midnight.' };
        return [{ h, mi, plus: 0 }];
      }
      if (part.name === 'dopahar') {
        if (h === 12) return [{ h: 12, mi, plus: 0 }];
        if (h >= 1 && h <= 5) return [{ h: h + 12, mi, plus: 0 }];
        return { error: h + ' is not afternoon. Say "shaam ' + h + ' baje" or "subah ' + h + ' baje".' };
      }
      if (part.name === 'shaam') {
        if (h === 12) return { error: '12 in the evening is unclear - say "raat 12 baje" '
          + 'for midnight or "dopahar 12 baje" for noon.' };
        return [{ h: h + 12, mi, plus: 0 }];
      }
      // raat: 12 is the midnight that ends the night, 1-4 is after it.
      if (h === 12) return [{ h: 0, mi, plus: 1 }];
      if (h <= 4) return [{ h, mi, plus: 1 }];
      return [{ h: h + 12, mi, plus: 0 }];
    }
    // Bare "5 baje": both readings, the caller picks by day.
    return [{ h: h === 12 ? 0 : h, mi, plus: 0, bare: h },
            { h: h === 12 ? 12 : h + 12, mi, plus: 0, bare: h }];
  }
  const hs = hours();
  if (hs.error) return fail(hs.error);

  function pickForDay(baseShift, fixedDay) {
    // fixedDay: a named future day - a bare hour needs the stated
    // heuristic (1-6 evening, 7-11 morning, 12 noon), never silence.
    if (hs.length === 1) return hs[0];
    const h = hs[0].bare;
    if (fixedDay) {
      assumed = true;
      const chosen = h === 12 ? hs[1] : (h <= 6 ? hs[1] : hs[0]);
      notes.push(h + ' baje taken as ' + clockWords(chosen.h, chosen.mi)
        + ' - say "' + (chosen.h >= 12 ? 'subah ' : 'shaam ') + h + ' baje" for the other one');
      return chosen;
    }
    return null;   // no day word: nearest future of both, below
  }

  if (date) {
    const c = pickForDay(0, true);
    let y = date.y != null ? date.y : n.y;
    let mo = date.mo != null ? date.mo : n.mo + (monthShift || 0);
    const typedYear = date.y != null;
    const build = () => fromLocal(y, mo, date.d + (c.plus || 0), c.h, c.mi, tz);
    at = build();
    let back = localParts(fromLocal(y, mo, date.d, 12, 0, tz), tz);
    if (back.d !== date.d || back.mo !== ((mo % 12) + 12) % 12) {
      if (date.tarikh && date.d <= 31 && monthShift === null && repeat === 'none') {
        // 31 tarikh in a 30-day month is next month's 31st, said aloud.
        let guard = 0;
        while (guard++ < 12) {
          mo += 1; back = localParts(fromLocal(y, mo, date.d, 12, 0, tz), tz);
          if (back.d === date.d && back.mo === ((mo % 12) + 12) % 12) break;
        }
        assumed = true; notes.push('This month has no ' + date.d + 'th, taken as the next one that does');
        at = build();
      } else return fail('That date does not exist.');
    }
    if (at <= now && !typedYear && monthShift !== 0) {
      if (date.tarikh) {
        mo += 1; at = build();
        back = localParts(fromLocal(y, mo, date.d, 12, 0, tz), tz);
        if (back.d !== date.d) { mo += 1; at = build(); }
        if (monthShift === null) { assumed = true; notes.push('That date is gone this month, taken as next month'); }
      } else { y += 1; at = build(); assumed = true; notes.push('That date is gone this year, taken as next year'); }
    }
    if (at <= now) return fail('That date has already gone.');
    return finish(at, repeat, assumed, notes, s, now, tz);
  }

  if (weekday) {
    let shift = (weekday.dow - n.dow + 7) % 7;
    if (weekday.strict && shift === 0) shift = 7;
    const c = pickForDay(shift, shift > 0 || weekday.strict);
    if (c) {
      at = fromLocal(n.y, n.mo, n.d + shift + (c.plus || 0), c.h, c.mi, tz);
      if (at <= now) at = fromLocal(n.y, n.mo, n.d + shift + 7 + (c.plus || 0), c.h, c.mi, tz);
    } else {
      // same weekday, bare hour: nearest future reading, today or +7
      const cands = [];
      for (const x of hs) for (const extra of [0, 7])
        cands.push(fromLocal(n.y, n.mo, n.d + shift + extra, x.h, x.mi, tz));
      at = Math.min.apply(null, cands.filter((t) => t > now));
    }
    return finish(at, repeat, assumed, notes, s, now, tz);
  }

  if (dayShift !== null) {
    if (explicitToday) {
      // "Aaj 5 baje" at 3 PM is 5 PM; at 6 PM both readings are gone
      // or 5 AM is gone and 5 PM is gone - refused, never tomorrow.
      const cands = hs.map((x) => fromLocal(n.y, n.mo, n.d + (x.plus || 0), x.h, x.mi, tz))
        .filter((t) => t > now);
      if (cands.length === 0) {
        return fail('That time today has already gone. Say "kal" if you meant tomorrow.');
      }
      at = Math.min.apply(null, cands);
      if (hs.length > 1 && cands.length > 1) { /* both ahead: nearest is the honest one */ }
    } else {
      const c = pickForDay(dayShift, true);
      at = fromLocal(n.y, n.mo, n.d + dayShift + (c.plus || 0), c.h, c.mi, tz);
      if (at <= now) return fail('That time has already gone.');
    }
    return finish(at, repeat, assumed, notes, s, now, tz);
  }

  // No day word: the next time that clock reads that way. A repeat
  // starts at its first future occurrence ("roz subah 6" at 3 PM is
  // tomorrow 6 AM, not an alarm in the past).
  const cands = [];
  for (const x of hs) for (const extra of [0, 1, 2]) {
    const t = fromLocal(n.y, n.mo, n.d + extra + (x.plus || 0), x.h, x.mi, tz);
    if (repeat === 'weekdays') {
      const dow = localParts(t, tz).dow;
      if (dow === 0 || dow === 6) continue;
    }
    if (t > now) cands.push(t);
  }
  if (repeat === 'weekdays' && cands.length === 0) {
    for (let extra = 3; extra <= 7 && cands.length === 0; extra++) {
      const t = fromLocal(n.y, n.mo, n.d + extra + (hs[0].plus || 0), hs[0].h, hs[0].mi, tz);
      const dow = localParts(t, tz).dow;
      if (dow !== 0 && dow !== 6 && t > now) cands.push(t);
    }
  }
  if (cands.length === 0) return fail('That time has already gone.');
  at = Math.min.apply(null, cands);
  return finish(at, repeat, assumed, notes, s, now, tz);
}

function monthOf(w) {
  return ['jan', 'feb', 'mar', 'apr', 'may', 'jun', 'jul', 'aug', 'sep', 'oct', 'nov', 'dec']
    .indexOf(String(w).toLowerCase().slice(0, 3));
}

function finish(at, repeat, assumed, notes, s, now, tz) {
  if (at - now > 3 * 366 * 86400000) return { error: 'That is more than 3 years away.' };
  let text = s
    .replace(/\b(yaad dila dena|yaad dila do|yaad dilana|yaad dila|yaad karana|yaad karana hai)\b/gi, ' ')
    .replace(/\b(reminder lagao|reminder laga do|reminder set karo|reminder banao|reminder)\b/gi, ' ')
    .replace(/\b(remind me to|remind me|remind karo|remind karna|remind|please|plz)\b/gi, ' ')
    .replace(/\b(mujhe|muje|mhze)\b/gi, ' ')
    .replace(/\s+/g, ' ').trim()
    .replace(/^(to|that|about|ki|ke|ko|se|par|me|mein)\s+/i, '')
    .replace(/\s+(ko|se|par|me|mein|baje|at|on|in)$/i, '')
    .replace(/[,;:.\-]+$/, '').trim();
  if (text.length > 200) text = text.slice(0, 200);
  return {
    at, text: text || 'Reminder', repeat: repeat || 'none',
    confidence: assumed ? 'assumed' : 'exact',
    note: notes.join('. '),
    confirm: confirmLine(at, repeat, tz),
  };
}

module.exports = { parse, confirmLine, clockWords };
