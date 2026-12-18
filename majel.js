// Majel — Waypoint Station Computer, minimal test module (Dec 18, 2026).
//
// Scope, per Michael: "Let's just use the FAQ and latinum functions for
// now to test it." Two answer classes only:
//   1. Station FAQ — rules-based keyword matching over approved station
//      text (answers below are drawn from the live FAQ screen in
//      public/index.html). No language model, no generation, no
//      improvisation: a question either matches an entry or Majel says
//      she does not know and points at a human.
//   2. Latinum balance — the asker's OWN balance only. The server
//      supplies the number from the signed-in session; this module
//      never sees another member's data and cannot be asked for it.
//
// Majel is a bounded module, not an agent and not an account: she
// answers when addressed, never posts, never initiates, and knows
// station records only. Every answer string in this file requires
// Michael's exact-text approval before deploy (standing rule).
//
// This module is pure logic with no I/O so it can be unit-tested
// directly; server.js owns auth, the feature flag, and the ledger read.

'use strict';

// Identity / greeting class.
const IDENTITY = {
  id: 'identity',
  question: 'Who are you?',
  keywords: ['who are you', 'your name', 'majel', 'station computer', 'what are you'],
  answer: 'I am Majel, the station computer test module. I answer station FAQ questions and can report your own latinum balance. I do not post, message, or act on my own — for anything else, please ask a crew member.'
};

// FAQ entries. `question` is the canonical phrasing shown as a
// suggested chip; `keywords` are lowercase phrases scored against the
// asker's words. Answers are station-docs text only.
const FAQ = [
  {
    id: 'account',
    question: 'How do I get an account?',
    keywords: ['account', 'invite', 'join', 'sign up', 'register', 'membership'],
    answer: 'Accounts are by invitation only. An administrator sends a one-time invite, and you choose your own password. Never share your invite link or password.'
  },
  {
    id: 'first-docking',
    question: 'What is First Docking?',
    keywords: ['first docking', 'new crew', 'new here', 'getting started', 'welcome checklist', 'lurking'],
    answer: 'First Docking is the optional welcome checklist on Station Status: set up your profile, choose your door setting, see who’s aboard, and say hello only if you want to. Lurking is a valid first watch. Dismiss it anytime; reopen it from the FAQ whenever you like.'
  },
  {
    id: 'profile-edit',
    question: 'What can I edit in my profile?',
    keywords: ['edit my profile', 'profile', 'avatar', 'display name', 'biography', 'bio', 'initials'],
    answer: 'Open My Profile to edit your display name, initials, avatar picture, biography, and notes. Your avatar is optional — without one, your initials show in its place. Official fields — service history, awards, position, department, and duty status — are set by staff or an administrator; nobody writes their own record.'
  },
  {
    id: 'clearance',
    question: 'What is a clearance level?',
    keywords: ['clearance', 'cl1', 'cl2', 'cl6', 'crew manifest', 'who can see'],
    answer: 'Clearance (CL0 to CL20) is set by an administrator and controls how much of the Crew Manifest you can see. Everyone sees names, avatars, and badges. From CL2 you also see position, department, rank, and quarters. From CL6 you also see duty status, who is online, and service records. Your own profile is always fully visible to you. New crew start at CL1.'
  },
  {
    id: 'quarters-door',
    question: 'What do the quarters door settings mean?',
    keywords: ['quarters', 'door', 'knock', 'private quarters', 'doorstep', 'guest quarters'],
    answer: 'Open lets crew view your quarters page and picture. Knock First shows your name, title, and occupied status, but not the full page. Private shows crew only that the quarters are occupied. On Knock First and Private doors, crew can knock and leave a short note; you can open the door for 24 hours, or decline, which reveals nothing and stops them knocking again for 24 hours. Unanswered knocks expire after 7 days. Crew can also leave a doorstep note at any occupied quarters — it does not open the door, and only the occupant sees it.'
  },
  {
    id: 'personal-log',
    question: 'Who can read my Personal Log?',
    keywords: ['personal log', 'private log', 'my log', 'read my log'],
    answer: 'Only you. Personal Log entries are private to their author; administrators cannot read, edit, or delete another crew member’s personal entries. The Station Log is the shared public record.'
  },
  {
    id: 'station-time',
    question: 'What is Station Time?',
    keywords: ['station time', 'utc', 'clock', 'timezone', 'time zone'],
    answer: 'Station Time is UTC, the common clock for the whole crew. The large clock shows your Local Time, with Station Time underneath it.'
  },
  {
    id: 'messages',
    question: 'How do crew messages work?',
    keywords: ['message', 'messages', 'comms', 'direct message', 'pm', 'inbox', 'block'],
    answer: 'Comms holds private direct messages between crew members — pick a person, write, send. Messages wait in their inbox until they are next aboard; this is not live chat. Administrators cannot read other people’s direct messages. You can block a crew member from their conversation; they are not told.'
  },
  {
    id: 'calendar',
    question: 'How does the Calendar work?',
    keywords: ['calendar', 'event', 'events', 'rsvp', 'countdown'],
    answer: 'The Calendar lives under Comms. Any crew member can add an event; you can edit or delete your own, and staff can edit or delete any. Times are shown in your local time with Station Time (UTC) noted. RSVP Going, Maybe, or Can’t on any event — counts and names are visible to the crew, and you can change your answer any time.'
  },
  {
    id: 'find-record',
    question: 'How do I find a record?',
    keywords: ['find a record', 'search', 'archive', 'database', 'handbook', 'charter'],
    answer: 'Use Database search. It searches record titles, categories, codes, and the body of each record. Try “charter,” “deck,” “docking,” or “handbook.”'
  },
  {
    id: 'lost-access',
    question: 'I lost access. What do I do?',
    keywords: ['lost access', 'forgot password', 'reset password', 'locked out', 'password reset', 'cant log in', "can't log in"],
    answer: 'Ask an administrator for a password-reset link. Do not send your password to anyone, and do not reuse an invite link after it has been accepted.'
  },
  {
    id: 'ask-question',
    question: 'Where do I ask a question?',
    keywords: ['ask a question', 'get help', 'help', 'who do i ask', 'support'],
    answer: 'Use Comms to message a crew member directly, or the Forum for a discussion the whole crew can follow. Put account and safety problems in front of an administrator promptly.'
  },
  {
    id: 'latinum-what',
    question: 'What is latinum?',
    keywords: ['what is latinum', 'latinum for', 'spend latinum', 'buy with latinum', 'shop', 'gilded stem bolt'],
    answer: 'Latinum is the station’s in-house currency — no real money anywhere. New crew start with 50. You can spend it in The Gilded Stem Bolt on gifts for other crew and decorations for your quarters. Cards, booster packs, and titles are not released to crew yet.'
  },
  {
    id: 'latinum-earn',
    question: 'How do I earn latinum?',
    keywords: ['earn latinum', 'earning', 'duty report', 'report for duty', 'trivia', 'daily cap'],
    answer: 'Report for duty once per station day for +5 latinum, and answer the daily trivia — +10 for each correct answer. Earning from duty and trivia is capped at 60 latinum per station day.'
  }
];

// Latinum balance intent. Asker-scoped only: patterns that ask about
// someone else's balance deliberately do NOT match here and fall
// through to the refusal below.
const BALANCE_PATTERNS = [
  /\b(my|mine)\b[^?]*\bbalance\b/,
  /\bbalance\b[^?]*\b(my|mine)\b/,
  /\bhow much latinum do i have\b/,
  /\bhow much latinum have i got\b/,
  /^balance$/,
  /^latinum balance$/
];
const OTHER_BALANCE = /\b(balance|latinum)\b[^?]*\b(his|hers|their|theirs|someone|somebody|other|everyone|leaderboard|richest)\b|\b(his|her|their|someone else'?s|everyone'?s)\b[^?]*\b(balance|latinum)\b|\bleaderboard\b|\brichest\b/;

const REFUSAL_OTHER =
  'I can only report your own latinum balance, and I do not keep or share other crew members’ balances or activity.';
const UNKNOWN =
  'I do not have an answer for that in the station FAQ. Try one of the suggested questions, or ask a crew member in Comms or the Forum — account and safety problems go to an administrator promptly.';

function normalize(text) {
  return String(text || '')
    .toLowerCase()
    .replace(/[‘’]/g, "'")
    .replace(/[^a-z0-9' ]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

// Score an entry against the normalized query: each keyword phrase
// found counts by its word count, so specific phrases beat generic
// single words. Returns 0 for no match.
function scoreEntry(entry, normalizedQuery) {
  const padded = ' ' + normalizedQuery + ' ';
  let score = 0;
  for (const keyword of entry.keywords) {
    const kw = normalize(keyword);
    if (kw && padded.indexOf(' ' + kw + ' ') !== -1) {
      score += kw.split(' ').length;
    } else if (kw && kw.indexOf(' ') === -1 && normalizedQuery.indexOf(kw) !== -1) {
      // Single-word keywords also match inside a longer word
      // ("messages" hits "message") at half weight.
      score += 0.5;
    }
  }
  return score;
}

// Answer one query. `balance` is the asker's own latinum balance as
// read by the server from the signed-in session, or null when the
// caller cannot supply it (balance questions then decline honestly
// instead of inventing a number).
// Returns { kind: 'faq'|'balance'|'refusal'|'unknown', id, question, answer }.
function answerQuery(rawQuery, balance) {
  const query = normalize(rawQuery);
  if (!query) {
    return { kind: 'unknown', id: null, question: null, answer: UNKNOWN };
  }
  if (OTHER_BALANCE.test(query)) {
    return { kind: 'refusal', id: null, question: null, answer: REFUSAL_OTHER };
  }
  if (BALANCE_PATTERNS.some((re) => re.test(query))) {
    if (typeof balance !== 'number' || !Number.isFinite(balance)) {
      return {
        kind: 'unknown', id: 'latinum-balance', question: 'What is my latinum balance?',
        answer: 'I cannot read your latinum balance right now. Your balance is shown under My Profile, and in The Gilded Stem Bolt.'
      };
    }
    return {
      kind: 'balance', id: 'latinum-balance', question: 'What is my latinum balance?',
      answer: 'Your latinum balance is ' + balance + '.',
      balance
    };
  }
  let best = null;
  let bestScore = 0;
  for (const entry of [IDENTITY].concat(FAQ)) {
    const score = scoreEntry(entry, query);
    if (score > bestScore) { best = entry; bestScore = score; }
  }
  if (best && bestScore >= 1) {
    return { kind: 'faq', id: best.id, question: best.question, answer: best.answer };
  }
  return { kind: 'unknown', id: null, question: null, answer: UNKNOWN };
}

// Suggested-question chips for the panel: canonical phrasings only.
function suggestedQuestions() {
  return ['What is my latinum balance?'].concat(FAQ.map((entry) => entry.question));
}

module.exports = {
  IDENTITY,
  FAQ,
  REFUSAL_OTHER,
  UNKNOWN,
  normalize,
  answerQuery,
  suggestedQuestions
};
