import type { MessageFacts, Signal } from "./schemas.js";
import { refang } from "./url.js";

interface Rule {
  id: string;
  severity: Signal["severity"];
  title: string;
  detail: string;
  patterns: RegExp[];
}

/**
 * Social-engineering cues in message text. Each rule is weak on its own;
 * combinations are scored by `combineMessageSignals`.
 */
export const MESSAGE_RULES: Rule[] = [
  {
    id: "message.urgency",
    severity: "low",
    title: "Pressure to act fast",
    detail: "Deadlines and urgency push people to act before they think. A staple of phishing.",
    patterns: [
      /\burgent(ly)?\b/i,
      /\bimmediate(ly)?\b/i,
      /\baction required\b/i,
      /\bwithin \d+\s*(hours?|hrs?|minutes?|mins?|days?)\b/i,
      /\b(final|last) (notice|warning|reminder)\b/i,
      /\bexpires? (today|soon|in \d+)/i,
      /\bact now\b/i
    ]
  },
  {
    id: "message.account_threat",
    severity: "medium",
    title: "Threatens your account or legal action",
    detail: "Claims your account will be suspended, locked or closed, or that you face legal or police action.",
    patterns: [
      /\baccount (has been |will be |is )?(suspended|locked|disabled|terminated|closed|restricted|limited|frozen|on hold|blocked|deactivated)\b/i,
      /\b(unauthori[sz]ed|suspicious|unusual) (access|activity|login|sign-?in|transaction)\b/i,
      /\b(legal action|arrest warrant|police case|lawsuit|court summons)\b/i,
      /\b(kyc|pan|aadhaar) (update|verification).{0,40}(block|suspend|deactivat)/i
    ]
  },
  {
    id: "message.credential_request",
    severity: "medium",
    title: "Asks you to sign in or confirm credentials",
    detail: "Asks you to verify, confirm or re-enter account details. Legitimate services rarely ask for this by message.",
    patterns: [
      /\b(re-?)?verify (your )?(account|identity|credentials|password|details|information)\b/i,
      /\bconfirm (your )?(account|identity|credentials|password|details|login)\b/i,
      /\b(re-?)?(log ?in|sign ?in|authenticate) (to|and) (verify|confirm|restore|unlock|avoid|keep)\b/i,
      /\b(enter|update|provide) (your )?(password|passcode|pin|card details|bank details|login)\b/i,
      /\bupdate (your )?(payment|billing) (information|details|method)\b/i
    ]
  },
  {
    id: "message.otp_sharing",
    severity: "high",
    title: "Asks you to share a one-time code",
    detail: "No legitimate organisation asks you to read back or forward a one-time code. Sharing it hands over your account.",
    patterns: [
      /\b(share|send|tell|forward|read( out)?|give)( me| us)? (the |your )?(otp|one[- ]time (pass(word|code)?|code)|verification code|6[- ]digit code|security code)\b/i,
      /\b(otp|code) (you|that you) (just )?received\b/i
    ]
  },
  {
    id: "message.payment_request",
    severity: "medium",
    title: "Unusual payment request",
    detail: "Requests payment by gift card, crypto, wire transfer or a small 'fee'. These are hard to reverse and favoured by scammers.",
    patterns: [
      /\bgift ?cards?\b.{0,60}\b(buy|purchase|send|code|scratch)\b|\b(buy|purchase|send)\b.{0,40}\bgift ?cards?\b/i,
      /\b(pay|send|transfer|deposit)\b.{0,40}\b(bitcoin|btc|usdt|crypto|ethereum|eth)\b/i,
      /\bwire transfer\b/i,
      /\b(customs|delivery|redelivery|clearance|processing|release) fee\b/i,
      /\bunpaid (invoice|toll|bill)\b/i
    ]
  },
  {
    id: "message.prize_lure",
    severity: "low",
    title: "Prize, refund or windfall",
    detail: "Unexpected winnings, refunds, grants or job offers are classic bait.",
    patterns: [
      /\b(you('ve| have)? won|winner|congratulations.{0,40}(selected|won|eligible))\b/i,
      /\b(lottery|jackpot|lucky draw|cash prize)\b/i,
      /\b(tax )?refund (is )?(pending|approved|available)\b/i,
      /\b(claim|receive) (your )?(reward|prize|refund|funds|bonus|compensation)\b/i,
      /\b(work from home|part[- ]time job).{0,60}(per day|daily|\$|₹|rs\.?)/i
    ]
  },
  {
    id: "message.delivery_lure",
    severity: "low",
    title: "Parcel delivery problem",
    detail: "Fake delivery notices ('package on hold', 'address incomplete') are one of the most common SMS scams.",
    patterns: [
      /\b(package|parcel|shipment|delivery)\b.{0,50}\b(on hold|held|failed|suspended|could not be delivered|undeliverable|pending)\b/i,
      /\b(incomplete|invalid|update your) (delivery )?address\b/i
    ]
  },
  {
    id: "message.qr_lure",
    severity: "low",
    title: "Asks you to scan a QR code",
    detail: "Sending people to a QR code moves the link onto their phone, out of reach of email filters and harder to inspect. Common in account and MFA phishing ('quishing').",
    patterns: [
      /\bscan (the |this |our )?(attached|enclosed|below|following) qr\b/i,
      /\bscan (the |this |our )?qr([- ]?code)? (below|above|attached|enclosed|in the attached)\b/i,
      /\bqr([- ]?code)?\b.{0,30}\bto (re-?verify|verify|validate|confirm|re-?authenticate|authenticate|sign ?in|log ?in|unlock|reactivate|restore|reset|set up (mfa|2fa|two[- ]factor)|update your (authenticator|mfa|2fa|password)|review (the|your) (document|file|invoice|statement)|sign (the|your) (document|agreement|contract))\b/i
    ]
  },
  {
    id: "message.remote_access",
    severity: "high",
    title: "Asks you to install remote-access software",
    detail: "Tech-support and refund scams get you to install AnyDesk, TeamViewer and similar tools so they can control your computer.",
    patterns: [/\b(anydesk|teamviewer|ultraviewer|rustdesk|quick ?support|screenconnect|supremo)\b/i]
  },
  {
    id: "message.clickfix",
    severity: "critical",
    title: "Tells you to paste a command into Windows Run or a terminal",
    detail: "'Press Win+R and paste' is the ClickFix technique. It gets you to run malware yourself, bypassing browser protections.",
    patterns: [
      /\b(win(dows)?\s*(key)?\s*\+\s*r|windows key.{0,10}\br\b|run dialog)\b/i,
      /\b(ctrl|control)\s*\+\s*v\b.{0,60}\b(enter|run|terminal|powershell)\b/i,
      /\b(paste|run) (it |this |the (code|command) )?(in|into) (powershell|terminal|cmd|command prompt|the run (box|dialog))\b/i,
      /\bpowershell(\.exe)?\s+-(e|enc|encodedcommand|w|windowstyle|nop)\b/i,
      /\bmshta\s+https?:/i
    ]
  },
  {
    id: "message.scareware",
    severity: "high",
    title: "Fake virus or system warning",
    detail: "Claims your device is infected or blocked and urges you to call a number or download a fix.",
    patterns: [
      /\byour (computer|pc|device|phone|system|iphone|mac) (is|has been|may be) (infected|compromised|hacked|blocked|damaged|locked)\b/i,
      /\b\d+ (viruses|threats|trojans) (found|detected)\b/i,
      /\bcall (microsoft|apple|windows) (support|helpline)\b/i
    ]
  }
];

// Allows "[.]"-style defanging inside the URL; trailing punctuation and brackets are dropped.
const URL_IN_TEXT = /\b(?:h(?:tt|xx)ps?(?:\[:\]|:)\/\/|www(?:\.|\[\.\]))[^\s<>"'`)]+[^\s<>"'`)\].,;:!?]/gi;
// "(808) 555-0143" with the area code in brackets, three or more plain digit groups,
// or two groups after a country code ("+91 98765 43210").
// Groups may be split by a space, a dot or a hyphen, with or without spaces around it ("555 - 0143").
const SEP = String.raw`(?:\s?[.-]\s?|\s)?`;
const PHONE_IN_TEXT = new RegExp(
  String.raw`\+\d{1,3}${SEP}\d{4,5}${SEP}\d{5,6}\b|(?:\+\d{1,3}${SEP})?(?:\(\d{2,4}\)${SEP}\d{3,4}${SEP}\d{3,4}|\d{3,5}${SEP}\d{3,4}${SEP}\d{3,4})\b`,
  "g"
);
const EMAIL_IN_TEXT = /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/gi;
const CRYPTO_IN_TEXT = /\b(?:bc1[a-z0-9]{25,60}|[13][a-km-zA-HJ-NP-Z1-9]{25,34}|0x[a-fA-F0-9]{40}|T[1-9A-HJ-NP-Za-km-z]{33})\b/g;

function unique<T>(values: T[]): T[] {
  return [...new Set(values)];
}

function phoneNumbersIn(text: string): string[] {
  return unique((text.match(PHONE_IN_TEXT) ?? []).map(p => p.trim()).filter(p => p.replace(/\D/g, "").length >= 8)).slice(0, 10);
}

/** Extracts http(s) links (including defanged ones) from free text. */
export function extractUrls(text: string): string[] {
  const found = text.match(URL_IN_TEXT) ?? [];
  return unique(
    found
      .map(raw => refang(raw))
      .map(u => (/^https?:\/\//i.test(u) ? u : `http://${u}`))
      .filter(u => {
        try {
          new URL(u);
          return true;
        } catch {
          return false;
        }
      })
  ).slice(0, 25);
}

export function messageFacts(text: string): MessageFacts {
  return {
    length: text.length,
    urls: extractUrls(text),
    phoneNumbers: phoneNumbersIn(text),
    emails: unique(text.match(EMAIL_IN_TEXT) ?? []).slice(0, 10),
    cryptoAddresses: unique(text.match(CRYPTO_IN_TEXT) ?? []).slice(0, 10)
  };
}

function snippetAround(text: string, match: RegExpExecArray): string {
  const start = Math.max(0, match.index - 40);
  const end = Math.min(text.length, match.index + match[0].length + 40);
  return `${start > 0 ? "…" : ""}${text.slice(start, end).replace(/\s+/g, " ").trim()}${end < text.length ? "…" : ""}`;
}

/**
 * Runs the message rules against text. `category` lets the page analyser
 * reuse the same rules for visible page text.
 */
export function analyzeText(text: string, category: "message" | "page" = "message"): Signal[] {
  const signals: Signal[] = [];
  for (const rule of MESSAGE_RULES) {
    for (const pattern of rule.patterns) {
      const re = new RegExp(pattern.source, pattern.flags.includes("g") ? pattern.flags : `${pattern.flags}g`);
      const match = re.exec(text);
      if (match) {
        signals.push({
          id: category === "message" ? rule.id : rule.id.replace(/^message\./, "page.text_"),
          category,
          severity: rule.severity,
          title: rule.title,
          detail: rule.detail,
          evidence: [snippetAround(text, match)]
        });
        break;
      }
    }
  }
  return combineMessageSignals(signals, category, text);
}

// "$399.99", "USD 499" or "349.99 USD".
const AMOUNT = String.raw`(?:(\$|€|£|₹|\b(usd|eur|gbp|inr|rs\.?))\s?\d|(?<![\d,.])\d[\d,]{0,15}(\.\d{1,2})?\s?(usd|eur|gbp|inr)\b)`;

/**
 * Notices of a charge or renewal. Every receipt says this, so it isn't a
 * finding of its own; it only sets up the callback check below.
 */
const CHARGE_NOTICE = [
  /\b(subscription|membership|plan|order|invoice|purchase)\b.{0,80}\b(auto[- ]?renewed|renewed|(has been|was|will be) (charged|debited|deducted|billed|processed))\b/i,
  new RegExp(String.raw`\b(have been|has been|were|was|will be) (charged|debited|billed)\b.{0,40}${AMOUNT}`, "i"),
  new RegExp(String.raw`${AMOUNT}.{0,40}\b(has been|have been|were|was) (charged|debited|billed|deducted)\b`, "i"),
  new RegExp(String.raw`\b(renews|renewed|renewing)\b.{0,40}\bfor\s${AMOUNT}`, "i"),
  new RegExp(String.raw`\b(purchase|order|payment) of\b.{0,80}\b(amount|total)\b\W{0,3}${AMOUNT}`, "i"),
  new RegExp(String.raw`\byou (sent|paid|transferred) ${AMOUNT}`, "i")
];

// Asks whether the charge was really you. Plain "to cancel" is left out: real renewal notices say it too.
// Apostrophes may be straight or curly (’), as phones and mail apps type them.
const DISPUTE_PROMPT = new RegExp(
  [
    String.raw`\bdid ?n(o|['’])?t (authori[sz]e|make|place|recogni[sz]e|request|order)\b`,
    String.raw`\b(do ?n(o|['’])?t|don['’]t) recogni[sz]e\b`,
    String.raw`\b(have ?n(o|['’])?t|haven['’]t|never) (authori[sz]ed|made|placed|requested|ordered)\b`,
    String.raw`\bnot (authori[sz]ed|recogni[sz]ed) by you\b`,
    String.raw`\b(this|it) (wasn['’]t|was not) you\b`,
    String.raw`\bnot you\?`,
    String.raw`\bto (dispute|reverse|claim a refund|get a refund|request a refund)\b`,
    String.raw`\bto cancel\b.{0,40}\brefund\b`
  ].join("|"),
  "gi"
);

// A number given to call, as opposed to an order or reference number that happens to be long.
const CALL_VERB = /\b(call|dial|phone|ring|contact|reach)\b/gi;
// "Order #", "Ref:", "Transaction ID" and the like just before a number.
const ID_LABEL = /\b(id|ref|reference|order|transaction|txn|invoice|account|acct|case|ticket|no)\b\.?\s*(number|no\.?)?\s*[:#]?\s*$|#\s*$/i;
// Ends a sentence: . ! or ? followed by a space, or a line break. Leaves "$349.99" and "1.800.555.0101" whole.
const SENTENCE_END = /[.!?](?=\s)|\n/g;

function sentenceStart(text: string, at: number): number {
  let start = 0;
  for (const end of text.slice(0, at).matchAll(new RegExp(SENTENCE_END))) start = end.index + 1;
  return start;
}

function sentenceEnd(text: string, from: number): number {
  const re = new RegExp(SENTENCE_END);
  re.lastIndex = from;
  const end = re.exec(text.slice(0, from + 300));
  return end ? end.index + 1 : Math.min(text.length, from + 300);
}

/**
 * The prompt's own sentence, and the next one when that sentence is a question ("Not you? Call…").
 * A help line in an earlier or later sentence of a real receipt is left out.
 */
function promptWindow(text: string, prompt: RegExpExecArray): string {
  const promptEnd = prompt.index + prompt[0].length;
  const start = Math.max(sentenceStart(text, prompt.index), prompt.index - 160);
  let end = sentenceEnd(text, promptEnd - 1);
  if (text[end - 1] === "?") end = sentenceEnd(text, end);
  return text.slice(start, Math.min(end, promptEnd + 200));
}

/** The first number to call after the verb. "Contact" and "reach" only count with a phone-shaped number. */
function numberAfter(window: string, verb: RegExpExecArray): string | undefined {
  const after = window.slice(verb.index, verb.index + 100);
  const strictShape = /^(contact|reach)$/i.test(verb[0]);
  for (const m of after.matchAll(PHONE_IN_TEXT)) {
    const phone = m[0].trim();
    if (phone.replace(/\D/g, "").length < 8 || ID_LABEL.test(after.slice(Math.max(0, m.index - 30), m.index))) continue;
    if (strictShape && !/[+()\s.-]/.test(phone)) continue;
    return phone;
  }
  return undefined;
}

/** Numbers offered to call right after a "wasn't you?" prompt, not a help line elsewhere in a real receipt. */
function numbersToCall(text: string): string[] {
  const numbers: string[] = [];
  for (const prompt of [...text.matchAll(DISPUTE_PROMPT)].slice(0, 5)) {
    const window = promptWindow(text, prompt);
    for (const verb of [...window.matchAll(CALL_VERB)].slice(0, 10)) {
      const phone = numberAfter(window, verb);
      if (phone) numbers.push(phone);
    }
  }
  return unique(numbers);
}

/**
 * Callback phishing: a fake charge, a "wasn't you?" prompt and a number to call. There's no
 * link to check, the scam happens on the call (remote access, refund fraud).
 */
function callbackSignal(text: string): Signal | null {
  if (!new RegExp(DISPUTE_PROMPT).test(text)) return null;
  const charge = CHARGE_NOTICE.map(p => p.exec(text)).find(m => m !== null);
  if (!charge) return null;
  const phones = numbersToCall(text);
  if (!phones.length) return null;
  return {
    id: "message.callback_phishing",
    category: "message",
    severity: "high",
    title: "Fake charge with a number to call",
    detail: "The message claims you were charged and gives a phone number to cancel or dispute it. This is callback phishing: whoever answers will try to get remote access to your computer or your bank details.",
    evidence: [snippetAround(text, charge), ...phones.slice(0, 2)]
  };
}

// A QR code offered for signing in or securing an account, the core of QR-code phishing.
const QR_FOR_SIGN_IN = /\bqr\b.{0,40}\b(re-?verify|verify|re-?authenticate|authenticate|sign ?in|log ?in|unlock|reactivate|restore|reset|mfa|2fa|two[- ]factor)\b/i;

/**
 * A QR lure under pressure: a threat to the account, or urgency about a QR code for signing in.
 * QR codes on pages (e.g. a bank's QR sign-in) are normal, so they only escalate in messages.
 */
function pressuredQrLure(has: (suffix: string) => boolean, category: "message" | "page", text: string): boolean {
  if (category !== "message" || !has("qr_lure")) return false;
  return has("account_threat") || (has("urgency") && QR_FOR_SIGN_IN.test(text));
}

/** Urgency or threats alongside a request to sign in, pay or scan. */
function coerciveSignal(has: (suffix: string) => boolean, category: "message" | "page", text: string): Signal | null {
  const pressure = has("urgency") || has("account_threat");
  if (!(pressure && (has("credential_request") || has("payment_request"))) && !pressuredQrLure(has, category, text)) return null;
  return {
    id: `${category}.coercive_request`,
    category,
    severity: "high",
    title: category === "message"
      ? "Pressure combined with a request for credentials or money"
      : "Page pressures you to sign in or pay",
    detail: category === "message"
      ? "Urgency or threats paired with a request to sign in or pay is the core pattern of phishing and payment fraud."
      : "The page itself uses urgency or threats to push you into signing in or paying, the same script phishing messages use.",
    evidence: []
  };
}

/** Escalates when individually-weak cues appear together. */
function combineMessageSignals(signals: Signal[], category: "message" | "page", text: string): Signal[] {
  const has = (suffix: string) => signals.some(s => s.id.endsWith(suffix));
  const callback = category === "message" ? callbackSignal(text) : null;
  const coercive = coerciveSignal(has, category, text);
  return [...signals, ...(callback ? [callback] : []), ...(coercive ? [coercive] : [])];
}

export function analyzeMessage(text: string): { signals: Signal[]; facts: MessageFacts } {
  const facts = messageFacts(text);
  const signals = analyzeText(text, "message");
  if (facts.cryptoAddresses.length && signals.some(s => s.id === "message.payment_request")) {
    signals.push({
      id: "message.crypto_address",
      category: "message",
      severity: "medium",
      title: "Contains a cryptocurrency wallet address",
      detail: "A wallet address alongside a payment request. Crypto payments are effectively irreversible.",
      evidence: facts.cryptoAddresses.slice(0, 2)
    });
  }
  return { signals, facts };
}
