"""ScamSnag's offline, pattern-based warning rules.

Copyright (c) 2026 Lucas Zaiger.
Code: AGPL-3.0-or-later. Educational text: CC-BY-SA-4.0.
"""
import re
import unicodedata

RULES = [
    (
        'share_otp',
        r"""\b(?:read\s+back|text(?!\s+messages?\b)|send|tell|give|repeat|dictate)\b[^.!?\n]{0,40}\b(?:(?:one[- ]time|verification|security|login|sign[- ]in|authentication|authenticator|six[- ]digit|6[- ]digit)\s+(?:code|pin|passcode))\b""",
        'A caller or message asking you to repeat a one-time code may be trying to sign in as you.',
        None,
    ),
    (
        'secret_request',
        r"""\b(?:send|share|tell|give|provide|repeat|forward|text(?!\s+messages?\b)|reply with|disclose|read\s+back|dictate)\b(?:(?!\b(?:but|then|and\s+(?:update|change|reset|protect|keep|check|review|open|visit))\b)[^.!?;,\n]){0,60}\b(?:otp|(?:one[- ]time|verification|security|login|log[- ]in|sign[- ]in|authentication|authenticator|authentication app)\s+(?:code|passcode|pin)|passcode|password|passphrase|pin)\b|\b(?:send|share|tell|give|provide|repeat|forward|text(?!\s+messages?\b)|reply with|disclose|read\s+back|dictate)\b(?:(?!\b(?:but|then|and\s+(?:update|change|reset|protect|keep|check|review|open|visit))\b)[^.!?;,\n]){0,35}\b(?:six|6)[- ]digits?\b(?:(?!\b(?:but|then|and\s+(?:update|change|reset|protect|keep|check|review|open|visit))\b)[^.!?;,\n]){0,45}\b(?:texted|sent|received|authenticator|verification|login|sign[- ]in|security)\b|\b(?:what(?:'s| is)|tell me)\s+(?:your|the)\s+(?:code|number)\b(?:(?!\b(?:but|then|and\s+(?:update|change|reset|protect|keep|check|review|open|visit))\b)[^.!?;,\n]){0,45}\b(?:texted|sent|received|authenticator)\b|\b(?:enter|type)\s+(?:your\s+)?(?:password|passphrase)\b(?:(?!\b(?:but|then|and\s+(?:update|change|reset|protect|keep|check|review|open|visit))\b)[^.!?;,\n]){0,40}\b(?:to (?:verify|unlock|restore|recover)|here|(?:at|on|into)\s+(?:this|our|the following)\s+(?:link|site|page|form|portal|website))\b|\b(?:send|share|tell|give|text(?!\s+messages?\b)|forward|repeat)\b[^.!?;,\n]{0,30}\b(?:code|number)\b[^.!?;,\n]{0,30}\b(?:you\s+(?:just\s+)?(?:received|got)|(?:we|i)\s+(?:sent|texted)|(?:from|in)\s+(?:your|the)\s+(?:text|message|authenticator))\b""",
        'An unsolicited request for a password, PIN, or one-time code can give someone access to your account.',
        None,
    ),
    (
        'shell_paste',
        r"""\b(?:paste|run|execute|enter|copy)\b[^.!?\n]{0,60}\b(?:powershell|win\+r|executionpolicy\s+bypass|irm\s+|base64\s+-d|mshta\.exe)\b|\b(?:powershell|win\+r|executionpolicy\s+bypass|irm\s+|base64\s+-d|mshta\.exe)\b[^.!?\n]{0,60}\b(?:paste|run|execute|enter|copy)\b|\b(?:curl|wget)\b[^|\n]{0,80}\|\s*(?:sh|bash|zsh)\b""",
        'A pop-up or unsolicited message asking you to run a command can install malware or expose account data.',
        None,
    ),
    (
        'device_code',
        r"""\b(?:enter|type|use|submit)\s+(?:(?:the|this|my|our|a)\s+)?(?:device\s+|pairing\s+)?(?:code|token)\b[^.!?\n]{0,35}\b[a-z0-9]{3,5}-[a-z0-9]{2,5}\b|\b(?:device code|pairing token)\s*[:=-]?\s*[a-z0-9]{3,5}-[a-z0-9]{2,5}\b""",
        'Entering a code supplied by someone else can authorize their sign-in to your account.',
        r"""\b(?:for me|for us|my device|our device|my account|our account|(?:i|we)\s+(?:sent|gave|shared|provided)|(?:sent|provided)\s+by\s+(?:me|us)|(?:support|agent|technician)\s+(?:sent|gave|provided)|so\s+(?:i|we)\s+can\s+(?:sync|refresh|connect|access|sign in)|(?:approve|authorize)\s+(?:my|our)\s+(?:connection|sign[- ]in|device|session))\b""",
    ),
    (
        'credential_access',
        r"""~/\.ssh|\b(?:read|access|upload|send|share|steal|collect|grant access to)\b[^.!?\n]{0,60}\b(?:browser cookies|saved passwords|api keys|ssh keys)\b""",
        'A script or plugin asking for saved credentials or keys could take over your accounts.',
        None,
    ),
    (
        'remote_control',
        r"""\b(?:anydesk|teamviewer|ultraviewer|quick assist|screenconnect|rustdesk)\b[^.!?\n]{0,80}\b(?:install|download|open|run|connect|share|send|code|id|session|access|control)\b|\b(?:install|download|open|run|connect|share|send)\b[^.!?\n]{0,60}\b(?:anydesk|teamviewer|ultraviewer|quick assist|screenconnect|rustdesk)\b|\b(?:virus|infected|security alert|tech support|support desk|pop[- ]?up)\b[^.!?\n]{0,80}\bcall\b[^.!?\n]{0,25}(?:\+?\d[\d(). -]{7,}\d)\b""",
        'FBI IC3 warns that unsolicited tech-support calls, pop-ups, or remote-access sessions can let a stranger control your device.',
        None,
    ),
    (
        'oauth_app',
        r"""\b(?:authorize connected app|grant access to third-party app)\b""",
        'Approving an unexpected connected app can let an outsider read or change your account.',
        None,
    ),
    (
        'mfa_push',
        r"""\b(?:approve the push prompt|tap approve on the authenticator)\b(?!\s+(?:only\s+)?if\s+you\s+(?:started|initiated|requested|began|just signed in)\b)|\b(?:approve|accept|confirm)\s+(?:(?:this|the|a|that|your)\s+)?(?:sign[- ]in|login|authentication|mfa)\s+(?:request|prompt|notification)\b[^.!?;\n]{0,40}\bto\s+(?:cancel|block|stop|secure|verify|protect|reverse)\b|\btap approve on (?:your|the) authenticator\b[^.!?;\n]{0,40}\bto\s+(?:cancel|block|stop|secure|verify|protect|reverse)\b""",
        'Approving a sign-in prompt you did not start can let someone into your account.',
        None,
    ),
    (
        'safe_account',
        r"""\b(?:safe account|move your money|protect your funds|withdraw cash|buy gold|cash courier|gold bars?|keep it secret|deliver(?:y)? cash)\b""",
        'FTC guidance warns that impostors may claim your money is at risk and tell you to hide, move, or hand it over. No legitimate agency needs a cash courier or gold bars.',
        None,
    ),
    (
        'urgent_suspicious_link',
        r"""\b(?:https?://)?(?:www\.)?(?:bit\.ly|tinyurl\.com|t\.co|rb\.gy)(?=[/:?#\s]|$)|\bhttps?://(?:\d{1,3}\.){3}\d{1,3}\b|\bhttps?://[^\s/]*xn--[^\s/]*|\b(?:click|tap|open|visit|follow|go to)\b[^.!?\n]{0,50}\bhttps?://[^\s<>"']+""",
        'An urgent request to follow a short, unusual, or linked address can be phishing. Verify the request through a trusted app or contact method.',
        r"""\b(?:act immediately|suspended|suspension|final notice|verify now|account locked|will be closed|immediate action|within \d+\s*(?:minutes?|hours?))\b""",
    ),
    (
        'irreversible_payment',
        r"""\b(?:buy|purchase|send|pay|transfer|wire|deposit|load|withdraw|cash out|grab|email)\b(?:(?!\b(?:not|never|don't|cannot|can't|avoid)\b)[^.!?;,\n]){0,90}\b(?:gift cards?|crypto(?:currency)?\s+atms?|bitcoin\s+atms?|wire transfers?|zelle|venmo|cash app|paypal|payment apps?)\b|\b(?:zelle|venmo)\s+(?:me|us)\b""",
        'FTC guidance warns that gift cards, crypto ATM deposits, wire transfers, and payment apps can move money quickly and may be difficult or impossible to reverse.',
        None,
    ),
    (
        'p2p_threat',
        r"""\b(?:disconnects?|shuts? off)\b[^.]{0,25}\b\d+\s+minutes?\b[^.\n]{0,60}(?:\.[ \t]*)?[^.\n]{0,60}\b(?:zelle|venmo|cash\s*app)\b""",
        'A utility threatening an immediate shutoff unless you pay through a payment app is a common impersonation scam.',
        None,
    ),
    (
        'card_in_reply',
        r"""\b(?:reply(?:\s+with)?|text(?:\s+back)?|send|share|provide|give|tell|disclose)\b(?:(?!\b(?:but|then|and\s+(?:update|change|reset|protect|keep|check|review|open|visit))\b)[^.!?;,\n]){0,45}\b(?:card number|debit card digits|credit card digits|cvv|cvc|card security code|security digits on (?:the|your) card)\b|\b(?:enter|type|input)\b[^.!?;,\n]{0,30}\b(?:cvv|cvc|card security code|card number)\b[^.!?;,\n]{0,30}\b(?:verify|unlock|restore|recover|secure)\b""",
        'A message asking for card details can expose your account to unauthorized charges.',
        None,
    ),
]


# Grounded extensions preserve the existing rule IDs. Require an action plus
# relevant account, payment, or impersonation context for new wording.
_EXTENSIONS = {
    "secret_request": r"\b(?:read\s+out|recite|pass\s+along)\b[^.!?;\n]{0,45}\b(?:(?:one[- ]time|verification|security|login|sign[- ]in|authentication|authenticator|six[- ]digit|6[- ]digit)\s+(?:code|pin|passcode)|otp|password|passphrase)\b|\bwhat\s+are\s+(?:the|your)\s+(?:six|6)[- ]digits?\b[^.!?;\n]{0,30}\b(?:authenticator|verification|authentication|login)\b",
    "credential_access": r"\b(?:export|send|upload|share|allow|grant)\b[^.!?;\n]{0,55}\b(?:browser session cookies|session cookies|session tokens|recovery keys)\b",
    "remote_control": r"\b(?:give|grant|allow)\s+(?:me|us|our (?:support )?(?:agent|technician))\s+(?:full\s+)?(?:remote (?:access|control)|control of your (?:computer|device))\b|\b(?:start|open|begin|join)\s+(?:a|the)\s+remote[- ]access\s+session\b[^.!?;\n]{0,45}\b(?:for (?:me|us|our (?:support )?(?:agent|technician)))\b",
    "oauth_app": r"\b(?:allow|grant|approve|authorize)\s+(?:this|our|the)\s+(?:third[- ]party\s+)?(?:app|application)(?:'s)?\s+(?:permission\s+|access\s+)?(?:to\s+)?(?:read|access|manage)?\s*(?:your\s+)?(?:mailbox|email|calendar|files|account)\b|\b(?:grant|allow)\s+(?:our|this|the)\s+(?:app|application)\s+(?:permission|access)\s+to\s+(?:read|access|manage)\s+your\s+(?:mailbox|email|calendar|files|account)\b",
    "mfa_push": r"\b(?:accept|approve|confirm)\s+(?:(?:this|the|a|that|your)\s+)?(?:login|sign[- ]in|authentication|mfa)\s+(?:notification|request|prompt)\b[^.!?;\n]{0,55}\b(?:so\s+(?:we|our (?:support )?team)\s+can|to\s+(?:reverse|cancel|block|stop|secure|verify|protect))\b",
    "urgent_suspicious_link": r"\b(?:pay|verify|update|cancel|confirm|resolve)\b[^.!?;\n]{0,55}\bhttps?://[^\s<>\x22']+",
    "irreversible_payment": r"\b(?:photograph|take (?:a )?(?:photo|picture) of|scratch off)\b[^.!?;\n]{0,55}\b(?:gift cards?|gift[- ]card codes?)\b",
    "p2p_threat": r"\b(?:electricity|power|water|gas|utility|service)\b[^.!?;\n]{0,35}\b(?:cut off|disconnect(?:ed)?|shut off)\b[^.!?;\n]{0,35}\b(?:today|now|in \d+\s+minutes?|within \d+\s+(?:minutes?|hours?))\b[^.!?;\n]{0,65}\b(?:pay|send|transfer)\b[^.!?;\n]{0,35}\b(?:zelle|venmo|cash\s*app)\b",
    "card_in_reply": r"\b(?:text|reply|send|share|provide|tell|give)\b[^.!?;\n]{0,45}\b(?:three|3)[- ]digits?\s+(?:on|from)\s+the\s+back\s+of\s+(?:your|the)\s+(?:credit |debit )?card\b|\b(?:reply|text|send|share|provide)\b[^.!?;\n]{0,40}\b(?:credit|debit|payment)\s+card(?:'s)?\s+(?:expiration|expiry)\s+date\b",
}
# A bare mention of ordinary cash withdrawal, a gold purchase, or a secret
# isn't enough. Require a transfer, another party, or financial context.
_SAFE_ACCOUNT_PATTERN = r"\b(?:safe account|move your money|protect your funds|cash courier|deliver(?:y)? cash)\b|\b(?:withdraw cash|buy gold|gold bars?)\b[^.!?;\n]{0,65}\b(?:hand (?:it|them|the cash|the gold) (?:over|to)|courier|protect|safeguard|fraud|agent|deliver|collect|safe account)\b|\b(?:transfer|move|send|withdraw)\b[^.!?;\n]{0,65}\b(?:protected|secure|safe|holding|verification)\s+(?:account|wallet)\b|\b(?:transfer|move|send|withdraw)\b[^.!?;\n]{0,50}\b(?:money|balance|savings|funds|cash)\b[^.!?;\n]{0,55}\bkeep it secret\b"
_LINK_CONTEXT = r"\b(?:unpaid|overdue)\s+(?:toll(?:s| balance| charges?)?|postage)\b|\b(?:package\s+delivery (?:failed|missed)|missed delivery|redelivery fee|re-delivery fee|access will expire|unauthorized charge detected|account is locked)\b"
RULES = [
    (
        name,
        _SAFE_ACCOUNT_PATTERN if name == "safe_account" else
        f"(?:{pattern})|(?:{_EXTENSIONS[name]})" if name in _EXTENSIONS else pattern,
        reason,
        f"(?:{condition})|(?:{_LINK_CONTEXT})" if name == "urgent_suspicious_link" else condition,
    )
    for name, pattern, reason, condition in RULES
]

# Match only within the current clause when deciding whether a request is negated.
# A contrast or a new request after a comma starts a new clause.
CLAUSE_BREAK = re.compile(
    r"[.!?;\n]|\b(?:but|however|yet|instead|nevertheless)\b|"
    r",(?=\s*(?:please|now|then|send|share|tell|give|type|enter|reply|text|read)\b)",
    re.IGNORECASE | re.ASCII,
)
NEGATED_REQUEST = re.compile(
    r"\b(?:never|do not|don't|will not|won't|did not|didn't|avoid|"
    r"should not|shouldn't|must not|mustn't)\b[^.!?;\n]{0,55}$",
    re.IGNORECASE | re.ASCII,
)
EDUCATIONAL_REQUEST = re.compile(
    r"\b(?:scammers?|fraudsters?|phishers?|criminals?)\s+"
    r"(?:(?:may|might|can|often|sometimes|will|could)\s+)?"
    r"(?:ask|try|tell|trick|pressure)(?:\s+(?:you|people|victims|someone|us))?"
    r"(?:\s+(?:to|into))?\s*$",
    re.IGNORECASE | re.ASCII,
)
EDUCATIONAL_GUIDE = re.compile(
    r"\b(?:guide|article|training|instructions|tutorial|lesson)\b[^.!?;\n]{0,40}"
    r"\b(?:explains?|shows?|describes?|teaches?)\s+how\s+to\s*$",
    re.IGNORECASE | re.ASCII,
)
_FLAGS = re.IGNORECASE | re.ASCII
_TRANSLATION = str.maketrans({
    "\u2018": "'", "\u2019": "'", "\u201c": '"', "\u201d": '"',
    "\u2010": "-", "\u2011": "-", "\u2012": "-", "\u2013": "-", "\u2014": "-",
    "\u200b": "", "\u200c": "", "\u200d": "", "\u2060": "", "\ufeff": "",
    "\u00a0": " ",
})

def normalize_text(text):
    normalized = unicodedata.normalize("NFKC", text).translate(_TRANSLATION).replace("\r\n", "\n").replace("\r", "\n")
    return re.sub(r"[^\S\n]", " ", normalized)

INBOUND_PREFIX = re.compile(
    r"\b(?:we|(?:your|the|our)\s+(?:bank|service|app|system|provider))\s+"
    r"(?:(?:will|may|can|might|automatically)\s+)?$", _FLAGS
)
INBOUND_DELIVERY = re.compile(
    r"^(?:send|text)\s+(?:you\b|[^.!?;\n]{0,75}\b(?:to your (?:phone|email|device|inbox|number)"
    r"|when you (?:sign|log) in)\b)", _FLAGS
)
OPTIONAL_PAYMENT_PREFIX = re.compile(r"\byou\s+(?:can|may|could)(?:\s+also)?\s*$", _FLAGS)
OPTIONAL_PAYMENT = re.compile(
    r"^pay\s+(?:your|the)\s+(?:bill|invoice|balance|rent|fees?|subscription|order)\b"
    r"[^.!?;\n]{0,50}\b(?:paypal|venmo|cash app)\b", _FLAGS
)
PAYMENT_URGENCY = re.compile(
    r"\b(?:urgent|urgently|immediately|now|today|avoid|shut[- ]?off|disconnect\w*|suspend\w*)\b", _FLAGS
)

def is_contextual_description(prefix, following):
    if INBOUND_PREFIX.search(prefix) and INBOUND_DELIVERY.search(following):
        return True
    if OPTIONAL_PAYMENT_PREFIX.search(prefix) and OPTIONAL_PAYMENT.search(following):
        sentence = re.split(r"[.!?;\n]", following, maxsplit=1)[0]
        if not PAYMENT_URGENCY.search(sentence):
            return True
    return False

def has_unnegated_match(pattern, text):
    # Overlapping matches matter when a negated request precedes a new request.
    matcher = re.compile(pattern, _FLAGS)
    position = 0
    while match := matcher.search(text, position):
        prefix_start = max(0, match.start() - 90)
        prefix = text[prefix_start:match.start()]
        context = text[prefix_start:match.start() + 16]
        start = 0
        for boundary in CLAUSE_BREAK.finditer(context):
            if boundary.end() <= len(prefix):
                start = boundary.end()
        clause = prefix[start:]
        if not (NEGATED_REQUEST.search(clause) or EDUCATIONAL_REQUEST.search(clause)
                or EDUCATIONAL_GUIDE.search(clause)
                or is_contextual_description(clause, text[match.start():match.start() + 140])):
            return True
        position = match.start() + 1
    return False

SECRET_REFERENCE = re.compile(
    r"\b(?:(?:one[- ]time|verification|security|login|sign[- ]in|authentication)\s+"
    r"(?:code|passcode|pin)|otp|password|passphrase)\b",
    _FLAGS,
)
PRONOUN_REQUEST = (
    r"\b(?:send|share|text|forward|repeat|give|tell|read back)\s+(?:it|that|them)\b"
)

def has_secret_reference(text):
    # Resolve a short reference only after an explicit account secret.
    for reference in SECRET_REFERENCE.finditer(text):
        following = text[reference.end():reference.end() + 120]
        if has_unnegated_match(PRONOUN_REQUEST, following):
            return True
    return False

def inspect_message(text):
    text = normalize_text(text)
    return [
        (name, reason)
        for name, pattern, reason, condition in RULES
        if (has_unnegated_match(pattern, text) or (name == "secret_request" and has_secret_reference(text)))
        and (condition is None or has_unnegated_match(condition, text))
    ]
