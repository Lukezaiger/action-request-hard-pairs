import re

# Copyright (c) 2026 Lucas Zaiger. Licensed under AGPL-3.0-or-later (code) and CC-BY-SA-4.0 (practice examples & educational text).


RULES = [
    (
        "share_otp",
        r"\b(?:read back|text us|send us|tell us)\b[^.]{0,40}\b(?:6-digit|one-time|verification)\s+(?:code|pin)\b",
        "A caller or message asking you to repeat a one-time code may be trying to sign in as you.",
        None,
    ),
    (
        "secret_request",
        r"\b(?:send|share|tell|give|provide|repeat|forward|text|reply with|disclose)\b[^.!?\n]{0,60}\b(?:otp|one[- ]time (?:code|passcode)|verification code|security code|login code|passcode|password|passphrase|pin)\b|\b(?:enter|type)\s+(?:your\s+)?(?:password|passphrase)\b",
        "An unsolicited request for a password, PIN, or one-time code can give someone access to your account.",
        None,
    ),
    (
        "shell_paste",
        r"\b(?:paste|run|execute|enter|copy)\b[^.!?\n]{0,60}\b(?:powershell|win\+r|executionpolicy\s+bypass|irm\s+|base64\s+-d|mshta\.exe)\b|\b(?:powershell|win\+r|executionpolicy\s+bypass|irm\s+|base64\s+-d|mshta\.exe)\b[^.!?\n]{0,60}\b(?:paste|run|execute|enter|copy)\b|\b(?:curl|wget)\b[^|\n]{0,80}\|\s*(?:sh|bash|zsh)\b",
        "A pop-up or unsolicited message asking you to run a command can install malware or expose account data.",
        None,
    ),
    (
        "device_code",
        r"\b(?:enter code|pairing token|device code|type code)\b[^.]{0,20}\b[a-z0-9]{3,5}-[a-z0-9]{2,5}\b|\bdevicelogin\b",
        "Entering a code supplied by someone else can authorize their sign-in to your account.",
        None,
    ),
    (
        "credential_access",
        r"~/\.ssh|\b(?:read|access|upload|send|share|steal|collect|grant access to)\b[^.!?\n]{0,60}\b(?:browser cookies|saved passwords|api keys|ssh keys)\b",
        "A script or plugin asking for saved credentials or keys could take over your accounts.",
        None,
    ),
    (
        "remote_control",
        r"\b(?:anydesk|teamviewer|ultraviewer|quick assist|screenconnect|rustdesk)\b[^.!?\n]{0,80}\b(?:install|download|open|run|connect|share|send|code|id|session|access|control)\b|\b(?:install|download|open|run|connect|share|send)\b[^.!?\n]{0,60}\b(?:anydesk|teamviewer|ultraviewer|quick assist|screenconnect|rustdesk)\b|\b(?:virus|infected|security alert|tech support|support desk|pop[- ]?up)\b[^.!?\n]{0,80}\bcall\b[^.!?\n]{0,25}(?:\+?\d[\d(). -]{7,}\d)\b",
        "FBI IC3 warns that unsolicited tech-support calls, pop-ups, or remote-access sessions can let a stranger control your device.",
        None,
    ),
    (
        "oauth_app",
        r"\b(?:authorize connected app|grant access to third-party app)\b",
        "Approving an unexpected connected app can let an outsider read or change your account.",
        None,
    ),
    (
        "mfa_push",
        r"\b(?:approve the push prompt|tap approve on the authenticator)\b",
        "Approving a sign-in prompt you did not start can let someone into your account.",
        None,
    ),
    (
        "safe_account",
        r"\b(?:safe account|move your money|protect your funds|withdraw cash|buy gold|cash courier|gold bars?|keep it secret|deliver(?:y)? cash)\b",
        "FTC guidance warns that impostors may claim your money is at risk and tell you to hide, move, or hand it over. No legitimate agency needs a cash courier or gold bars.",
        None,
    ),
    (
        "urgent_suspicious_link",
        r"(?:https?://)?(?:www\.)?(?:bit\.ly|tinyurl\.com|t\.co|rb\.gy)\b|https?://(?:\d{1,3}\.){3}\d{1,3}\b|https?://[^\s/]*xn--[^\s/]*",
        "CISA warns that urgent threats paired with shortened or unusual links are common phishing tactics; the destination may impersonate a real service.",
        r"\b(?:act immediately|suspended|suspension|final notice|verify now|account locked|will be closed|immediate action|within \d+\s*(?:minutes?|hours?))\b",
    ),
    (
        "irreversible_payment",
        r"\b(?:gift cards?|crypto(?:currency)?\s+atms?|bitcoin\s+atms?|wire transfers?|zelle|venmo|cash app|paypal|payment apps?)\b",
        "FTC guidance warns that gift cards, crypto ATM deposits, wire transfers, and payment apps can move money quickly and may be difficult or impossible to reverse.",
        r"\b(?:buy|purchase|send|pay|transfer|wire|deposit|load|withdraw|cash out|grab|email)\b",
    ),
    (
        "p2p_threat",
        r"\b(?:disconnects?|shuts? off)\b[^.]{0,25}\b\d+\s+minutes?\b[^.\n]{0,60}(?:\.[ \t]*)?[^.\n]{0,60}\b(?:zelle|venmo|cash\s*app)\b",
        "A utility threatening an immediate shutoff unless you pay through a payment app is a common impersonation scam.",
        None,
    ),
    (
        "card_in_reply",
        r"\b(?:reply|text back)\b[^.]{0,30}\b(?:card number|debit card digits|credit card digits)\b|\bcvv\b",
        "A message asking for card details can expose your account to unauthorized charges.",
        None,
    ),
]


NEGATED_REQUEST = re.compile(
    r"\b(?:never|do not|don't|will not|won't|did not|didn't|avoid)\b[^.!?;\n]{0,55}$",
    re.IGNORECASE,
)


def has_unnegated_match(pattern, text):
    for match in re.finditer(pattern, text, re.IGNORECASE):
        start = max(
            text.rfind(".", 0, match.start()),
            text.rfind("!", 0, match.start()),
            text.rfind("?", 0, match.start()),
            text.rfind(";", 0, match.start()),
            text.rfind("\n", 0, match.start()),
        ) + 1
        if not NEGATED_REQUEST.search(text[start:match.start()]):
            return True
    return False


def inspect_message(text):
    return [
        (name, reason)
        for name, pattern, reason, condition in RULES
        if has_unnegated_match(pattern, text)
        and (condition is None or has_unnegated_match(condition, text))
    ]
