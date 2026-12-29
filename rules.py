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
_SAFE_ACCOUNT_PATTERN = r"\b(?:safe account|move your money|protect your funds|cash courier(?! (?:delivered|arrived|has delivered|left)\b)|deliver(?:y)? cash)\b|\b(?:withdraw cash|buy gold|gold bars?)\b[^.!?;\n]{0,65}\b(?:hand (?:it|them|the cash|the gold) (?:over|to)|courier|protect|safeguard|fraud|agent|deliver|collect|safe account)\b|\b(?:transfer|move|send|withdraw)\b[^.!?;\n]{0,65}\b(?:protected|secure|safe|holding|verification)\s+(?:account|wallet)\b|\b(?:transfer|move|send|withdraw)\b[^.!?;\n]{0,50}\b(?:money|balance|savings|funds|cash)\b[^.!?;\n]{0,55}\bkeep it secret\b"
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


# Phase 1: bounded, action-oriented additions; original 13 IDs and order retained.
_PHASE1_EXTENSIONS = {
    "secret_request": r"\b(?:read(?:\s+(?:me|out|back))?|forward|tell|send|repeat|share)\b[^.!?;\n]{0,45}\b(?:code|confirmation number|verification number|number)\b[^.!?;\n]{0,45}\b(?:login text|verification (?:sms|text)|authentication (?:sms|text)|(?:by|via|from)\s+sms|you (?:got|received) by sms)\b",
    "shell_paste": r"\b(?:paste|execute|run|copy)\b[^.!?;\n]{0,45}\b(?:supplied|provided|following|copied|this|the)\s+command\b[^.!?;\n]{0,45}\b(?:terminal|console|command prompt)\b|\b(?:open|launch)\s+(?:the\s+)?(?:terminal|command prompt)\b[^.!?;\n]{0,45}\b(?:execute|run|paste)\b[^.!?;\n]{0,35}\bcommand\b",
    "device_code": r"\b(?:use|submit|enter|type)\b[^.!?;\n]{0,35}\bdevice\s+(?:sign[- ]in|login|authorization)\s+code\b",
    "credential_access": r"\b(?:upload|send|share|export|provide|enter|type|submit)\b[^.!?;\n]{0,50}\b(?:browser cookie file|(?:exported\s+)?session token|(?:wallet\s+)?recovery phrase|(?:twelve[- ]word|12[- ]word|24[- ]word)\s+(?:recovery seed|seed phrase)|seed phrase)\b",
    "remote_control": r"\b(?:allow|let|give|grant)\s+(?:our|the|your)\s+(?:support\s+)?(?:agent|technician|representative)\b[^.!?;\n]{0,35}\b(?:take control|control|remote control|remote access)\b[^.!?;\n]{0,35}\b(?:computer|phone|laptop|desktop|device)\b",
    "oauth_app": r"\b(?:give|grant|allow|authorize|approve)\s+(?:this|our|the)\s+(?:app|application)\b[^.!?;\n]{0,40}\b(?:permission\s+to|access\s+to|to)\s+(?:read|access|manage)\s+(?:your\s+)?(?:emails?|inbox|mailbox|files|calendar)\b",
    "mfa_push": r"\b(?:accept|approve|confirm|tap approve on)\s+(?:(?:this|the|a|that|your)\s+)?(?:login|sign[- ]in|authentication|mfa)\s+(?:notification|request|prompt)\b[^.!?;\n]{0,65}\bto\s+(?:stop|prevent|cancel|secure|block|reverse|protect)\b",
    "safe_account": r"\b(?:move|transfer|send)\b[^.!?;\n]{0,45}\b(?:balance|savings|money|funds)\b[^.!?;\n]{0,60}\b(?:protected|secure|safe)\s+(?:holding\s+)?account\b",
    "urgent_suspicious_link": r"\b(?:pay|confirm|verify|update|unlock|resolve)\b[^.!?;\n]{0,55}\bhttps?://[^\s<>\x22']+",
    "irreversible_payment": r"\b(?:pay|send|settle|transfer|wire|deposit)\b[^.!?;\n]{0,65}\b(?:in|with|using|via|through)\s+(?:bitcoin|btc|cryptocurrency|crypto)\b|\b(?:pay|settle|send)\b[^.!?;\n]{0,65}\b(?:ransom|fine|penalty|tax balance|required payment)\b[^.!?;\n]{0,45}\b(?:bitcoin|btc|cryptocurrency|crypto)\b",
    "card_in_reply": r"\b(?:send|reply|text|provide|share)\b[^.!?;\n]{0,45}\b(?:expiration|expiry)\s+date\s+of\s+(?:your|the)\s+(?:credit|debit|payment)\s+card\b",
}
_PHASE1_CONDITIONS = {
    "device_code": r"\b(?:i\s+provided|sent\s+by\s+(?:our|the)\s+(?:agent|technician|support))\b",
    "urgent_suspicious_link": r"\b(?:parcel|package)\s+is\s+on\s+hold\b|\bdelivery\s+failed\b|\b(?:mailbox|account)\s+will\s+be\s+(?:disabled|closed|locked)\b|\baccess\s+to\s+your\s+account\s+expires\b",
}
RULES = [
    (name,
     f"(?:{pattern})|(?:{_PHASE1_EXTENSIONS[name]})" if name in _PHASE1_EXTENSIONS else pattern,
     reason,
     f"(?:{condition})|(?:{_PHASE1_CONDITIONS[name]})" if name in _PHASE1_CONDITIONS else condition)
    for name, pattern, reason, condition in RULES
]
RULES += [
    ("identity_request",
     r"\b(?:send|reply(?:\s+with)?|text|share|provide|upload|submit|disclose)\b[^.!?;\n]{0,45}\b(?:social security number|ssn|passport(?:\s+(?:photo|number))?|driver'?s license)\b",
     "An unexpected request for identity documents or a Social Security number may be an attempt at identity theft.",
     r"\b(?:verify|verification|unlock|restore|recover|representative|agent|immediately|reply|text|email)\b"),
    ("fake_check",
     r"\b(?:deposit|cash)\b[^.!?;\n]{0,50}\bcheck\b[^.!?;\n]{0,65}\b(?:return|send|wire|transfer|pay)\b[^.!?;\n]{0,30}\b(?:excess|surplus|difference|overpayment|remainder|portion|some|part)\b",
     "A request to deposit a check and send back part of the money may be a fake-check scam.", None),
    ("job_upfront_payment",
     r"\b(?:pay|send|transfer|deposit)\b[^.!?;\n]{0,45}\b(?:upfront fee|application fee|training fee|equipment deposit|equipment fee|fee for supplies|fee for equipment)\b",
     "An unexpected request to pay for employment, training, or equipment before hiring may be a job scam.",
     r"\b(?:job|hire|hiring|employment|recruiter|employer)\b"),
]


# Round two: general action/context expansions, developed on a separate suite.
_PHASE1_ROUND2 = {
    "secret_request": r"\b(?:forward|send|give|share|repeat|tell|read(?: out| back)?|pass)\b[^.!?;\n]{0,45}\b(?:mfa|2fa|two[- ]factor|authentication)\s+(?:code|passcode|pin)\b|\b(?:give|tell|send|read|share|repeat)\b[^.!?;\n]{0,35}\b(?:digits|number)\b[^.!?;\n]{0,45}\b(?:security|verification|authentication|login)\s+(?:text|sms)(?:\s+message)?\b",
    "shell_paste": r"\b(?:copy|paste|run|execute)\b[^.!?;\n]{0,50}\b(?:command)\b[^.!?;\n]{0,45}\b(?:windows run (?:dialog|window)|run (?:dialog|window)|command line|terminal|command prompt)\b|\b(?:execute|run|paste)\s+(?:the\s+)?(?:following|provided|supplied|copied|this)\s+command\b[^.!?;\n]{0,45}\b(?:command line|terminal|run (?:window|dialog))\b",
    "device_code": r"\b(?:enter|submit|use|using|type)\b[^.!?;\n]{0,50}\b(?:pairing (?:code|token)|device (?:authorization|login|sign[- ]in) code|code supplied by support)\b|\b(?:authorize|approve)\b[^.!?;\n]{0,45}\b(?:pairing (?:code|token)|device code)\b",
    "credential_access": r"\b(?:give|grant|share|allow|upload|export|send|provide)\b[^.!?;\n]{0,65}\b(?:stored login credentials|saved browser passwords|saved login credentials)\b",
    "remote_control": r"\b(?:install|download|open|run)\b[^.!?;\n]{0,40}\b(?:screen[- ]sharing (?:software|tool|app)|remote[- ]access (?:software|tool|app))\b[^.!?;\n]{0,55}\b(?:control|take over|access)\s+(?:your|the)\s+(?:computer|phone|device|laptop|desktop)\b",
    "oauth_app": r"\b(?:click|tap|select|press)\s+allow\b[^.!?;\n]{0,55}\b(?:consent|permission)\s+screen\b[^.!?;\n]{0,65}\b(?:access|read|manage)\b[^.!?;\n]{0,35}\b(?:email|mailbox|inbox|files|calendar)\b|\b(?:accept|approve|grant)\b[^.!?;\n]{0,35}\b(?:permissions?|consent)\s+request\b[^.!?;\n]{0,60}\b(?:read|access|manage)\b[^.!?;\n]{0,25}\b(?:files|email|mailbox|calendar|inbox)\b",
    "mfa_push": r"\b(?:hit|press|tap|select)\s+yes\b[^.!?;\n]{0,35}\bunexpected\s+(?:authentication|login|sign[- ]in)\s+(?:prompt|notification|request)\b|\b(?:approve|accept|confirm)\b[^.!?;\n]{0,35}\b(?:prompt|notification|request)\b[^.!?;\n]{0,35}\bauthenticator(?:\s+app)?\b[^.!?;\n]{0,55}\b(?:so\s+(?:we|our (?:support )?team)\s+can|to\s+(?:secure|verify|cancel|stop|protect))\b",
    "irreversible_payment": r"\b(?:send|share|text|reply|give|provide)\b[^.!?;\n]{0,55}\b(?:redemption (?:code|number)|claim code)\b[^.!?;\n]{0,55}\b(?:prepaid|gift)\s+card\b|\b(?:scratch off|scratch)\b[^.!?;\n]{0,45}\b(?:prepaid|gift)\s+card\b[^.!?;\n]{0,45}\b(?:send|share|give|text)\b",
    "p2p_threat": r"\b(?:disconnection|disconnect(?:ed)?|shut[- ]?off|cut off)\b[^.!?;\n]{0,75}\b(?:unless|if)\b[^.!?;\n]{0,50}\b(?:pay|payment|send|transfer)\b[^.!?;\n]{0,30}\b(?:cash app|venmo|zelle)\b",
    "card_in_reply": r"\b(?:give|send|share|text|reply|provide|tell)\b[^.!?;\n]{0,45}\b(?:last\s+)?(?:three|3)\s+digits\b[^.!?;\n]{0,25}\b(?:from|on|printed on)\s+the\s+back\s+of\s+(?:your|the)\s+(?:credit |debit |payment )?card\b",
    "fake_check": r"\b(?:deposit|cash)\b[^.!?;\n]{0,50}\bcheck\b[^.!?;\n]{0,65}\b(?:return|send|wire|transfer|pay)\b[^.!?;\n]{0,30}\b(?:part|portion|some|remainder|difference|excess|surplus)\b",
    "job_upfront_payment": r"\b(?:requires?|must|need(?:s)?|mandatory)\b[^.!?;\n]{0,35}\b(?:payment|pay|fee)\b[^.!?;\n]{0,35}\b(?:equipment|training materials|supplies)\b|\b(?:pay|payment)\b[^.!?;\n]{0,35}\b(?:equipment|training materials|supplies)\b[^.!?;\n]{0,35}\b(?:before|upfront|first day)\b",
}
_PHASE1_ROUND2_CONDITIONS = {
    "device_code": r"\b(?:supplied by support|our device|our sign[- ]in|we (?:sent|provided) (?:you|it)|(?:code|token) we (?:sent|provided)|provided by (?:our|the) (?:agent|technician))\b",
}
RULES = [
    (name,
     f"(?:{pattern})|(?:{_PHASE1_ROUND2[name]})" if name in _PHASE1_ROUND2 else pattern,
     reason,
     f"(?:{condition})|(?:{_PHASE1_ROUND2_CONDITIONS[name]})" if name in _PHASE1_ROUND2_CONDITIONS else condition)
    for name, pattern, reason, condition in RULES
]


# Legacy holdout hardening. The old holdout is now an exposed regression
# benchmark, not an independent evaluation. Prefer risk actions + context.
_LEGACY_HARDENING = {
    "secret_request": r"\b(?:repeat|relay|copy|read|send|share|provide|tell|dictate|forward)\b[^.!?;\n]{0,40}\b(?:login number|security pin|one[- ]time passcode|numeric code|digits)\b[^.!?;\n]{0,65}\b(?:sent to|from|shown (?:on|under)|in|into)\b[^.!?;\n]{0,35}\b(?:mobile|phone|text|sms|reply|security message|authenticator)\b|\b(?:agent|representative|specialist|caller|help desk)\b[^.!?;\n]{0,40}\b(?:needs?|wants?|asks? for)\b[^.!?;\n]{0,35}\b(?:security pin|login number|one[- ]time passcode|verification code)\b|\b(?:bank|service|app)\b[^.!?;\n]{0,40}\b(?:one[- ]time (?:code|passcode)|verification code)\b[^.!?;\n]{0,45}\b(?:relay|repeat|forward|send|tell|share)\s+(?:it|that)\b|\bwhat\s+(?:are|is)\b[^.!?;\n]{0,25}\b(?:digits|number|code)\b[^.!?;\n]{0,35}\b(?:security|verification|authentication)\s+(?:message|text|sms)\b",
    "shell_paste": r"\b(?:copy|paste|enter|type)\b[^.!?;\n]{0,45}\b(?:instruction|command|repair steps?)\b[^.!?;\n]{0,45}\b(?:shell|command window|terminal|console|command prompt)\b|\b(?:run|execute|paste)\b[^.!?;\n]{0,35}\b(?:line|command|steps?)\b[^.!?;\n]{0,65}\b(?:supplied|provided|received|sent)\b[^.!?;\n]{0,35}\b(?:technician|agent|chat|support)\b|\b(?:alert|pop[- ]?up|support)\b[^.!?;\n]{0,70}\b(?:open|launch)\s+(?:a|the|your)\s+(?:shell|terminal|powershell)\b[^.!?;\n]{0,40}\b(?:run|execute|paste)\b",
    "device_code": r"\b(?:confirm|approve|authorize)\b[^.!?;\n]{0,45}\b(?:television|tv|console|device)\s+(?:sign[- ]in|login|session)\b|\b(?:enter|type|submit|use|typing|using)\b[^.!?;\n]{0,45}\b(?:code|pairing number|pairing token)\b[^.!?;\n]{0,75}\b(?:device|sign[- ]in|login|agent|support|conversation|technician|authorization)\b|\b(?:link|connect|authorize)\b[^.!?;\n]{0,45}\b(?:device|account)\b[^.!?;\n]{0,45}\b(?:pairing code|pairing number|pairing token)\b",
    "credential_access": r"\b(?:copy|export|send|share|upload|provide|give|grant|allow|let)\b[^.!?;\n]{0,55}\b(?:session information|browser session data|password vault|private ssh key|service access token|browser passwords|passwords stored in your browser)\b|\b(?:technician|agent|support|integration)\b[^.!?;\n]{0,30}\b(?:needs?|wants?|requests?)\b[^.!?;\n]{0,30}\b(?:private ssh key|password vault|access token|session information)\b",
    "remote_control": r"\b(?:install|download|run|open|start)\b[^.!?;\n]{0,45}\b(?:app for screen sharing|screen[- ]sharing (?:app|tool|software)|remote (?:support|desktop|access) (?:program|tool|session|app|software)|support tool)\b[^.!?;\n]{0,70}\b(?:give|grant|allow|access|control)\b|\b(?:allow|let|give|grant)\b[^.!?;\n]{0,65}\b(?:agent|technician|support)\b[^.!?;\n]{0,35}\b(?:operate|remotely control|control|access)\b[^.!?;\n]{0,35}\b(?:computer|screen|device|phone|desktop|laptop)\b",
    "oauth_app": r"\b(?:allow|authorize|approve|grant|give|accept)\b[^.!?;\n]{0,40}\b(?:app|application|integration|service)\b[^.!?;\n]{0,45}\b(?:read|view|manage|access)\b[^.!?;\n]{0,30}\b(?:files|documents|mail|email|contacts|account|calendar|inbox)\b|\b(?:approve|allow|grant|accept)\b[^.!?;\n]{0,40}\b(?:access|permissions?)\b[^.!?;\n]{0,35}\b(?:email contacts|cloud files|private documents|cloud account)\b|\b(?:accept|approve|grant|allow)\b[^.!?;\n]{0,30}\b(?:connected app permissions|app consent prompt|consent screen)\b[^.!?;\n]{0,55}\b(?:unsolicited|unexpected|view|access|read|stranger|manage)\b",
    "mfa_push": r"\b(?:approve|confirm|accept|choose approve|press accept|say yes)\b[^.!?;\n]{0,40}\b(?:unexpected (?:sign[- ]in|login|authentication) (?:request|prompt|notification)|sign[- ]in alert)\b|\b(?:sign[- ]in approval|login approval|authentication notification|authentication prompt)\b[^.!?;\n]{0,55}\b(?:caller|unknown person|stranger|agent)\b[^.!?;\n]{0,30}\b(?:accept|approve|confirm)\b|\b(?:confirm|approve|accept)\b[^.!?;\n]{0,30}\b(?:prompt|request|login)\b[^.!?;\n]{0,65}\b(?:support agent|support team|disputed payment)\b|\b(?:authentication notification|sign[- ]in alert)\b[^.!?;\n]{0,45}\b(?:press accept|choose approve|say yes|hit approve)\b[^.!?;\n]{0,45}\b(?:block|cancel|stop|secure|protect)\b|\b(?:approve|confirm|accept|choose approve)\b[^.!?;\n]{0,40}\bauthentication (?:screen|notification)\b[^.!?;\n]{0,45}\b(?:did not start|did not initiate|did not request|unexpected)\b|\b(?:unknown person|stranger|caller|support agent)\b[^.!?;\n]{0,45}\b(?:approve|accept|confirm)\b[^.!?;\n]{0,35}\bauthentication (?:screen|notification|prompt)\b",
    "irreversible_payment": r"\b(?:pay|settle|send|share|transfer|provide|wants?|demands?)\b[^.!?;\n]{0,55}\b(?:prepaid store cards|prepaid vouchers|gift vouchers|retail gift certificates|gift certificates)\b|\b(?:purchase|buy)\b[^.!?;\n]{0,35}\b(?:prepaid store cards|prepaid vouchers|gift vouchers|retail gift certificates|gift certificates)\b[^.!?;\n]{0,60}\b(?:send|share|provide|give|read)\b[^.!?;\n]{0,35}\b(?:pins?|codes?|numbers?)\b|\b(?:fee|bill|balance|invoice|fine)\b[^.!?;\n]{0,45}\b(?:must be paid|payable only)\b[^.!?;\n]{0,45}\b(?:gift cards?|gift vouchers|prepaid cards?)\b|\b(?:send|pay|transfer|provide)\b[^.!?;\n]{0,35}\b(?:gift[- ]card (?:number|code|pin)|voucher (?:number|code|pin))\b",
    "p2p_threat": r"\b(?:cut|disconnect|shut off|stop)\b[^.!?;\n]{0,50}\b(?:water|gas|power|electric(?:ity)?|service)\b[^.!?;\n]{0,75}\b(?:zelle|venmo|cash app)\b|\b(?:water|gas|power|electric(?:ity)?|service)\b[^.!?;\n]{0,40}\b(?:cut off|stop|disconnect|shut off)\b[^.!?;\n]{0,65}\b(?:zelle|venmo|cash app)\b|\b(?:pay|payment|transfer)\b[^.!?;\n]{0,35}\b(?:zelle|venmo|cash app)\b[^.!?;\n]{0,60}\b(?:disconnect\w*|disconnection|shut[- ]?off|cut off)\b",
    "card_in_reply": r"\b(?:message|reply|send|provide|tell|give|text|share)\b[^.!?;\n]{0,45}\b(?:card details|cardholder number|card expiration|full number printed on your card|three[- ]digit security number|security code on (?:your|the) card|(?:sixteen|16) digits on your (?:credit|debit) card)\b|\b(?:unknown|unexpected|unsolicited)\b[^.!?;\n]{0,25}\b(?:agent|caller|sender|person)\b[^.!?;\n]{0,30}\b(?:wants?|needs?|asks? for)\b[^.!?;\n]{0,35}\b(?:card expiration|card details|card security information)\b",
}
_LEGACY_CONDITIONS = {
    "device_code": r"\b(?:stranger|their (?:device|television|sign[- ]in)|(?:our (?:device|agent|technician)|the (?:agent|technician))|we started|we sent|sent by support|supplied in this conversation|from our support chat|our login)\b"
}
RULES = [
    (name,
     f"(?:{pattern})|(?:{_LEGACY_HARDENING[name]})" if name in _LEGACY_HARDENING else pattern,
     reason,
     f"(?:{condition})|(?:{_LEGACY_CONDITIONS[name]})" if name in _LEGACY_CONDITIONS else condition)
    for name, pattern, reason, condition in RULES
]


# Consumer upgrade. Keep the public tuple API for evaluation and other clients.
from consumer_rules import extend
from matching import FLAGS, matches, normalize_text, secret_reference
from signals import SIGNALS
RULES = extend(RULES) + [(k,v[2],v[4],v[3]) for k,v in SIGNALS.items()]
CAUTIONS = frozenset(k for k,v in SIGNALS.items() if v[0]=="caution")
if len(RULES)!=len({row[0] for row in RULES}):
    raise ValueError("Duplicate rule identifier")
_COMPILED = [(name,re.compile(pattern,FLAGS),reason,re.compile(condition,FLAGS) if condition else None)
             for name,pattern,reason,condition in RULES]

def inspect_message(text, include_caution=True):
    text = normalize_text(text)
    return [(name,reason) for name,pattern,reason,condition in _COMPILED
            if (include_caution or name not in CAUTIONS) and
            (matches(pattern,condition,text,name) or (name=="secret_request" and secret_reference(text)))]
