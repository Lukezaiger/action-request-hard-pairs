"""Additional signals for ScamSnag. AGPL-3.0-or-later. See CREDITS.md.

Keep actions near the thing a sender asks for. The matcher also checks
negation at the start of each action and limits the scope of conditions.
"""
# Extend the public and earlier candidate rules, keeping the original IDs.
MORE = {
    "secret_request": (
        r"\b(?:send|give|tell|read|text|forward|share|repeat|relay)\b[^.!?;\n]{0,30}\b(?:code|digits|number)\b"
        r"[^.!?;\n]{0,28}\b(?:(?:we|i) (?:just |recently )?(?:sent|texted|emailed)|you (?:just )?(?:got|received))\b|"
        r"\b(?:reply|respond|forward|message (?:me|us)|email (?:me|us)|read (?:back|out|to|me|us)|relay)\b[^.!?;,\n]{0,58}"
        r"\b(?:verification|recovery|login|one[- ]time|security|access|confirmation|authentication|2fa|mfa) (?:code|pin|passcode)\b|"
        r"\b(?:i|we|the (?:caller|agent)) (?:need|needs|require|requires|must have) (?:the|your) "
        r"(?:login|verification|security|authentication|one[- ]time|recovery) (?:code|pin|passcode)\b|"
        r"\bwhat (?:are|were) (?:the|your) (?:digits|numbers?)\b[^.!?;\n]{0,40}\b(?:login|security|verification) (?:text|sms)\b"
    ),
    "shell_paste": r"\b(?:paste|run|execute|copy)\b[^.!?;\n]{0,35}\b(?:terminal|shell|console) (?:command|instruction)\b[^.!?;\n]{0,65}\b(?:pop[- ]?up|supplied|support|provided|technician|caller|verify|unlock)\b",
    "device_code": r"\b(?:enter|type|submit|use)\b[^.!?;\n]{0,40}\b(?:code|token|pin) (?:that )?(?:i|we|our agent) (?:just )?(?:sent|provided|gave|shared)\b",
    "credential_access": (
        r"\b(?:send|share|give|grant|upload|export|copy|provide|collect)\b[^.!?;\n]{0,60}"
        r"\b(?:ssh private keys?|private ssh keys?|browser sessions?|session cookies?|private (?:access|api) keys?|auth tokens?)\b"
    ),
    "remote_control": (
        r"\b(?:install|download|open|run)\b[^.!?;\n]{0,35}\b(?:remote[- ](?:control|support|access)|screen[- ]sharing) (?:app|software|program|tool)\b"
        r"[^.!?;\n]{0,90}\b(?:fix|refund|billing|give|control|session (?:id|code)|support agent|technician|access your)\b|"
        r"\b(?:let|allow|give|grant)\b[^.!?;\n]{0,35}\b(?:take (?:full )?control of|control|operate|remote access to) (?:the|your|my) (?:screen|pc|computer|device|phone)\b"
    ),
    "oauth_app": (
        r"\b(?:connect|approve|authorize)\b[^.!?;\n]{0,32}\b(?:app|extension|service)\b[^.!?;\n]{0,75}\b(?:access to|read|manage) (?:your )?(?:mailbox|files|email|calendar)\b|"
        r"\b(?:accept|grant|approve)\b[^.!?;\n]{0,24}\bpermission request\b[^.!?;\n]{0,45}\b(?:unknown|unfamiliar|unverified|unexpected)\b"
    ),
    "mfa_push": (
        r"\b(?:approve|accept|confirm|press yes|tap yes)\b[^.!?;\n]{0,42}\b(?:login|sign[- ]in|mfa|authentication) (?:approval|notification|prompt|request)\b"
        r"[^.!?;\n]{0,48}\b(?:for (?:me|us)|support team|agent|to (?:protect|cancel|stop|reverse|secure|block))\b"
    ),
    "safe_account": (
        r"\b(?:transfer|move|send|deposit)\b[^.!?;\n]{0,85}\b(?:protected|safe|secure|security|safekeeping) (?:vault |escrow |reserve )?(?:account|wallet)\b|"
        r"\b(?:mail|take|deliver|hand|withdraw|leave|collect)\b[^.!?;\n]{0,60}\b(?:cash|money|gold|savings)\b[^.!?;\n]{0,60}\b(?:courier|safekeeping|investigator|federal agent)\b"
    ),
    "irreversible_payment": (
        r"\b(?:pick up|obtain|grab|order|buy|purchase|load)\b[^.!?;\n]{0,55}\b(?:gift|prepaid|reloadable|vanilla|store) cards?\b[^.!?\n]{0,110}\b(?:scratch|text|photograph|send|codes?|pins?|numbers?|backs?)\b|"
        r"\b(?:read|pass|relay|send|share|message|text|email)\b[^.!?;\n]{0,50}\b(?:gift[- ]card|voucher) (?:claim |redemption )?(?:numbers?|codes?|pins?)\b|"
        r"\b(?:pay|send|transfer|deposit|load|wire|settle|recharge|top[- ]?up)\b[^.!?;\n]{0,68}"
        r"\b(?:bitcoin atm|crypto (?:atm|kiosk|wallet)|prepaid voucher|moneypak|usdt|usdc|bitcoin|btc|ethereum)\b"
    ),
    "p2p_threat": (
        r"\b(?:power|water|gas|utility|electricity)\b[^.!?;\n]{0,70}\b(?:cash app|venmo|zelle)\b[^.!?;\n]{0,55}\b(?:shut[- ]?off|disconnect\w*|cut off)\b"
    ),
    "card_in_reply": (
        r"\b(?:send|share|tell|read|message|text|give|reply with)\b[^.!?;\n]{0,45}\b(?:numbers?|digits|details|security code) "
        r"(?:printed )?(?:on|from|of) (?:your|the) (?:payment |credit |debit )?card\b"
    ),
    "identity_request": r"\b(?:submit|provide|send|give|enter|confirm|reply with|email|upload|text)\b[^.!?;\n]{0,55}\b(?:routing (?:and account )?number|bank account (?:details|number)|tax id|voided check|login details|login credentials)\b",
    "fake_check": (
        r"\b(?:send|mail|issue|receive|deposit|cash|pay)\b[^.!?;\n]{0,48}\b(?:check|cheque)\b"
        r"[^.!?;\n]{0,95}\b(?:(?:buy|purchase|pay for|order)\b[^.!?;\n]{0,55}\b(?:computer|supplies|laptop|equipment|printer|vendor|software)|"
        r"(?:pay|send|wire|zelle|venmo|transfer)\b[^.!?;\n]{0,40}\b(?:back|balance|difference|supplier|remainder|vendor))\b"
    ),
}

# Indirect requests and a second sentence can supply the missing action.
MORE["secret_request"] += (
    r"|\b(?:with|need|require) your (?:pin|password|passcode|verification code)\b[^!?\n]{0,82}"
    r"\b(?:what (?:is it|is the code|is your pin)|tell me|share it|send it|read it)\b"
)
MORE["irreversible_payment"] += (
    r"|\b(?:buy|purchase|pick up|obtain|load)\b[^.!?;\n]{0,45}\b(?:prepaid|gift|store) cards?\b"
    r"[^!?\n]{0,68}\b(?:read|text|share|give|send|forward|relay) (?:me |us )?(?:the |their )?(?:codes?|numbers?|pins?)\b"
)
MORE["fake_check"] += (
    r"|\b(?:transfer|send|wire|forward|return)\b[^.!?;\n]{0,32}\b(?:balance|excess|difference|part|rest|portion|remainder)\b"
    r"[^.!?;\n]{0,32}\b(?:check|cheque)\b[^.!?;\n]{0,45}\b(?:vendor|supplier|courier|agent|back|another account)\b"
)

# A domain alone cannot authenticate a sender. Look for an instruction plus
# consequences or an account/delivery problem in nearby text.
SHORT = r"(?:bit\.ly|tinyurl\.com|t\.co|rb\.gy|t\.ly|ow\.ly|is\.gd|cutt\.ly|shorturl\.at|rebrand\.ly|qrco\.de|lnkd\.in)"
HOST = (r"(?:https?:/{1,2}[^\s<>\"']{2,180}|" + SHORT +
        r"(?=[/:?#\s]|$)|(?:[a-z0-9][a-z0-9-]{0,62}\.){1,5}"
        r"(?:com|org|net|us|me|co|info|io|de|fr|es|uk|top|vip|cc|icu|xyz|shop|click|buzz|cfd|sbs|loan|work|live|site|online|link|app|help|support|invalid|tk|in|au|ca|za|nz|ng)\b)")
LINK_VERB = (r"(?:click|tap|open|visit|follow|go to|pay|verify|update|cancel|confirm|resolve|settle|claim|track|submit|"
             r"unlock|sign in|log in|sign|secure|restore|renew|reactivate|complete|install|download|enter|validate|"
             r"actualice|confirme|verifique|pague|cancele|ingresando|commandez|confirmez|payez|bezahlen|bestätigen)")
MORE["urgent_suspicious_link"] = (
    r"\b" + LINK_VERB + r"\b[^.!?;\n]{0,100}(?<![a-z0-9@])" + HOST +
    r"|\b" + SHORT + r"(?=[/:?#\s]|$)|"
    r"\b(?:toll|delivery|postage|shipping|redelivery|invoice|unpaid balance|account (?:blocked|locked))\b"
    r"[^.!?;\n]{0,50}\b(?:https?://|www\.)[^\s]{2,150}"
)
CONTEXT = {
    "device_code": r"\b(?:my session|our session|our agent|we supplied|i supplied|we texted|i texted)\b",
    "identity_request": r"\b(?:refund|rebate|wire transfer|claim|deposit|payroll|tax|payment|appeal|benefits?|re-?issue|routing number|account number|login details)\b",
    "urgent_suspicious_link": (
        r"\b(?:within \d+ ?(?:minutes?|hours?|hrs?)|by midnight|due today|expires? (?:today|tonight|soon|in \d+ hours?)|late fee|penalt(?:y|ies)|"
        r"registration hold|avoid (?:a )?(?:fine|fee|suspension|return|forfeiture)|unclaimed (?:refund|credit)|"
        r"outstanding (?:toll|postage|delivery)|(?:delivery|shipping|redelivery|customs) (?:fee|charge|failed|issue|exception|hold)|"
        r"incomplete (?:street )?(?:number|address)|billing (?:attempt|payment) failed|payment (?:failed|declined)|"
        r"(?:bank|account|id|profile|portal|access|card|wallet) (?:is |has been |will be )?(?:locks?|locked|suspended|restricted|disabled|terminated|frozen)|"
        r"unauthorized (?:access|sign[- ]in|transaction)|unrecognized (?:device|ip|login)|login (?:details|credentials)|"
        r"(?:sign|log in|verify|authenticate) (?:in )?(?:with|using) (?:your |the )?[^.!?;\n]{0,38}credentials|"
        r"(?:will be|permanently) (?:wiped|unpublished|deleted|deactivated)|(?:ssn|routing number|fsa id|security alert|infected|spyware)|"
        r"shipping verification|gift card|(?:claim|collect|redeem) (?:your |a )?(?:free |cash )?(?:prize|reward|winnings)|"
        r"no pudo ser entregado|evitar su devoluci[oó]n|acceso no autorizado|no reconoce esta operaci[oó]n|"
        r"frais de livraison|carte .{0,22}expiration|nicht zugestellt|zollgebühren)\b"
    ),
}
# Original public IDs and the earlier candidate IDs keep their order.
def extend(rules):
    def either(old, extra):
        return f"(?:{old})|(?:{extra})" if extra and old else old or extra
    return [(name, either(pattern, MORE.get(name)), reason, either(condition, CONTEXT.get(name)))
            for name,pattern,reason,condition in rules]

