"""ScamSnag's local text-rule engine."""

import re

RULES = [
    (
        "share_otp",
        r"\b(?:read back|text us|send us|tell us)\b[^.]{0,40}\b(?:6-digit|one-time|verification)\s+(?:code|pin)\b",
        "Real banks and services never ask you to read, text, or send back a one-time code or PIN.",
    ),
    (
        "shell_paste",
        r"\b(?:powershell|win\+r|executionpolicy\s+bypass|irm\s+|base64\s+-d|mshta\.exe)\b|\b(?:curl|wget)\b[^|\n]{0,80}\|\s*(?:sh|bash|zsh)\b",
        "Legitimate app updates never ask you to paste a Terminal/PowerShell line or pipe a download straight into a shell.",
    ),
    (
        "device_code",
        r"\b(?:enter code|pairing token|device code|type code)\b[^.]{0,20}\b[a-z0-9]{3,5}-[a-z0-9]{2,5}\b|\bdevicelogin\b",
        "Entering someone else's device-login code hands them direct access to your real account.",
    ),
    (
        "credential_access",
        r"~/\.ssh|\b(?:browser cookies|saved passwords|api keys)\b",
        "Skip plugins or scripts that ask to read SSH keys, browser cookies, saved passwords, or API keys.",
    ),
    (
        "remote_control",
        r"\b(?:anydesk|teamviewer|screenconnect|rustdesk)\b[^.]{0,60}\b(?:id|code|session number)\b",
        "Never install a remote-control tool or share its session ID with someone who contacted you first.",
    ),
    (
        "oauth_app",
        r"\b(?:authorize connected app|grant access to third-party app)\b",
        "Approving an unexpected connected app lets outsiders read your real account without needing your password.",
    ),
    (
        "mfa_push",
        r"\b(?:approve the push prompt|tap approve on the authenticator)\b",
        "Approving a surprise sign-in prompt lets the attacker in—it does not block them.",
    ),
    (
        "gift_card",
        r"\bgift cards?\b[^.]{0,60}\b(?:photo|photos|back|backs|code|codes|claim numbers?)\b",
        "No real boss, agency, or support desk asks you to buy gift cards and send the numbers.",
    ),
    (
        "p2p_threat",
        r"\b(?:disconnects?|shuts? off)\b[^.]{0,25}\b\d+\s+minutes?\b[^.\n]{0,60}(?:\.[ \t]*)?[^.\n]{0,60}\b(?:zelle|venmo|cash\s*app)\b",
        "Utilities do not threaten same-hour shutoffs paid through Zelle, Venmo, or Cash App.",
    ),
    (
        "card_in_reply",
        r"\b(?:reply|text back)\b[^.]{0,30}\b(?:card number|debit card digits|credit card digits)\b|\bcvv\b",
        "Never reply to a text or email with your card digits, expiration date, or CVV.",
    ),
]


def inspect_message(text):
    return [
        (name, reason)
        for name, pattern, reason in RULES
        if re.search(pattern, text, re.IGNORECASE)
    ]
