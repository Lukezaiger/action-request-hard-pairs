"""Additional ScamSnag warning and caution signals. AGPL-3.0-or-later."""
# Each signal carries its own explanation. The actual checking code sees only
# message text. A caution prompts verification where intent is uncertain.
PHONE = r"(?:\+?\d[\d(). -]{5,22}\d)\b"
SIGNALS = {
 "callback_impersonation": (
    "warning", "A number supplied in an alert",
    r"\b(?:call|dial|contact|phone|reach|speak (?:to|with))\b[^.!?;\n]{0,64}" + PHONE,
    r"\b(?:fraud (?:alert|prevention|desk|department|team|protection)|(?:unauthori[sz]ed|suspicious|pending) (?:charge|purchase|transaction|transfer|wire|activity)|"
    r"dispute (?:a |the |this |your )?charge|cancel (?:and |your |the )?(?:claim|subscription|order|payment)|claim (?:your )?(?:full )?refund|auto[- ]?(?:renew\w*|debit)|virus|infected|security alert|spyware|deactivation|"
    r"(?:arrest|bench|civil|outstanding) warrant|jury duty|arrest|legal (?:action|proceedings)|social security (?:suspension|suspended))\b",
    "An alarming message can steer you to someone posing as support.",
    "Use the number on your card or a bill you already have. Avoid the number in this message."),
 "task_scam": (
    "warning", "Work or earnings tied to a deposit",
    r"\b(?:recharge|top[- ]?up|deposit|send|pay|put in)\b[^.!?;\n]{0,80}\b(?:unlock|release|complete|withdraw|claim|activate)\b[^.!?;\n]{0,35}\b(?:tasks?|payout|earnings|commission|withdrawal)\b|"
    r"\b(?:app optimization|product boosting|boost (?:\w+ )?ratings|liking (?:products|videos)|rating (?:products|apps))\b"
    r"[^!?\n]{0,105}\b(?:paid daily|usdt|usdc|telegram|whatsapp|commission|earn|per day|daily)\b",
    None, "Paid clicks, ratings or tasks can lead to demands for money to unlock earnings.",
    "Keep your money. Verify the company through its own hiring site."),
 "qr_kiosk_payment": (
    "warning", "Payment by QR code or crypto kiosk",
    r"\b(?:scan(?:ning)?|use|using|show|present)\b[^.!?\n]{0,45}\bqr(?: code)?\b",
    r"\b(?:bitcoin|crypto|btc|coin ?depot|coin ?star|warrant|bail|arrest|crypto kiosk|pay (?:the |your )?fine)\b",
    "A payment QR code may direct money to a stranger's wallet.",
    "Do not scan it. Verify the payment with the organization through a known contact."),
 "government_threat": (
    "warning", "Threat of government action",
    r"\b(?:press|dial|select) (?:one|\d{1,2})\b|\b(?:contact|call|speak to) (?:an? |the )?(?:officer|deputy|federal agent|investigator)\b",
    r"\b(?:arrest|warrant|jury duty|legal (?:action|enforcement)|money laundering|social security (?:number )?(?:is |has been )?suspended)\b",
    "A threat of arrest or suspension can pressure you to follow an impostor's instructions.",
    "End the call or conversation. Look up the agency's public number yourself."),
 "recovery_fee": (
    "warning", "Upfront charge to recover money",
    r"\b(?:up[- ]?front|retainer|processing|tracing|recovery|flat|advance|administrative) (?:\$\d+ )?(?:retainer )?(?:charge|fee|deposit)\b",
    r"\b(?:recover (?:your |the )?(?:money|funds|assets|crypto|losses)|trace .{0,35}(?:wallet|funds|assets)|lost .{0,38}(?:broker|scam|crypto)|asset recovery)\b",
    "Someone offering to recover a loss for an advance fee may be targeting you again.",
    "Do not pay in advance. Contact your bank or the original payment provider directly."),
 "investment_pitch": (
    "warning", "A promised investment return",
    r"\b(?:guaranteed|risk[- ]free|no risk|double (?:your|the))\b[^.!?;\n]{0,60}\b(?:profit|money|return|payout|arbitrage|crypto|usdt|bitcoin|investment)s?\b",
    r"\b(?:withdraw|deposit|invest|transfer|earn|trading|trade|crypto|btc|put in|send)\b",
    "A promise of easy or guaranteed investment returns is a warning sign.",
    "Do not transfer money based on a message. Check the offer independently."),
 "rental_deposit": (
    "warning", "Payment before seeing a rental",
    r"\b(?:wire|transfer|venmo|zelle|send)\b[^.!?;\n]{0,50}\b(?:rent|rental|security|holding) deposit\b",
    r"\b(?:can't show|cannot show|unable to show|before (?:a )?(?:viewing|tour|seeing)|mail .{0,18}keys|ship .{0,18}keys|out of (?:town|the country))\b",
    "Someone is asking for a deposit while limiting your ability to inspect the rental.",
    "See the rental and verify the owner's right to rent it before you pay."),
 "emergency_pressure": (
    "warning", "Secrecy around an emergency payment",
    r"\b(?:pay|get|withdraw|send|wire|transfer|bring)\b[^.!?;\n]{0,45}(?:\$\d|\b(?:cash|money|bail|bond)\b)",
    r"\b(?:don't tell|do not tell|keep (?:this|it) (?:between us|secret)|tell no one|don't call (?:mom|dad|the police))\b",
    "A request for money and secrecy can stop you from checking the story.",
    "Call the person on a number you already know. Check with another trusted person before paying."),
 "recruit_download": (
    "warning", "Software requested during hiring",
    r"\b(?:install|download|run|open)\b[^!?\n]{0,118}(?:\.(?:exe|apk|msi|dmg|scr)\b|remote[- ]access (?:tool|app))",
    r"\b(?:interview|hiring|hired|candidate|job offer|recruiter|onboarding|resume)\b",
    "Unverified recruiting messages can lead you to install harmful software.",
    "Skip the download. Reach the employer through its public website to check the request."),
 "platform_migration": (
    "caution", "Request to switch messaging apps",
    r"\b(?:add me|move (?:to|our chat)|switch to|message (?:me|us|our)|reach out|connect with)\b[^.!?\n]{0,48}\b(?:whatsapp|telegram|signal|viber)\b",
    r"\b(?:confidential|for security|isn't secure|agent|recruiter|hiring|job|commission|paid|federal|chief of staff|earn|bonus|remote role)\b",
    "Moving a conversation to another app can make the original sender harder to verify.",
    "Confirm the person or job independently before you share anything."),
 "wrong_number_rapport": (
    "caution", "A stranger wants to keep chatting",
    r"\b(?:wrong (?:number|person)|misdialed|texted the wrong|mistaken number)\b[^\n]{0,125}"
    r"\b(?:seem (?:very |really |so )?(?:nice|helpful|friendly|kind|polite)|what(?:'s| is) your name|where are you from|get to know|stay in touch|fate|destiny|chat on)\b",
    None, "A friendly exchange after a wrong number can be innocent or the start of a longer scam.",
    "Keep personal and financial details private and take your time."),
 "unverified_payment": (
    "caution", "An unexpected personal payment",
    r"\b(?:apple pay|cash app|paypal|venmo|zelle|send|wire|lend) (?:me|us) (?:an? )?(?:\$\s?\d|\d+ (?:dollars|bucks))",
    r"\b(?:stranded|lost my phone|card (?:was |got )?declined|emergency|new number|different number|locked out)\b",
    "A personal message can come from someone impersonating a friend or relative.",
    "Call them using the number you already have before sending money."),
 "unexpected_media": (
    "caution", "A personal photo or video link",
    r"\b(?:photo|picture|video|clip|footage)s? (?:of you|with you|featuring you)\b"
    r"[^\n]{0,110}\b(?:https?://|(?:[a-z0-9]{1,36}-){1,5}[a-z0-9]{1,36}\.(?:com|net|org|info|vip|xyz|top)\b|bit\.ly/)",
    r"\b(?:embarrassing|leaked|private|exposed|tagged|is this you|someone (?:posted|uploaded|shared))\b",
    "A surprising photo or video claim can tempt you to sign into a fake page.",
    "Open the app on your own to look for the post. Do not enter a password through the link."),
 "incomplete_message": (
    "caution", "Part of the message may be missing",
    r"\[(?:truncated|message cut off|incomplete)\]|\b(?:details|message|content) *: *\.\.\. *$", None,
    "The missing part might contain an important request.",
    "Check the complete text if available. Avoid opening a link to see the rest."),
}


from sms_rules import SMS_SIGNALS
SIGNALS.update(SMS_SIGNALS)
