"""SMS cues extracted from action and context. No address lookups. AGPL-3.0-or-later."""
from consumer_rules import HOST

# Each rule needs both a request or route and a nearby reason for concern.
# Labels, dataset placeholders, product names and exact amounts are not features.
WEB = r"(?<![a-z0-9@._-])(?:" + HOST + r"|www\.[a-z0-9-]{2,63}\.[a-z]{2,16}\b)"
CLICK = (r"\b(?:(?:click|tap|follow|open|visit|use|access|go to|log ?in|sign in|check|confirm|verify|update|validate|"
         r"unlock|pay|renew|reactivate|cancel|redeem|claim|reschedule|apply|fill in|submit|complete|download)"
         r"(?: (?:on|at|in|using|via|through|to|from|the|this|your|a|below|following|secure|given|our|attached)){0,5}"
         r" (?:link|website|url|here|form|portal|page|below)|click|tap here|reply [\"']?y)\b")
# A request can be explicit even when the destination is missing or truncated.
# Leave directions to open a known app or visit a branch alone.
DIRECT = (r"\b(?:visit|browse|follow|log ?in (?:at|here)|log on|sign in (?:at|here)|"
          r"pay (?:at|here|via)|reschedule (?:at|here)|redeem (?:at|here)|go to|tap|clicking)"
          r"(?= *(?:$|:|<|\[|https?\b|\b(?:the |this |below )?(?:link|here|url)\b))")
ROUTE = r"(?:" + CLICK + r"|" + WEB + r"|" + DIRECT + r")"
CONTACT = (r"\b(?:call|dial|phone|ph|ring|contact|reach|text|message|whatsapp|helpline|toll[- ]?free|"
           r"customer (?:care|service)|support (?:desk|line|number))\b[^\n!?.;]{0,48}"
           r"(?:\+?\d[\d .()-]{5,22}\d\b|\b(?:customer (?:care|service)|helpline|help ?desk|"
           r"support (?:desk|team|line|number)|immediately|urgently|now|this number)\b)")
ACCESS = (r"\b(?:accounts?|a/c|acct|(?<![a-z0-9@._-])ac(?:-count)?|cards?|banking|profile|payments?|kyc|wallet|access|"
          r"sim(?: card)?|mobile|number|services?|connection|power|electricity|line|supply|calls?)\b"
          r"[^.!?;\n]{0,46}\b(?:block(?:ed|ing)?|lock(?:ed)?|suspend(?:ed)?|suspension|de[- ]?activat(?:e[ds]?|ion)|"
          r"terminat(?:e[ds]?|ion)|disabl(?:e[ds]?|ing)|stop(?:ped)?|frozen|freeze|on hold|"
          r"barr?ed|restrict(?:ed|ion)?|limited|disconnect(?:ed|ion)?|cut off|shut ?off|permanently closed)\b|"
          r"\b(?:unblock|unlock|restore|re[- ]?activate|unsuspend) (?:your |my |the )?(?:bank |online |mobile )?"
          r"(?:a/c|account|[a-z]+ card|card|service|sim|wallet|access|banking)\b")
IDENTITY = (r"\b(?:updat(?:e|ing)|verify|complete|confirm|link|submit|register|validate|renew|login|upload|"
            r"verification of|re-?verify|authenticate|activate|recover|check)\b[^.!?\n]{0,55}"
            r"\b(?:kyc|pan ?card|pan (?:no|number)|identity|banking details|social security|ssn|"
            r"(?:bank |debit |credit )?card (?:no|details|number)|personal (?:data|details|information)|"
            r"(?:billing|payment|account|bank|tax|login) (?:details|information|credentials|method))\b|"
            r"\b(?:kyc|pan ?card|pan number)\b[^.!?\n]{0,28}\b(?:pending|verification|update|required|expired|incomplete)\b")
UNFAMILIAR = (r"\b(?:(?:new|unknown|unrecognised|unrecognized|different|unfamiliar) (?:payee|device|recipient|"
              r"beneficiary|transfer|login|log[- ]?in|payment|sign[- ]?in|browser)|"
              r"(?:fraud|security|transaction|login) alert|(?:login|payment|transfer|withdrawal) attempt(?:ed)?|"
              r"(?:suspicious|unusual|unauthori[sz]ed) (?:login|activity|access|charge|purchase|transaction)|"
              r"if (?:this |that |it )?(?:was |is )?not (?:you|yours)|(?:wasn't|isn't|not) you|"
              r"if you (?:didn't|do not|don't|did not) (?:request|authori[sz]e|make|recogni[sz]e|initiate|do|approve))\b")
# Common bank-alert shorthand and plural wording. A caution, since real banks
# use these phrases too; do not claim the sender or transaction is fraudulent.
UNFAMILIAR += (r"|\b(?:unusual activit(?:y|ies)|unusual activites|unauthori[sz]ed)\b|"
               r"\bif (?:you|u) (?:did not|didn't|didnt) (?:perform|purchase|make|do)\b")
# A supplied password or code paired with a balance and a destination is
# different from a routine code delivery. Allow punctuation masking in labels.
CREDS = (r"\b(?:pass ?word|p(?:a|as|ass)?[*#•x]{2,8}[a-z]{0,5}d|passcode|login code|login pin|"
         r"user ?name|account login|log ?in code)\s*[:=#-]\s*[\w*#-]{2,36}")
VALUE = (r"(?:\b(?:available|usable|balance|remaining ?value|funds|assets|total|amount|credit|wallet|"
         r"usdt|usdc|btc|eth|usd|eur|bitcoin|dollars?)\b[^\n;]{0,25}\d|"
         r"\b\d{1,3}(?:,\d{3}){1,4}(?:[.·]\d{2})?\b|[$£€]\s?\d{3,10}|\b\d{3,12}[.·]\d{2}\b)")
HANDOUT = CREDS + r"[\s\S]{0,105}?" + VALUE + r"|" + VALUE + r"[\s\S]{0,105}?" + CREDS
PARCEL = (r"\b(?:parcel|package|shipment|delivery|postage|shipping|courier|redelivery|postal|mailpiece|customs|toll)\b"
          r"[^;!.\n]{0,115}\b(?:unsuccessful|not (?:be )?deliver\w*|failed|undeliver\w*|on hold|held|withheld|"
          r"waiting|suspend\w*|pending|incomplete|incorrect|missing|invalid|insufficient|unable|cannot|couldn't|"
          r"redeliver\w*|unpaid|outstanding|surcharge|fee|return\w*|reschedule|update|verify|confirm|"
          r"pay(?:ment)? required|remain\w* unpaid)\b|"
          r"\b(?:incomplete|incorrect|invalid|missing|insufficient|verify|confirm|update|complete|correct)\b"
          r"[^.!?;\n]{0,32}\b(?:street address|delivery (?:information|details|address)|shipping address|"
          r"address information|house number|zip code|postal code|redelivery|parcel|package)\b|"
          r"\b(?:unable|failed|could not|cannot|couldn't|attempted|trouble|hard time) (?:to )?deliver(?:ing)?\b|"
          r"\b(?:reschedule|missed|rearrange|rebook|failed|confirm|pay for|pending)\b[^.!?\n]{0,35}\b(?:delivery|redelivery)\b|"
          r"\b(?:unpaid|unsettled|outstanding|missed|overdue) (?:road |express )?tolls?\b")
MONEY_BACK = (r"\b(?:(?:tax ?refund|(?:income ?tax|government|council|irs|energy|utility|bill|unclaimed|payment|"
              r"overpayment|vehicle|mobile|electricity) (?:tax )?(?:refund|rebate|relief|compensation))|"
              r"(?:eligible|qualified|entitled|due|claim|receive|received|approved|process|collect)\b[^.!?\n]{0,38}"
              r"\b(?:refund|rebate|compensation|tax credit|benefit)|(?:refund|rebate) (?:of|for|amount|waiting|pending|available|has been approved)|"
              r"unclaimed (?:money|funds|credit|benefits?)|(?:rewards?|cashback|payback|credit card) points?\b"
              r"[^!?\n]{0,60}\b(?:expir\w*|cash|redeem\w*))\b")
BILLING = (r"\b(?:(?:(?:unable|failed) to|couldn't|cannot|could not) (?:collect|take|process|verify|charge|accept) "
           r"(?:your |the |a )?(?:last |latest |recent |monthly |bill |direct debit )?(?:payment|bill|card|direct debit)|"
           r"(?:bill|payment|direct debit|subscription|transaction|billing|charge)\b[^.!?\n]{0,34}"
           r"\b(?:fail(?:ed|ure)?|denied|overdue|declined|unsuccessful|not (?:updated?|paid|processed)|rejected))\b")
FAMILY = (r"(?:^ *|\b(?:hello|hi|hiya|hey|dear|morning|it'?s|this is|sorry) *,? *)"
          r"(?:mum|mom|dad|mummy|mommy|daddy|mama|papa|grandma|grandpa|nan|your son|your daughter)\b")
CHANGE = (r"\b(?:(?:broke|broken|dropped|lost|smashed|damaged|stolen)\b[^.!?\n]{0,24}\b(?:mobile|phone)|"
          r"(?:mobile|phone|sim)\b[^.!?\n]{0,25}\b(?:broken|stolen|lost|damaged|smashed|died)|"
          r"(?:(?:my|a|from|using|on|this|the|got|my friend'?s) )(?:(?:a|my) )?"
          r"(?:new|spare|temporary|temp|replacement|different|friend'?s) (?:mobile|phone|sim|number)|"
          r"(?:whats ?app|message|text|contact) me\b[^.!?\n]{0,25}\b(?:number|urgent|asap|whats ?app)|"
          r"(?:wrong card|phone died|battery died|left my phone)\b[^!?\n]{0,80}\b(?:lend|send|transfer) me)\b")

SMS_SIGNALS = {
    'balance_credentials': (
        'warning', 'Login details paired with money', HANDOUT, WEB,
        'An unexpected balance and supplied login details can lead to a fake account that asks for a withdrawal fee.',
        'Leave the account alone. Never use a stranger’s sign-in details or pay to unlock a balance.'),
    'service_pressure': (
        'warning', 'An account or service is at risk',
        ROUTE + '|' + CONTACT + r'|\b(?:call|contact|verify|update) (?:us |now |immediately )?(?:urgently|immediately|now|at once)\b|'
        r'\b(?:update|verify|link|complete) (?:your |the )?(?:kyc|pan ?card|pan number)\b',
        ACCESS + '|' + BILLING,
        'A threatened cutoff or failed payment can pressure you into using a false support channel.',
        'Use the provider’s app or the number on an earlier bill. Skip the link and callback instructions.'),
    'verify_identity_route': (
        'warning','Identity check through a message', ROUTE + '|' + CONTACT, IDENTITY,
        'A request to refresh identity or payment details through a message can expose personal information.',
        'Start in the official app or use a trusted phone number to check what is needed.'),
    'dispute_route': (
        'caution', 'A route to challenge account activity', ROUTE + '|' + CONTACT, UNFAMILIAR,
        'Real alerts and fake ones can both offer a way to dispute activity.',
        'Check activity in your own app or call the number on your card. Avoid the supplied route.'),
    'delivery_route': (
        'caution','A delivery or toll issue', ROUTE + r'|\b(?:fill in|confirm|update|verify|correct|complete|provide|submit) (?:the |your )?(?:missing |delivery |shipping |address )?(?:information|address|details|zip code)\b', PARCEL,
        'A problem with a shipment or toll may lead to a fake address or payment form.',
        'Check your order or toll balance directly with the service. Skip links in the text.'),
    'refund_route': (
        'caution','A refund or expiring benefit', ROUTE + r'|\b(?:reply|respond)\s+[\"\x27]?(?:claim|refund|yes)\b|\b(?:complete|submit|provide|confirm|update|verify|fill (?:in|out))\b[^.!?\n]{0,35}\b(?:details|data|information|form|request|application)\b', MONEY_BACK,
        'A refund or expiring reward can tempt you to give away payment details.',
        'Check the offer through an account or agency contact you already trust.'),
    'family_number_change': (
        'caution','A relative using a different number', CHANGE, FAMILY,
        'A new number makes a family member’s identity harder to check.',
        'Call the old number or another relative before sending money, codes or private information.'),
    'earnings_link': (
        'caution','A link promising easy money', WEB,
        r"\b(?:get rich|double your (?:money|deposit)|passive income|make money fast|"
        r"(?:calculate|claim|earn|get|guaranteed|daily)\b[^.!?\n]{0,35}\b(?:returns?|profits?|trading bonus)|"
        r"(?:earn|make)\s*[$£€]\s?\d+[^!?.\n]{0,20}\b(?:per|every|a) day)\b",
        'A promise of easy earnings may lead to a request for a deposit.',
        'Check the offer independently before providing information or sending money.'),
}

# Prize and inheritance pitches can be spam or fraud. Prompt verification
# rather than labelling every competition or donation as a scam.
SMS_SIGNALS.update({
    'prize_contact': (
        'caution', 'A prize with a supplied contact route',
        ROUTE + '|' + CONTACT + r'|\b(?:reply|send|email|contact)\b[^!?;\n]{0,75}(?:\b(?:claim|code|word)\b|[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,16})',
        r"\b(?:you (?:have |are |r )?(?:been )?(?:randomly )?(?:selected|won|winner)|"
        r"you are (?:the |a )?winner|(?:lottery|lucky draw|prize|award|winnings)|"
        r"selected to receive|selected for (?:a |an )?(?:gift|reward)|(?:your|this) (?:mobile )?number has won)\b",
        'Unexpected prize messages can lead to fees, premium texts, or requests for personal details.',
        'Check the organizer independently. Never pay a fee or share account secrets to claim a prize.'),
    'windfall_contact': (
        'caution', 'Unexpected money from a stranger',
        r'\b(?:contact|email|reply|respond|write|message)\b[^!?;\n]{0,100}(?:[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,16}|\b(?:me|us|beneficiary|agent)\b)',
        r'\b(?:unclaimed bequest|bequest payment|assigned beneficiary|inheritance|beneficiary)\b|'
        r'\b(?:million|milion|billion)\b[^!?;\n]{0,90}\b(?:transfer to you|charity|donat\w*)\b|'
        r'\b\d+(?:[.,]\d+)?\s*(?:million|milion|billion)\b[^!?;\n]{0,90}\b(?:transfer to you|charity|donat\w*)\b',
        'Promises of an unexpected inheritance or large transfer can be a pretext for fees and identity theft.',
        'Verify independently through a known organization or legal contact. Do not send fees, banking details, or identification.'),
    'security_answers_route': (
        'caution', 'Security answers requested through a message',
        r'\b(?:enter|provide|submit|choose|confirm|update|send|share)\b[^.!?;\n]{0,75}\b(?:security questions?|questions? and answers?|security answers?)\b',
        ROUTE,
        'Security-question answers can help someone reset an account. Genuine account setup can also use these questions.',
        'Open the service yourself through its official app or a known address before entering recovery information.'),
})

