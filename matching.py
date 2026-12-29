"""Local context for the shared browser and Python rules. AGPL-3.0-or-later."""
import re
import unicodedata

FLAGS = re.I | re.ASCII
# Fold only in mixed, Latin-looking words. Never change the displayed input.
LOOKALIKES = dict(zip("аеіорсухѕјӏАВЕІКМНОРСТХαειορτυχ", "aeiopcyxsjlABEIKMHOPCTXaeioptyx", strict=True))
WORDS = r"[A-Za-z" + "".join(LOOKALIKES) + r"]+"
DOT = r"(?<=[a-zA-Z0-9-])(?:\[ *\. *\]|\( *\. *\))(?=[a-zA-Z0-9-])"
AMOUNT = r"[$£€] ?\d{1,9}(?:,\d{3}){0,3}(?:[.,]\d{2})?(?!\d)"
SPACE = r"[^\S\n]+"
BREAK = (
    r"[.!?;\n]|\b(?:but|however|yet|instead|nevertheless)\b|"
    r",(?= *(?:so +)?(?:please|now|then|send|share|tell|give|type|enter|reply|text|read|"
    r"buy|pay|wire|click|tap|visit|open|approve|confirm|verify|secure|call|message|scan|deposit|transfer)\b)"
    r"(?! *(?:call|text|email|phone|message) *,? *(?:or|and)\b)"
)
EXHORT = (r"\b(?:never|do not|don't|must not|should not) +"
          r"(?:delay|wait|hesitate|miss(?: out)?|ignore|disregard|skip|panic|worry|fail to|forget to)\b|"
          r"\bavoid (?:arrest|late fees?|penalties|suspension|a fine|a penalty) by\b")
DENY = (r"\b(?:never|do not|don't|will not|won't|did not|didn't|avoid|should not|shouldn't|must not|mustn't|"
        r"refuse to|no need to|not to)\b[^.!?;\n]{0,156}$")
TEACH = (r"\b(?:scammers?|fraudsters?|phishers?|criminals?|impostors?) +"
         r"(?:(?:may|might|can|often|sometimes|will|could|usually) +)?(?:ask|try|tell|trick|pressure|demand|want)"
         r"(?:s|ed|ing)?\b[^.!?;\n]{0,80}$|"
         r"\b(?:guide|article|training|instructions|tutorial|lesson)\b[^.!?;\n]{0,40}"
         r"\b(?:explains?|shows?|describes?|teaches?) (?:you )?(?:how to|the risks of) "
         r"(?:(?:spot|identify|recognize|avoid|detect) (?:a |an )?(?:malicious |suspicious |fake )?)?$")
INBOUND = r"\b(?:we|(?:your|the|our) (?:own )?(?:bank|service|team|(?:mobile |banking )?app|system|provider)) +(?:(?:will|may|can|might|automatically) +)?$"
DELIVERY = (r"^(?:send|text) +(?:you\b|[^.!?;\n]{0,75}\b(?:to your (?:phone|mobile|email|device|inbox|number)"
            r"|when you (?:sign|log) in)\b)")
OPTION = r"\byou (?:can|may|could)(?: also)? *$"
ORDINARY = r"^pay (?:your|the) (?:bill|invoice|balance|rent|fees?|subscription|order)\b[^.!?;\n]{0,50}\b(?:paypal|venmo|cash app)\b"
RUSH = r"\b(?:urgent|urgently|immediately|now|today|avoid|shut[- ]?off|disconnect\w*|suspend\w*|emergency|gift card|crypto|new number|deposit|secret|refund|verify|verification|release)\b"
SPLIT = r"^(?:venmo|zelle|pay|reimburse) me\b[^.!?;\n]{0,54}\b(?:your share|your half|your part|split (?:the|our)|for (?:lunch|dinner|coffee|groceries|pizza))\b"
RECEIPT = r"^(?:payment|transfer|deposit) (?:of |for )?[^.!?;\n]{0,65}\b(?:was|is|has been) (?:processed|completed?|received|posted|successful)\b"
EXPLAIN = r"\b(?:if (?:someone |a caller |anyone )?(?:asks? (?:you )?|asked )to |(?:guide|article|page|tutorial) [^.!?;\n]{0,40}(?:shows?|explains?) (?:you )?how to )$"
ADVICE = r"\b(?:stop|hang up|do not|don't|block|refuse|report|decline|ignore (?:it|them)|end the call)\b"
LIST = (r"\b(?:never|do not|don't|avoid|must not) (?:\w+ ){0,3}(?:give|send|buy|share|call|pay|open|click|disclose|text|visit|reply|install|download|wire|enter|approve)\b"
        r"[^.!?;\n]{0,64}, *(?!(?:please|now|then|but|instead|however)\b)(?:buy|send|share|call|pay|open|click|disclose|text|visit|reply|install|download|wire|enter|approve)\b"
        r"[^.!?;\n]{0,62}\b(?:or|and) (?:give|send|buy|share|call|pay|open|click|disclose|text|visit|reply|install|download|wire|enter|approve)\b")
END_SENTENCE = r"[.!?;](?: +|$)"
HISTORY = (r"^(?:(?:your |the )?(?:account|access|card|service)\b[^.!?;\n]{0,26})?"
           r"(?:suspended|locked|blocked|disabled) (?:last (?:week|month|year)|\d+ (?:days?|weeks?|months?|years?) ago)\b")
CHARITY = r"^(?:buy|purchase|grab|order) [^.!?\n]{0,36}gift cards?\b[^.!?\n]{0,55}\b(?:fundraiser|charity sale|school fair)\b"
REDEMPTION = r"\b(?:urgent|now|immediately|photo\w*|send|text|tell|give|codes?|pins?|numbers?|scratch|share|read|pay|back)\b"
DISPUTE_IF = r"\bif you (?:did not|didn't|don't|do not) (?:request|make|authori[sz]e|recogni[sz]e|initiate|approve|do) (?:it|this|that|this (?:code|payment|transfer|login|request|transaction)) *,? *(?:please )?$"
REFERENCE = (r"\b(?:(?:one[- ]time|verification|security|login|sign[- ]in|authentication|recovery|access|2fa|mfa) "
             r"(?:code|passcode|pin)|otp|password|passphrase)\b")
PRONOUN = r"\b(?:(?:send|share|text|forward|repeat|give|tell|read back) (?:it|that|them)|read (?:it|that|them) back)\b"
BOUNDARY = r"\n *\n|[.!?;](?= +(?:unrelated|separately|meanwhile|for reference|by the way|in other news)\b)"
CONTEXT = {k:v for k,v in list(globals().items()) if k.isupper() and isinstance(v,str)}
PAT = {k:re.compile(v, FLAGS) for k,v in CONTEXT.items()}
# Python and non-Unicode JS regexes measure length differently for astral text.
# Keep one neutral unit for such symbols in the internal matching view only.
def normalize_text(text):
    s = unicodedata.normalize("NFKC", text).replace("\r\n","\n").replace("\r","\n")
    s = s.translate(str.maketrans("‘’“”‐‑‒–—", "''\"\"-----"))
    s = re.sub(r"[\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff\u00ad]", "", s)
    s = re.sub(r"[\U00010000-\U0010ffff]", "\ufffd", s)
    s = re.sub(SPACE, " ", s)
    def latin(m):
        token = m[0]
        if not token.isascii() and len(re.findall("[A-Za-z]",token)) >= 2:
            return "".join(LOOKALIKES.get(c,c) for c in token)
        return token
    if not s.isascii():
        s = PAT["WORDS"].sub(latin,s)
    s = re.sub(r"\bhxxp(s?)://",lambda m:"http"+m[1].lower()+"://",s,flags=FLAGS)
    s = PAT["DOT"].sub(".",s)
    # A decimal point in a price must not end the sentence.
    s = PAT["AMOUNT"].sub(lambda m: m[0].replace(",", "·").replace(".", "·"),s)
    return s

def suppressed(text,idx,name):
    p = text[max(0,idx-185):idx]
    after = text[idx:idx+165]
    start = 0
    for b in PAT["BREAK"].finditer(p+after[:36]):
        if b.end() <= len(p):
            start = b.end()
    clause = p[start:]
    if name in ("urgent_suspicious_link","service_pressure") and PAT["HISTORY"].search(after):
        return True
    if name == "dispute_route":
        clause = PAT["DISPUTE_IF"].sub("",clause)
    if PAT["DENY"].search(PAT["EXHORT"].sub("",clause)) or PAT["TEACH"].search(clause):
        return True
    if PAT["EXPLAIN"].search(clause) and ("how to " in clause.lower() or PAT["ADVICE"].search(re.split(r"[.!?;\n]",after,maxsplit=1)[0])):
        return True
    if "," in p and PAT["LIST"].search(re.split(r"[.!?;\n]|\b(?:but|however|instead|please|now|then)\b",p,flags=FLAGS)[-1] + after[:100]):
        return True
    # A code delivery notice and a check forwarding scheme can both start
    # with "we will send you". Scope exceptions to their corresponding rule.
    if name in ("secret_request","share_otp"):
        return bool(PAT["INBOUND"].search(clause) and PAT["DELIVERY"].search(after))
    if name != "irreversible_payment":
        return False
    if PAT["CHARITY"].search(after) and not PAT["REDEMPTION"].search(after):
        return True
    if PAT["OPTION"].search(clause) and PAT["ORDINARY"].search(after):
        if not PAT["RUSH"].search(re.split(r"[.!?;\n]",after,maxsplit=1)[0]):
            return True
    if PAT["RECEIPT"].search(after):
        return True
    if PAT["SPLIT"].search(after) and not PAT["RUSH"].search(p[-76:]+after):
        return True
    return False

def candidates(pattern,text,name,position=0,end=None):
    if end is None:
        end = len(text)
    while m := pattern.search(text,position,end):
        position = m.start()+1
        if not suppressed(text,m.start(),name):
            yield m

def matches(pattern,condition,text,name):
    for match in candidates(pattern,text,name):
        if condition is None:
            return True
        start, end = match.span()
        lo, hi = max(0,start-220), end+125
        if name in ("urgent_suspicious_link","service_pressure","delivery_route","refund_route","dispute_route","verify_identity_route","earnings_link"):
            # Do not use an unrelated later sentence to make a link look urgent.
            boundary=PAT["END_SENTENCE"].search(text,end,hi)
            if boundary:
                hi=boundary.start()
        for b in PAT["BOUNDARY"].finditer(text,lo,min(hi,len(text))):
            if b.end() <= start:
                lo=b.end()
            if b.start() >= end:
                hi=b.start()
                break
        if any(candidates(condition,text,name,lo,hi)):
            return True
    return False

def secret_reference(text):
    # Inspect pronouns in the original context. Never rescan the entire suffix
    # for each mention of a code. A new request may follow a delivery notice.
    for m in PAT["PRONOUN"].finditer(text):
        if PAT["REFERENCE"].search(text,max(0,m.start()-120),m.start()) and not suppressed(text,m.start(),"secret_request"):
            return True
    return False

