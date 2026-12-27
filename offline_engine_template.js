    // BEGIN OFFLINE ENGINE
    const RULES = [
__ENTRIES__
    ];

    const CLAUSE_BREAK = /[.!?;\n]|\b(?:but|however|yet|instead|nevertheless)\b|,(?=\s*(?:please|now|then|send|share|tell|give|type|enter|reply|text|read)\b)/gi;
    const NEGATED_REQUEST = /\b(?:never|do not|don't|will not|won't|did not|didn't|avoid|should not|shouldn't|must not|mustn't)\b[^.!?;\n]{0,55}$/i;

    const EDUCATIONAL_REQUEST = /\b(?:scammers?|fraudsters?|phishers?|criminals?)\s+(?:(?:may|might|can|often|sometimes|will|could)\s+)?(?:ask|try|tell|trick|pressure)(?:\s+(?:you|people|victims|someone|us))?(?:\s+(?:to|into))?\s*$/i;

    const EDUCATIONAL_GUIDE = /\b(?:guide|article|training|instructions|tutorial|lesson)\b[^.!?;\n]{0,40}\b(?:explains?|shows?|describes?|teaches?)\s+how\s+to\s*$/i;

    function normalizeText(text) {
      return text.normalize("NFKC")
        .replace(/[\u2018\u2019]/g, "'")
        .replace(/[\u201c\u201d]/g, '"')
        .replace(/[\u2010-\u2014]/g, "-")
        .replace(/[\u200b-\u200d\u2060\ufeff]/g, "")
        .replace(/\u00a0/g, " ")
        .replace(/\r\n?/g, "\n")
        .replace(/[^\S\n]/g, " ");
    }

    const INBOUND_PREFIX = /\b(?:we|(?:your|the|our)\s+(?:bank|service|app|system|provider))\s+(?:(?:will|may|can|might|automatically)\s+)?$/i;
    const INBOUND_DELIVERY = /^(?:send|text)\s+(?:you\b|[^.!?;\n]{0,75}\b(?:to your (?:phone|email|device|inbox|number)|when you (?:sign|log) in)\b)/i;
    const OPTIONAL_PAYMENT_PREFIX = /\byou\s+(?:can|may|could)(?:\s+also)?\s*$/i;
    const OPTIONAL_PAYMENT = /^pay\s+(?:your|the)\s+(?:bill|invoice|balance|rent|fees?|subscription|order)\b[^.!?;\n]{0,50}\b(?:paypal|venmo|cash app)\b/i;
    const PAYMENT_URGENCY = /\b(?:urgent|urgently|immediately|now|today|avoid|shut[- ]?off|disconnect\w*|suspend\w*)\b/i;

    function isContextualDescription(prefix, following) {
      if (INBOUND_PREFIX.test(prefix) && INBOUND_DELIVERY.test(following)) return true;
      if (OPTIONAL_PAYMENT_PREFIX.test(prefix) && OPTIONAL_PAYMENT.test(following)) {
        const sentence = following.split(/[.!?;\n]/, 1)[0];
        if (!PAYMENT_URGENCY.test(sentence)) return true;
      }
      return false;
    }

    function hasUnnegatedMatch(pattern, text) {
      const matcher = new RegExp(pattern.source, "gi");
      let match;
      while ((match = matcher.exec(text)) !== null) {
        const prefixStart = Math.max(0, match.index - 90);
        const prefix = text.slice(prefixStart, match.index);
        const context = text.slice(prefixStart, match.index + 16);
        let start = 0;
        for (const boundary of context.matchAll(CLAUSE_BREAK)) {
          const end = boundary.index + boundary[0].length;
          if (end <= prefix.length) start = end;
        }
        const clause = prefix.slice(start);
        if (!NEGATED_REQUEST.test(clause) && !EDUCATIONAL_REQUEST.test(clause) && !EDUCATIONAL_GUIDE.test(clause)
          && !isContextualDescription(clause, text.slice(match.index, match.index + 140))) return true;
        matcher.lastIndex = match.index + 1;
      }
      return false;
    }

    const SECRET_REFERENCE = /\b(?:(?:one[- ]time|verification|security|login|sign[- ]in|authentication)\s+(?:code|passcode|pin)|otp|password|passphrase)\b/gi;
    const PRONOUN_REQUEST = /\b(?:send|share|text|forward|repeat|give|tell|read back)\s+(?:it|that|them)\b/i;

    function hasSecretReference(text) {
      for (const reference of text.matchAll(SECRET_REFERENCE)) {
        const start = reference.index + reference[0].length;
        if (hasUnnegatedMatch(PRONOUN_REQUEST, text.slice(start, start + 120))) return true;
      }
      return false;
    }

    function inspectMessage(text) {
      const normalized = normalizeText(text);
      return RULES.filter(rule => (hasUnnegatedMatch(rule.pattern, normalized)
          || (rule.name === "secret_request" && hasSecretReference(normalized)))
        && (!rule.condition || hasUnnegatedMatch(rule.condition, normalized)));
    }
    // END OFFLINE ENGINE
