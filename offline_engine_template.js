    // BEGIN OFFLINE ENGINE
    const RULES = [
__ENTRIES__
    ];
    const FOLD = __LOOKALIKES__;
    const RE = Object.fromEntries(Object.entries(__CONTEXT__).map(
      ([name, source]) => [name, new RegExp(source, "i")]));
    const allMatches = pattern => new RegExp(pattern.source, "ig");
    function normalizeText(text) {
      let t = text.normalize("NFKC").replace(/\r\n?/g,"\n")
        .replace(/[‘’]/g,"'").replace(/[“”]/g,'"').replace(/[‐‑‒–—]/g,"-")
        .replace(/[\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff\u00ad]/g,"")
        .replace(/[\u{10000}-\u{10ffff}]/gu,"\ufffd").replace(/(?:[^\S\n]|[\x1c-\x1f\x85])+/g, " ");
      if (/[^\x00-\x7f]/.test(t)) {
        t = t.replace(allMatches(RE.WORDS), w =>
          /[^\x00-\x7f]/.test(w) && (w.match(/[a-z]/gi)||[]).length >= 2 ?
          [...w].map(ch => FOLD[ch] || ch).join("") : w);
      }
      return t.replace(/\bhxxp(s?):\/\//gi,(_, s) => "http"+s.toLowerCase()+"://")
        .replace(allMatches(RE.DOT),".")
        .replace(allMatches(RE.AMOUNT),m => m.replace(/[,.]/g,"·"));
    }

    function suppressed(t,i,name) {
      const p = t.slice(Math.max(0,i-185),i), after = t.slice(i,i+165);
      let start=0;
      for (const b of (p+after.slice(0,36)).matchAll(allMatches(RE.BREAK))) {
        const end=b.index+b[0].length;
        if (end<=p.length) start=end;
      }
      let clause=p.slice(start);
      if (["urgent_suspicious_link","service_pressure"].includes(name) && RE.HISTORY.test(after)) return true;
      if (name==="dispute_route") clause=clause.replace(RE.DISPUTE_IF,"");
      if (RE.DENY.test(clause.replace(allMatches(RE.EXHORT),"")) || RE.TEACH.test(clause)) return true;
      if (RE.EXPLAIN.test(clause) && (clause.toLowerCase().includes("how to ") || RE.ADVICE.test(after.split(/[.!?;\n]/,1)[0]))) return true;
      if (p.includes(",") && RE.LIST.test(p.split(/[.!?;\n]|\b(?:but|however|instead|please|now|then)\b/i).pop()+after.slice(0,100))) return true;
      if (name==="secret_request" || name==="share_otp") return RE.INBOUND.test(clause) && RE.DELIVERY.test(after);
      if (name!=="irreversible_payment") return false;
      if (RE.CHARITY.test(after) && !RE.REDEMPTION.test(after)) return true;
      if (RE.OPTION.test(clause) && RE.ORDINARY.test(after) && !RE.RUSH.test(after.split(/[.!?;\n]/,1)[0])) return true;
      return RE.RECEIPT.test(after) || (RE.SPLIT.test(after) && !RE.RUSH.test(p.slice(-76)+after));
    }

    function* candidates(pattern,text,name,start=0,end=text.length) {
      const re=allMatches(pattern);
      re.lastIndex=start;
      const bounded = end < text.length ? text.slice(0,end) : text;
      for (let m; (m=re.exec(bounded)) !== null && m.index < end;) {
        re.lastIndex=m.index+1;
        if (!suppressed(text,m.index,name)) yield m;
      }
    }

    function matchesRule(rule,t) {
      for (const m of candidates(rule.pattern,t,rule.name)) {
        if (!rule.condition) return true;
        const end=m.index+m[0].length, base=Math.max(0,m.index-220);
        let lo=base,hi=end+125;
        if (["urgent_suspicious_link","service_pressure","delivery_route","refund_route","dispute_route","verify_identity_route","earnings_link"].includes(rule.name)) {
          const stop=RE.END_SENTENCE.exec(t.slice(end,hi));
          if (stop) hi=end+stop.index;
        }
        for (const b of t.slice(lo,hi).matchAll(allMatches(RE.BOUNDARY))) {
          if (base+b.index+b[0].length<=m.index) lo=base+b.index+b[0].length;
          if (base+b.index>=end) {hi=base+b.index; break;}
        }
        if (!candidates(rule.condition,t,rule.name,lo,hi).next().done) return true;
      }
      return false;
    }

    function hasSecretReference(t) {
      for (const m of t.matchAll(allMatches(RE.PRONOUN))) {
        if (RE.REFERENCE.test(t.slice(Math.max(0,m.index-120),m.index)) && !suppressed(t,m.index,"secret_request")) return true;
      }
      return false;
    }

    function inspectMessage(text,includeCaution=true) {
      const t=normalizeText(text);
      return RULES.filter(r => (includeCaution || r.severity!=="caution") &&
        (matchesRule(r,t) || (r.name==="secret_request" && hasSecretReference(t))));
    }
    // END OFFLINE ENGINE
