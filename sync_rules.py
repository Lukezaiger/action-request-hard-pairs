"""Regenerate the standalone HTML engine from rules.py and rule_actions.json."""
import argparse
import json
from pathlib import Path
from rules import RULES, CAUTIONS
from matching import CONTEXT, LOOKALIKES
from signals import SIGNALS

ROOT = Path(__file__).resolve().parent
BEGIN = "    // BEGIN OFFLINE ENGINE"
END = "    // END OFFLINE ENGINE"


def render_engine():
    actions = json.loads((ROOT / "rule_actions.json").read_text(encoding="utf-8"))
    if set(actions) != {rule[0] for rule in RULES}:
        raise ValueError("Rule names and action names must agree")
    encode = json.dumps
    entries = []
    for name, pattern, reason, condition in RULES:
        js_pattern = "new RegExp(" + encode(pattern) + ', "i")'
        js_condition = "new RegExp(" + encode(condition) + ', "i")' if condition else "null"
        entries.append(
            "      {\n"
            "        name: " + encode(name) + ",\n"
            "        severity: " + encode("caution" if name in CAUTIONS else "warning") + ",\n"
            "        label: " + encode(SIGNALS[name][1] if name in SIGNALS else None) + ",\n"
            "        pattern: " + js_pattern + ",\n"
            "        reason: " + encode(reason) + ",\n"
            "        action: " + encode(actions[name]) + ",\n"
            "        condition: " + js_condition + "\n"
            "      }"
        )
    template = (ROOT / "offline_engine_template.js").read_text(encoding="utf-8")
    if template.count("__ENTRIES__") != 1:
        raise ValueError("Engine template must contain one entries placeholder")
    template = template.replace("__CONTEXT__", encode(CONTEXT)).replace("__LOOKALIKES__", encode(LOOKALIKES))
    return template.replace("__ENTRIES__", ",\n".join(entries)).rstrip()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Exit with an error if HTML is stale")
    args = parser.parse_args()
    path = ROOT / "index.html"
    html = path.read_text(encoding="utf-8")
    start = html.index(BEGIN)
    end = html.index(END, start) + len(END)
    updated = html[:start] + render_engine() + html[end:]
    if args.check:
        if updated != html:
            raise SystemExit("index.html is out of sync; run python3 sync_rules.py")
        print("HTML engine is in sync")
    else:
        path.write_text(updated, encoding="utf-8")
        print("Updated index.html")


if __name__ == "__main__":
    main()
