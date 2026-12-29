# ScamSnag

ScamSnag is a private, on-device checker for suspicious texts, emails, or pop-ups. It uses the same action-request rules as `rules.py`, including patterns for account-takeover requests, safe-account scams, urgent suspicious links, remote access, and irreversible payments.

The current candidate has 41 patterns: 28 warnings and 13 cautions. Cautions cover requests that may also be legitimate and ask the user to verify them independently. No result authenticates a sender, checks a destination, or guarantees safety. See RELEASE_REVIEW.md for the measured scope and remaining gaps.

## Use the web page

Open `index.html` in a modern browser. Paste or use **Paste** to read text from the clipboard, then choose **Check message** or browse the built-in samples. Select Next sample or Previous to browse 30 fictional practice messages in a shuffled rotation, with no visible category or risk label before checking. Choose Check message to analyze each example. **Clear** removes the text and result; the input is also cleared when the page is left.

The page is self-contained plain HTML, CSS, and JavaScript. It uses no external libraries, fonts, analytics, accounts, network requests, or data storage; the text is checked locally in the browser and is not sent or saved. Clipboard access requires browser permission and may not be available when opening a local file; keyboard paste remains available. For the terminal benchmark, run `python3 run_eval.py`. The viewport-aware layout keeps input, primary controls, and a result panel together where screen space permits; long input and multiple warning details scroll within their own panels. The on-screen keyboard, zoom, or very small windows may require page scrolling. The app rejects messages above 20,000 JavaScript string units without silently truncating them.

## Important limitations

ScamSnag is a pattern-based warning aid, not a scam detector or safety guarantee. A warning is not proof that a message is fraudulent, and no match does not establish that it is safe. These rules can miss unfamiliar wording and may sometimes flag benign messages. Verify requests through a company's official app or a trusted contact method; never share one-time codes, card details, or remote access with someone who contacted you first.

The paired benchmark files are small, hand-written examples, not a representative sample of real messages. Their catch and false-alarm rates describe only those examples and should not be generalized to real-world performance. Keep `holdout_v1.json` frozen once created; add new unseen wording to `holdout_v2.json` before editing rules.

## Additional regression and validation examples

- `regression_v2.json`: 50 risky requests paired with 50 benign-context messages, across all ten categories. Run `python3 run_eval.py` to report results alongside the original datasets.
- `holdout_v2.json`: a separate 50-pair, 100-message synthetic validation set. Keep it unchanged and out of rule tuning; run `python3 run_eval.py --holdout-v2` for a separate evaluation. This public file is not a hidden or statistically independent real-world benchmark.
- The 30 browser practice examples are demonstrations, not evidence of accuracy. All messages are fictional, and no example is a safety guarantee.

## License &amp; Free-Forever Guarantee

ScamSnag software source code is licensed under the GNU Affero General Public License v3 or later (`AGPL-3.0-or-later`). If you modify or network-host a derivative version, you must release its complete corresponding source code under the same free license, preserve license and copyright notices, and make the source available to users of the network-hosted service.

The practice messages and educational guidance are licensed under the Creative Commons Attribution-ShareAlike 4.0 International license (`CC-BY-SA-4.0`). Adaptations must give appropriate attribution and be shared under the same license.

## Prior-Art Attribution

ScamSnag’s detection concepts and plain-English guidance are informed by publicly available consumer guidance from the Federal Trade Commission (FTC), CISA, and the FBI’s Internet Crime Complaint Center (IC3). ScamSnag’s implementation, rules, explanations, practice pairs, and app interface are original to this project and do not represent endorsements by those agencies.

## Development and checks

`rules.py` is the source of rule patterns, reasons, and IDs. The offline JavaScript engine is generated into `index.html` using `sync_rules.py`, `offline_engine_template.js`, and `rule_actions.json`. Run these commands before publishing:

    python3 sync_rules.py
    python3 sync_rules.py --check
    python3 -m unittest discover -p 'test_*.py' -v
    node test_offline_parity.cjs
    node test_ui_smoke.cjs
    node test_consumer_ui.cjs
    python3 run_eval.py
    python3 run_eval.py --holdout-v2

The tests require Python 3 and Node.js; no third-party dependencies for the app or standard checks. The optional real-browser smoke and responsive-layout test requires Playwright and Chromium; see UPGRADE_REPORT.md. The previous public frozen fixtures are checked against SHA-256 and every original caught risky row is guarded. Do not add the frozen suites to rule tuning. The new development cases were used for tuning; the new challenge suite is a separate, author-generated synthetic check, not a real-world benchmark.

GitHub Actions also runs the Chromium checks at five viewport sizes before a successful main-branch check can trigger deployment. The Pages artifact contains only the standalone app and license; test corpora are not part of that artifact. Raw research messages are kept out of this repository upgrade.
