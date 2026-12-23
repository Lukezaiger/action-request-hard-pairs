# ScamSnag

ScamSnag is a private, on-device checker for suspicious texts, emails, or pop-ups. It uses the same action-request rules as `rules.py`, including patterns for account-takeover requests, safe-account scams, urgent suspicious links, remote access, and irreversible payments.

## Use the web page

Open `index.html` in a modern browser. Paste or use **Paste** to read text from the clipboard, then choose **Check message** or try either built-in sample. Use **Previous example** and **Next example** to browse 20 fictional practice messages in scam/legitimate pairs, then choose **Check message**. **Clear** removes the text and result; the input is also cleared when the page is left.

The page is self-contained plain HTML, CSS, and JavaScript. It uses no external libraries, fonts, analytics, accounts, network requests, or data storage; the text is checked locally in the browser and is not sent or saved. Clipboard access requires browser permission and may not be available when opening a local file; keyboard paste remains available. For the terminal benchmark, run `python3 run_eval.py`.

## Important limitations

ScamSnag is a pattern-based warning aid, not a scam detector or safety guarantee. A warning is not proof that a message is fraudulent, and no match does not establish that it is safe. These rules can miss unfamiliar wording and may sometimes flag benign messages. Verify requests through a company's official app or a trusted contact method; never share one-time codes, card details, or remote access with someone who contacted you first.

The paired benchmark files are small, hand-written examples, not a representative sample of real messages. Their catch and false-alarm rates describe only those examples and should not be generalized to real-world performance. Keep `holdout_v1.json` frozen once created; add new unseen wording to `holdout_v2.json` before editing rules.

## Additional regression and validation examples

- `regression_v2.json`: 50 risky requests paired with 50 benign-context messages, across all ten categories. Run `python3 run_eval.py` to report results alongside the original datasets.
- `holdout_v2.json`: a separate 50-pair, 100-message synthetic validation set. Keep it unchanged and out of rule tuning; run `python3 run_eval.py --holdout-v2` for a separate evaluation. This public file is not a hidden or statistically independent real-world benchmark.
- The 20 browser practice examples are selected from the regression set; they are demonstrations, not evidence of accuracy. All messages are fictional, and no example is a safety guarantee.

## License &amp; Free-Forever Guarantee

ScamSnag software source code is licensed under the GNU Affero General Public License v3 or later (`AGPL-3.0-or-later`). If you modify or network-host a derivative version, you must release its complete corresponding source code under the same free license, preserve license and copyright notices, and make the source available to users of the network-hosted service.

The practice messages and educational guidance are licensed under the Creative Commons Attribution-ShareAlike 4.0 International license (`CC-BY-SA-4.0`). Adaptations must give appropriate attribution and be shared under the same license.

## Prior-Art Attribution

ScamSnag’s detection concepts and plain-English guidance are informed by publicly available consumer guidance from the Federal Trade Commission (FTC), CISA, and the FBI’s Internet Crime Complaint Center (IC3). ScamSnag’s implementation, rules, explanations, practice pairs, and app interface are original to this project and do not represent endorsements by those agencies.
