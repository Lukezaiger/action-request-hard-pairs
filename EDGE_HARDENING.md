# ScamSnag edge-case hardening (historical patch notes)

These notes describe the earlier patch integrated as a starting point. See UPGRADE_REPORT.md for the current candidate, layout changes, checks, and measured results.

This patch targets GitHub commit 44c0e9ec48a68cbcab1ceb23d2103c8a9c6bd483 on the main branch of Lukezaiger/action-request-hard-pairs. It covers the Python rules and the standalone HTML and JavaScript page. The newer TypeScript app and its 72-case regression suite were unavailable for this review.

## Changes

- Scope negation to nearby clauses and consider overlapping requests. A warning followed by a separate request can now be detected.
- Normalize common Unicode variants and zero-width characters before matching.
- Expand verification-code wording and short references to previously mentioned account secrets.
- Distinguish code delivery and educational phrasing from requests where the text supplies enough context.
- Require additional context for device codes and card details.
- Limit payment matches to a nearby request and payment method. Recognize some ordinary optional bill-payment wording.
- Recognize additional sign-in approval requests and urgent requests to follow links.
- Generate the offline HTML engine from the Python rule definitions and maintain browser action text in rule_actions.json.

## Run locally

From the repository root:

    python3 sync_rules.py --check
    python3 -m unittest -v test_edge_cases test_public_regressions
    node test_offline_parity.cjs
    node test_ui_smoke.cjs

After editing rules.py, rule_actions.json or offline_engine_template.js, run python3 sync_rules.py and repeat the checks. Python 3 and Node.js are required. The standard checks use no third-party packages.

An optional real-browser test is available in test_browser_smoke.cjs. It requires Playwright and a working Chromium installation. Run node test_browser_smoke.cjs after installing them. Set CHROMIUM_PATH if using a system Chromium executable. The test opens the local page offline and checks warning results, practice controls, clearing and HTTP requests.

## Measured results

The authored edge suite contains 110 synthetic cases. All passed in Python. Python and the generated JavaScript returned the same rule names on 370 inputs, including the authored cases, public pairs and practice examples. The UI stub smoke test and static privacy checks passed.

The following counts compare the available original commit with this patch. Each public pair contains one risky and one benign message. False alarms are zero on each listed suite in both versions.

| Public suite | Original risky caught | Patched risky caught | Benign false alarms |
| --- | ---: | ---: | ---: |
| pairs_v1 | 10/10 | 10/10 | 0/10 |
| holdout_v1 | 10/10 | 10/10 | 0/10 |
| regression_v2 | 34/50 | 34/50 | 0/50 |
| holdout_v2 | 10/50 | 12/50 | 0/50 |

The public suites were inspected during development and are not blind evaluations. The authored edge cases were used to refine the rules. These results do not establish real-world accuracy. The optional Chromium test could not run in the review environment because the Chromium executable was missing. The UI smoke test used a DOM stub.

## Evidence and limits

The FTC describes account-code theft, gift-card payment requests and phishing indicators. CISA lists urgent language, untrusted shortened links and requests for personal information as warning signs. These sources informed the examples and wording. They do not validate the implementation.

- https://consumer.ftc.gov/consumer-alerts/2024/03/whats-verification-code-why-would-someone-ask-me-it
- https://consumer.ftc.gov/articles/avoiding-and-reporting-gift-card-scams
- https://consumer.ftc.gov/articles/how-recognize-avoid-phishing-scams
- https://www.cisa.gov/sites/default/files/2024-09/Secure-Our-World-Phishing-Tip-Sheet.pdf

The rules can miss new wording, indirect requests and messages requiring sender or link-destination context. A warning does not prove fraud. No warning does not prove safety. Before making real-world accuracy claims, evaluate on separately collected, appropriately licensed and privacy-reviewed messages with independent labels. Keep that evaluation separate from tuning.

## Integrating with the newer app

Check the patch against the target revision before applying it. If the app has a TypeScript engine, port the intended behavior and test the same cases across all implementations. Preserve the existing full-app tests and frozen 72-case suite. Run a new independent evaluation before claiming improvement on real messages.
