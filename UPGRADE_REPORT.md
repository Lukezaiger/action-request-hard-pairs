# ScamSnag upgrade validation — December 27, 2026

## Integration and scope

Base: public GitHub commit
`a3a384bcfaf8284fb6297ab300b546ac9bc62397` in
`Lukezaiger/action-request-hard-pairs`.
The private preview was prepared against that commit without changing the public
repository or the four legacy synthetic datasets. The upgrade integrates the previously saved edge-hardening
patch, then expands existing rules and updates the UI. The 13 rule IDs remain intact.
The newer TypeScript app and its frozen datasets were not in the export; this work
is Python–offline JavaScript, not TypeScript validation.

## Changes

- Generate the browser rule definitions from the Python rule source; check exact
  regeneration and compare ordered rule IDs on the same test inputs.
- Normalize common Unicode and whitespace variants, improve nearby negation and
  secret references, and require relevant context for expanded account takeover,
  app-consent, remote-control, money-movement, payment, and link warnings.
- Expand existing rules for fake toll and delivery fees, account-protection
  impersonation, and login and permission requests. Reduce overly broad matches
  for ordinary cash withdrawal and references to gold or nonfinancial secrets.
- Preserve all 28 fictional practice examples (20 original, 8 added); category
  buttons load the first example, Previous/Next cycle within that category.
- Compact responsive layout: message, controls, category practice, and result
  panel share one screen at ordinary viewport sizes by design. Long text and
  multiple detailed warnings have their own scroll regions. Empty messages
  and over-limit input cannot produce a misleading no-match result.
- No additional app packages, analytics, external runtime requests, or storage.
  No result claims the message is safe.

## Results

All counts are synthetic examples, not representative of real-world performance.

| Suite | Original caught | Candidate caught | Original false alarms | Candidate false alarms |
| --- | ---: | ---: | ---: | ---: |
| pairs_v1 | 10/10 | 10/10 | 0/10 | 0/10 |
| holdout_v1 | 10/10 | 10/10 | 0/10 | 0/10 |
| regression_v2 | 34/50 | 34/50 | 0/50 | 0/50 |
| holdout_v2 | 10/50 | 12/50 | 0/50 | 0/50 |
| New dev (tuned) | 6/30 | 30/30 | 3/30 | 0/30 |
| New challenge (post-change, author-generated) | 3/24 | 18/24 | 3/24 | 1/24 |

The prior saved hardening patch by itself caught 9/30 of the new development risky
examples and falsely flagged 3/30 benign examples. The final candidate improves
that tuned suite, but it does not further improve the legacy public test counts
beyond that earlier patch. The legacy public fixtures are byte-for-byte identical
and the tests guard all originally caught risky rows.

- Existing edge suite: 110/110 authored expectations pass.
- New dev suite: 60/60 authored expectations pass.
- Separate challenge: 41/48 expected labels and specified rule matches; six risky
  examples were missed and one benign example was flagged. The challenge is not
  independent (same author, created after the new rules) and it was not used for
  rule tuning after scoring. Do not claim blind validation.
- Python–JavaScript parity: 489/489 ordered rule-name lists (edge, legacy, dev,
  challenge, practice, and three near-limit messages). This is agreement on tested
  inputs, not a mathematical guarantee of universal parity.
- All 28 practice messages produce their intended warning/no-warning state.
- UI stub smoke checks (paste, clear, examples, category selection, empty/oversize
  guard), generation check, and static privacy checks passed.
- All four legacy dataset hashes and every originally detected risky item are
  checked in `test_public_regressions.py`.

The layout has been implemented but **real-browser verification is pending**.
This execution environment has Playwright but lacks the actual Chromium binary.
The included `test_browser_smoke.cjs` checks the real offline page at 320x568,
360x640, 390x844, 412x915, and 1280x720, checks controls and visible result within
the viewport; it verifies the 170 existing/new dev cases and tests that
no HTTP requests occur. Run it on a system with a supported Chromium executable:

    # Standard checks (no third-party dependencies)
    python3 sync_rules.py --check
    python3 -m unittest -v test_edge_cases test_public_regressions test_upgrade_dev
    node test_offline_parity.cjs
    node test_ui_smoke.cjs
    python3 run_eval.py
    python3 run_eval.py --holdout-v2

    # Optional integration check, only on a development machine with Playwright installed
    CHROMIUM_PATH=/path/to/chromium node test_browser_smoke.cjs

The complete five-viewport browser test has not been rerun for this release. Mobile
keyboard expansion, browser chrome, larger accessibility fonts, and very small
windows may require scrolling.

## Evidence informing detection

- FTC: verification-code account takeover:
  https://consumer.ftc.gov/consumer-alerts/2024/03/whats-verification-code-why-would-someone-ask-me-it
- FTC: financial impostors and moving funds under false protection claims:
  https://consumer.ftc.gov/consumer-alerts/2024/03/never-move-your-money-protect-it-thats-scam
- FTC: fraudulent toll and package texts:
  https://consumer.ftc.gov/consumer-alerts/2025/04/unexpected-text-scam
  https://consumer.ftc.gov/consumer-alerts/2025/04/think-text-message-usps-it-could-be-scam
- FBI IC3: technical/customer support fraud and account takeover:
  https://www.ic3.gov/PSA/2022/PSA220316
  https://www.ic3.gov/PSA/2025/PSA251125
- Microsoft Security: evolving identity attacks and malicious consent:
  https://www.microsoft.com/en-us/security/blog/2025/05/29/defending-against-evolving-identity-attack-techniques/

These sources ground the risk categories and recommendations, not estimates of the detector's effectiveness. ScamSnag analyzes text; it cannot verify sender identity, inspect destination sites, or establish whether a request is legitimate.

## Integration guidance

Before applying, check the GitHub working tree is clean and that the base commit
is the intended revision. Create a separate feature branch. Apply the provided
patch with `git apply --check` and then `git apply`; confirm the listed checks
pass. If the repository has moved on, do not force the patch or overwrite its
current files. Review the conflicts, existing frozen datasets, and real browser
checks before proposing a merge. Do not publish until reviewed.

## Final release: unlabeled practice rotation

The initial 28 practice messages and two original quick-sample messages are
now in one 30-message shuffled rotation. Previous and Next sample navigate
that rotation. The visible category selector, category labels, risk labels,
and preclassified quick-sample buttons were removed.
The detector, advice and frozen data are unchanged. All 30 practice messages
are tested for their expected warning or no-warning state and no repeats
within a rotation. The parity suite now covers 491 inputs. The final release was checked in a browser
for navigation, wraparound, clearing, and result display; the complete five-viewport
layout suite remains unverified for this release. The public GitHub Pages site uses
the same index.html as the verified preview.
