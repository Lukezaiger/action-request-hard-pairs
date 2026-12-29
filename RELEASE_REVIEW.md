# ScamSnag candidate review — December 29, 2026

Owner: Lucas Zaiger. Candidate: 41 patterns (28 warning, 13 caution), built from the archived 38-pattern private preview. The existing public revision is bd55c02, with 13 patterns. This is a pattern-based warning aid; neither alerts nor quiet results authenticate a sender or establish whether a message is fraudulent.

## Changes

The candidate includes the earlier private consumer safeguards, separates warnings from cautions, and prevents late clipboard responses from restoring cleared content. This revision adds cautious checks for prize contact routes, unexpected bequests/large transfers, and security-question answers requested through a message. It recognizes more deactivated-card and bank-alert wording, common contact abbreviations, and one-slash OCR URL schemes. A bare `.ac` address no longer counts as an account abbreviation.

The app remains a single HTML file with local matching, no external resources, no storage and no outgoing requests. Input is cleared on page exit. Empty or over-limit input is rejected explicitly. The app does not fetch any pasted links. Research corpora are kept separate from the app and are excluded from this repository revision.

## Fresh source-labeled research set

100 records: 50 original ham labels and 50 original smishing labels. Source: Mishra and Soni (2022), DOI 10.17632/f45bkkt8pr.1, CC BY 4.0. The official landing page describes collection from internet images/OCR; it does not supply independent verification for every sender or transaction. Two downloaded repository mirrors had identical SHA-256 649844f1c62a6b27e145eaf17a65f7010c56c390e11a794ea8329993a05ba71e. The original archive checksum could not be verified.

Before scoring, source text was screened against all downloaded IEEE, IMC and UCI rows and archived project fixtures using normalized exact matches, URL/number templates and word-shingle similarity. Candidate variants were grouped, a representative selected per group and a fixed hash selected 50 per label. A separate fixed hash assigned 66 development records (33/33) and 34 reserved records (17/17). There was no engine-result filtering. These procedures reduce overlap but do not prove complete campaign independence; similar wording can remain across groups. Defanged inputs and source-row locators are retained in the private data bundle. This is convenience sampling, not random sampling from live consumer traffic. The following table describes the initial V1 source-label set, before source-label curation.

| Partition | Public 13 alerts on suspicious labels | Archived 38 | Candidate 41 | Candidate alerts on ham |
|---|---:|---:|---:|---:|
| Development: 33 suspicious, 33 ham | 0 | 6 | 24 | 0/33 |
| Reserved: 17 suspicious, 17 ham | 0 | 3 | 6 | 0/17 |

These are agreement counts with original research labels, **not real-world accuracy**. Some smishing labels appear to be advertisements, premium SMS promotions, or potentially genuine notices. Disputes are recorded separately; labels were not silently changed to improve scores. Human review is pending. The benign side is mostly informal older conversation, with few financial/service notices. The set does not fulfill broad modern coverage across jobs, remote support and recent legitimate bank/delivery notices. Eleven reserved source-labeled suspicious records produced no alert. The reserved set is now exposed and must be used only for regression in future tuning.

## Curated V2 set

The private deliverable includes a second 100-record set, still 50 suspicious and 50 source-labeled legitimate. Seventeen disputed smishing labels were excluded. Thirteen additional source messages were reviewed for suspicious text cues, and four federal agency-published samples/excerpts (FCC, IC3 and two IRS examples) were added. Destination-only defanging repairs a few V1 punctuation alterations. Source originals, locators, hashes, exclusions and the original V1 set are preserved. The final data has 99 English records and one Dutch source message; the English rule engine is not a Dutch-language detector. All labels remain AI/source-reviewed, not independently human-verified.

Curation happened after the final 41b engine freeze, without changing rules to fit the additions. Final counts were 27/33 suspicious alerts and 0/33 benign alerts in development; 6/17 suspicious alerts and 0/17 benign alerts in the organizational evaluation partition. Overall, 33/50 suspicious records alerted versus 10/50 archived and 0/50 public. The partitions include exposed/regression records; these are not a new blind-performance estimate. The corpus is older, mainly SMS, and lacks enough modern legitimate transactional notices. Do not call collection completion comprehensive release validation.

## Previous fixtures and field corpora

All 966 earlier authored/comparison rows were re-evaluated. Their 476 risky labels produced 471 candidate alerts; 476 benign labels produced zero; 14 ambiguous labels were kept separate. Outcomes on those rows were unchanged from the archived 38-pattern version.

The 43,710 original field rows were re-evaluated with original source hashes verified. Of the previously reserved 13,127 IEEE/IMC records, the archived version alerted on 9,526 and the candidate on 9,542. On 1,655 reserved UCI ham records, both alerted on zero. General UCI spam is unscored for fraud. Earlier development field rows produced 18,862 candidate alerts versus 18,825 archived alerts, with one existing UCI ham alert in both. Source labels, source age, campaign repetition and selection limit every interpretation of these counts.

The initial `.ac` repair removed five old bank-scam alerts using AC/ac-count. A narrower hostname-boundary check restored all five while retaining the domain false-warning fix. In the final 41b version, no previously caught source-positive old-field row or authored risky row was lost, and no new UCI ham alert appeared. One discarded, disputed social-advertisement record in V1 lost its earlier warning, as intended.

Python and the generated JavaScript produced identical rule lists across 44,776 scored inputs: 100 new records, 966 earlier fixtures and 43,710 old field rows. This includes repeated texts and is not a count of unique independent examples. The first report's fresh development key collided with an older comparison group; the corrected report retains both groups separately and preserves the initial report for traceability. After first reserved scoring, the AC/ac-count change was corrected using the five old-field regressions. Final reserved reruns are regression checks, not another untouched evaluation. Initial predictions and both engine freezes are retained.

## Verification and release gate

Local checks passed: engine generation, 21 Python tests, the existing 723-input parity check, DOM smoke checks, local privacy checks and the complete comparison above. Original public frozen fixtures remain unchanged.

A real Chromium layout/interaction run could not execute in the local workspace because the installed launcher lacked its browser binary and the vendor download was unavailable. The cloud browser could not connect to the private local preview. Neither attempt counts as a passed browser test. GitHub Actions is configured to run Chromium at 320×568, 360×640, 390×844, 412×915 and 1280×720. Deployment is gated on successful checks. Physical phone, virtual keyboard, screen reader and actual clipboard permission behavior still need review.

Publishing this candidate must not be described as certification, comprehensive scam detection, or independently reviewed real-world validation. Keep the research limitations available alongside any release statement. Roll back to bd55c02 if the replacement behaves incorrectly.

## Final packaging and remote checks

The delivered final set retains 100 distinct records in 91 recognized families. Shared phone/email destinations, close wording and recognizable Paytm-KYC/BVN variants are kept together in an organizational 66/34 split. Final regrouped counts: development 22/33 suspicious alerts, 0/33 ham; evaluation 11/17 suspicious alerts, 0/17 ham. Overall 33/50 suspicious records alerted and 17/50 were missed. Regrouping after exposure does not create a new blind result; the first V1 reserved result remains 6/17. A local validator confirmed source/message hashes, record counts, unique texts and no cross-partition family IDs.

The remote Chromium check passed on the matching engine at commit 49a7e39b22c17d82c5158ba3ebafca78a2ca8e2e: [Check Scam Rules run 18](https://github.com/Lukezaiger/action-request-hard-pairs/actions/runs/52514528320). The earlier browser failure was an outdated assertion that empty input should return a neutral no-match result; the test now explicitly expects the protective Enter a message first response. The correction changed the browser test, not the matching code. All five viewport checks, authored browser cases, practice navigation, clearing and offline checks passed. Physical-phone and assistive-technology review remains pending.
