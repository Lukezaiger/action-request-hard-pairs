# Credits and scope

Lucas Zaiger created ScamSnag and retains the publication decision. The starting point for this private candidate is [the public revision bd55c02](https://github.com/Lukezaiger/action-request-hard-pairs/tree/bd55c02e8010160c799b069dd190e71fa5c051a8) and the earlier private Phase 1 and legacy changes.

Gemini supplied the 100-message consumer benchmark, the 18-rule proposal, the development and comparison sets, and ideas for normalization, cautions, callbacks, job offers and QR payments. ChatGPT recovered the proposal, combined it with the legacy changes, implemented the revised matcher, and ran this comparison. Copilot, Ratchet and Shimmer contributed earlier review work. This build has not received their independent approval.

The original code is copyright Lucas Zaiger. Code is licensed under AGPL-3.0-or-later. Practice examples and educational text carry the project's CC BY-SA 4.0 notice. Third-party test excerpts retain their source attribution in after_freeze.json and are outside the app.

## Guidance used to check the risk categories

- The [FTC text scam report](https://www.ftc.gov/news-events/data-visualizations/data-spotlight/2025/04/top-text-scams-2024) describes delivery, work, bank alert, toll and wrong-number schemes.
- The FTC explains [fake checks](https://consumer.ftc.gov/articles/how-spot-avoid-and-report-fake-check-scams), [job scams](https://consumer.ftc.gov/articles/job-scams) and [tech support impersonation](https://consumer.ftc.gov/articles/how-spot-avoid-and-report-tech-support-scams).
- Its guidance on [recovery fees](https://consumer.ftc.gov/articles/refund-and-recovery-scams), [family emergencies](https://consumer.ftc.gov/articles/scammers-use-fake-emergencies-steal-your-money), [government impersonation](https://consumer.ftc.gov/articles/how-avoid-government-impersonation-scam) and [cryptocurrency](https://consumer.ftc.gov/articles/what-know-about-cryptocurrency-and-scams) informs the verification advice.

These sources describe risks. They do not validate the individual matching rules, synthetic labels, or measured rates. The app itself makes no requests to these sites.

## December 29, 2026 revision

Lucas Zaiger requested completion of the real-message set and hardening in ChatGPT. ChatGPT recovered and verified the 38-rule archive, assembled a separate source-labeled 100-record research set, recorded disputed source labels, added three cautious signals, repaired deactivated-card and contact wording, and checked the candidate against the published and archived engines. The research source is Mishra and Soni (2022), *SMS PHISHING DATASET FOR MACHINE LEARNING AND PATTERN RECOGNITION*, DOI [10.17632/f45bkkt8pr.1](https://doi.org/10.17632/f45bkkt8pr.1), CC BY 4.0 as stated on the original landing page. Two retrieved repository mirrors matched each other byte-for-byte; the original archive checksum was unavailable. The data itself is excluded from this repository revision. Earlier contributors' credits remain above. No independent human label review is claimed.
