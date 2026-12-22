# GriftGuard

GriftGuard is a private, on-device checker for suspicious texts, emails, or pop-ups. It uses the same ten action-request rules and plain-English explanations as `rules.py`, including the utility-shutoff rule that can match a payment demand in the sentence after its countdown.

## Use the web page

Open `index.html` in a modern browser. Paste a message and choose **Check message**, or try either built-in sample. **Clear** removes the text and result.

The page is self-contained plain HTML, CSS, and JavaScript. It uses no external libraries, fonts, analytics, or network requests; the text is checked locally in the browser and is not sent or saved. For the terminal benchmark, run `python3 run_eval.py`.

## Important limitations

GriftGuard is a pattern-based warning aid, not a scam detector or safety guarantee. A warning is not proof that a message is fraudulent, and no match does not establish that it is safe. These rules can miss unfamiliar wording and may sometimes flag benign messages. Verify requests through a company's official app or a trusted contact method; never share one-time codes, card details, or remote access with someone who contacted you first.

The paired benchmark files are small, hand-written examples, not a representative sample of real messages. Their catch and false-alarm rates describe only those examples and should not be generalized to real-world performance. Keep `holdout_v1.json` frozen once created; add new unseen wording to `holdout_v2.json` before editing rules.
