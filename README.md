# ScamSnag

ScamSnag is a lightweight, 100% local text checker for risky action requests and scam patterns. It looks for warning signs in a message you paste, such as requests for one-time codes, remote access, gift cards, or urgent payments.

ScamSnag uses simple text rules only. It does not use AI models, cloud services, analytics, tracking, or external libraries. The text stays on your device and is not sent or saved.

## Try it

Open `index.html` in a modern browser:

1. Paste a suspicious text, email, or pop-up.
2. Choose **Check message**.
3. Review any warning signs the local rules find.
4. Use **Clear** to remove the message and result.

You can also browse 20 fictional practice messages or try the built-in scam and normal-alert examples.

## Run the local checks

For the terminal benchmark:

```bash
python3 run_eval.py
python3 run_eval.py --holdout-v2
```

ScamSnag uses only Python's standard library for the terminal checks and plain HTML, CSS, and JavaScript in the browser.

## What it does and does not do

ScamSnag is a pattern-based warning aid, not a guarantee. A warning does not prove that a message is fraudulent, and no warning does not prove that a message is safe. The rules may miss unfamiliar wording or flag harmless messages.

Verify requests through the company's official app or a trusted contact method. Never share one-time codes, card details, or remote access with someone who contacted you first.

The included benchmark files are small, hand-written examples, not a representative sample of real messages. Their results describe only those examples and should not be treated as real-world accuracy.
