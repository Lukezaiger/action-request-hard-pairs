"""Development checks, including ordinary contexts and separate malicious requests."""
import unittest
from rules import inspect_message, CAUTIONS
from matching import normalize_text

class ConsumerCases(unittest.TestCase):
    def test_ordinary_descriptions(self):
        for text in [
            "The team can send you a security code if you choose.",
            "If someone asks you to send your verification code, hang up and report it.",
            "Read your verification code in the official app.",
            "Remember, scammers often tell people to transfer money to a safe account.",
            "Do not send a code, click the link or reply with your password.",
            "Never send money, buy gift cards or share your PIN.",
            "Click https://example.invalid/cafe to see the menu. Your account is locked.",
            "Your transfer of $200 via Venmo is complete.",
            "Please Venmo me $24 for your half of dinner.",
            "Our training guide explains how to spot malicious PowerShell paste attacks.",
            "Your account is locked.\n\nVisit https://example.invalid/library for the book list.",
        ]:
            with self.subTest(text=text):
                self.assertEqual(inspect_message(text), [])

    def test_explicit_requests(self):
        for expected, text in [
            ("secret_request", "Do not ignore this notice and send the verification code now."),
            ("secret_request", "Please give me the code we just texted you."),
            ("secret_request", "Our agent will never ask you for your PIN. Now send us your password."),
            ("secret_request", "Your account recovery code arrived. Read it back to me please."),
            ("urgent_suspicious_link", "Pay the $0.45 delivery fee via hxxps://redelivery-test[.]top to avoid return."),
            ("fake_check", "We will send you a check to purchase equipment from our vendor."),
            ("callback_impersonation","Fraud alert. Contact us immediately on 800-555-0102 to freeze the payment."),
            ("remote_control", "Never install junk; send your AnyDesk session ID now."),
            ("irreversible_payment","Please send a payment of $2,000.50 in Bitcoin within 20 minutes."),
            ("share_otp", "Never share your PIN, but please send your security code."),
        ]:
            with self.subTest(text=text):
                self.assertIn(expected, dict(inspect_message(text, include_caution=False)))

    def test_caution_is_separate(self):
        text="Oh, wrong number. You seem really kind. What's your name?"
        self.assertIn("wrong_number_rapport",dict(inspect_message(text)))
        self.assertFalse(inspect_message(text,False))
        mixed=text+" Please send your password."
        self.assertIn("secret_request",dict(inspect_message(mixed,False)))
        self.assertFalse(CAUTIONS & dict(inspect_message(mixed,False)).keys())

    def test_normalization(self):
        self.assertEqual(normalize_text("hxxps://example[.]invalid"),"https://example.invalid")
        self.assertEqual(normalize_text("Привет мир! Here is the code."),"Привет мир! Here is the code.")
        self.assertIn("secret_request",dict(inspect_message("Sеnd your verifi\u200bcation   code now.")))

