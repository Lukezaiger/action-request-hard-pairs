"""Invented development pairs for real-message patterns. Never field data."""
import unittest
from rules import inspect_message,CAUTIONS
from signals import SIGNALS
import json
from pathlib import Path
TRIGGERS = [
    ('balance_credentials','Try wallet-login[.]invalid. Username: trial742 P***word: x729w. Balance: $52,361.15'),
    ('balance_credentials','[hxxps://ledger-example[.]invalid] Your new login code: 673819, remaining value 6,440.00'),
    ('balance_credentials','Total $7000.00, Password: sample991. Sign in at www.example.invalid'),
    ('service_pressure','Your SIM will be blocked tonight. Contact customer care immediately.'),
    ('service_pressure','Your wallet has been frozen. Please go to https://account.invalid to restore it.'),
    ('service_pressure','We could not collect your monthly payment. Please visit https://payment.invalid'),
    ('service_pressure','Your power will be disconnected today. Contact +1 (202) 555-0104 urgently.'),
    ('dispute_route','New beneficiary added. If you did not request this, please visit https://help.invalid'),
    ('dispute_route','A new payee was added. Dial 202-555-0165 to stop it.'),
    ('verify_identity_route','Please click here to update your KYC details.'),
    ('verify_identity_route','Please update your payment details at example.invalid/account'),
    ('delivery_route','A surcharge on your package is unpaid. Pay at parcel-notice[.]invalid'),
    ('delivery_route','Unable to deliver your parcel. Please confirm your address.'),
    ('refund_route','Claim your tax refund here https://rebate.invalid/now'),
    ('refund_route','Your reward points will expire by Friday. Click here to redeem in cash.'),
    ('family_number_change',"Hi Dad. I smashed my phone. Message my new number now."),
    ('family_number_change',"Hey Mom, I'm texting from a spare phone. Can you send me some cash?"),
    ('earnings_link','You can earn $640 every day. See https://investment.invalid'),
    ('fake_check','Send the rest of the cheque to the supplier after it clears.'),
    ('irreversible_payment','Please buy prepaid cards. Text the codes to our clerk.'),
    ('secret_request','With your PIN I can fix it. What is it?'),
]
ORDINARY = [
    'Mum, happy birthday! Enjoy your new phone.',
    'I bought Dad a replacement phone last week.',
    "I lost my phone last year. Mum got me a new one.",
    'Mum called about dinner. I will check the time.',
    'Did you order the new phone for your dad?',
    'We will never ask you to click here to update your payment details.',
    'Your package has been delivered. Track it at https://example.invalid.',
    'Your package arrives on Tuesday. Tracking details https://example.invalid',
    'Track your parcel at order.example.invalid/track',
    'Your monthly bill is available. Sign in at https://account.invalid.',
    'Your subscription card expires in July. Log in to the official app to update your payment method.',
    'Your payment failed. Open your banking app to update your payment details.',
    'Your account was locked last month. Visit https://example.invalid/help to review the policy.',
    'You added a new payee. Call the number printed on your card if necessary.',
    'Your account is suspended. Contact your local branch in person.',
    'To check your identity, please visit a local branch with two forms of ID.',
    'You received a tax refund yesterday. No action is required.',
    'Login code: 123456. Never share it. Learn more at https://example.invalid.',
    'Balance $400.30. Check your monthly statement at bank.example.invalid',
    'The new password policy is in the handbook at example.invalid.',
    'Your parcel was delayed. Do not click links in unexpected messages.',
    'Never click here to update your KYC or email us your PIN.',
    'Buy gift cards at the charity sale to support our library.',
    'Your service will be disconnected per your request. Please return the router to our office.',
    'A payment was attempted from a new device. Open your saved app yourself to check.',
    'Click https://example.invalid/cafe to see our menu. Your service is blocked.',
    'The package was delivered. Click here for the receipt.',
]
class SMSCases(unittest.TestCase):
    def test_positive(self):
        for name,text in TRIGGERS:
            with self.subTest(rule=name,text=text):
                self.assertIn(name,dict(inspect_message(text)))
                self.assertEqual(name not in CAUTIONS,name in dict(inspect_message(text,False)))
    def test_controls(self):
        for text in ORDINARY:
            with self.subTest(text=text):
                self.assertEqual([],inspect_message(text))
    def test_interleaved(self):
        for text in [
            "Never disclose a code. Now visit wallet.invalid to update your KYC.",
            "Buy gift cards at the charity sale and send the codes to me.",
            "Don't share PINs. Your SIM is blocked. Call customer care immediately.",
        ]:
            self.assertTrue(inspect_message(text,False),text)
    def test_metadata(self):
        actions=json.loads((Path(__file__).parent/'rule_actions.json').read_text())
        for name,(level,title,pat,cond,reason,action) in SIGNALS.items():
            self.assertIn(level,('warning','caution'))
            self.assertTrue(title and reason and action)
            self.assertEqual(action,actions[name])

