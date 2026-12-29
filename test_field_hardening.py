"""Independent authored boundaries for changes suggested by source SMS text."""
import unittest
from rules import inspect_message

class FieldHardening(unittest.TestCase):
    def test_service_deactivation(self):
        for t in [
            'Your debit card has been de-activated. To re-activate call customer care on 8005550101.',
            'Your account will be de activated. Contact our helpline 8005550102 immediately.',
        ]:
            self.assertIn('service_pressure',dict(inspect_message(t)))

    def test_bank_dispute_shorthand_is_caution(self):
        for t in [
            'Card charge alert. Call 8005550103 if u did NOT perform this TXN.',
            'A transaction was made. If unauthorised follow this link https://example.invalid/check.',
        ]:
            self.assertIn('dispute_route',dict(inspect_message(t)))
            self.assertNotIn('dispute_route',dict(inspect_message(t,False)))

    def test_awards_and_windfalls_are_cautions(self):
        for name,t in [
            ('prize_contact','You have won a prize. Call 8005550104 to claim your award.'),
            ('prize_contact','You are selected for a gift. Visit https://example.invalid/claim.'),
            ('windfall_contact','Contact me about your unclaimed bequest payment at agent@example.invalid.'),
            ('windfall_contact','I have 8 million dollars to transfer to you for charity. Email agent@example.invalid.'),
        ]:
            self.assertIn(name,dict(inspect_message(t)))
            self.assertNotIn(name,dict(inspect_message(t,False)))

    def test_no_false_warning_from_ac_domain(self):
        self.assertFalse(inspect_message('A friend invited you. See www.example.ac/u/friend. To stop these notices send STOP.'))
        self.assertIn('service_pressure',dict(inspect_message('Your bank AC has been disabled. Please visit https://example.invalid to regain access.')))
        self.assertIn('service_pressure',dict(inspect_message('Your ac-count is suspended. Contact customer care immediately.')))

    def test_international_and_shortened_bank_wording(self):
        for name,t in [
            ('verify_identity_route','Please verify your account details.www.example.tk'),
            ('service_pressure','Your wallet KYC has been suspended. Office PH 8005550105.'),
            ('dispute_route','If an unauthorized person accessed your account, please access the link below http:/192.0.2.1/order.'),
            ('prize_contact','Your number has won a prize. Contact Agent Smith: claims@example.invalid.'),
            ('refund_route','You are entitled to claim compensation. Reply CLAIM for info.'),
            ('security_answers_route','Choose your existing security questions and answers. Click https://example.invalid/login.'),
        ]:
            self.assertIn(name,dict(inspect_message(t)),t)

    def test_ordinary_and_educational_contexts(self):
        for t in [
            'Congratulations on winning the school art prize. The certificate is at reception.',
            'Your bank never asks you to call a number supplied in a message to re-activate your card.',
            'Never call 8005550104 to claim an unexpected prize.',
            'Scammers may ask you to contact them for an unclaimed bequest payment.',
            'The estate lawyer we hired will discuss the inheritance at our scheduled appointment.',
            'Your debit card is active. You can see its status in the official app.',
        ]:
            self.assertFalse(inspect_message(t),t)

if __name__=='__main__':unittest.main()
