import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from ap2_intent_mandate_verifier import (
    Ap2MandateError,
    compute_cart_digest,
    sign_mandate,
    verify_ap2_mandates,
)
from ap2_intent_mandate_verifier.cli import main


class TestAp2IntentMandateVerifier(unittest.TestCase):
    def _signed_pair(self):
        user_sec = "u-secret"
        merch_sec = "m-secret"
        cart = {
            "cart_id": "c-1",
            "merchant_id": "merchant-1",
            "currency": "USD",
            "items": [{"sku": "SKU-1", "quantity": 2, "unit_price_minor": 1000}],
            "tax_minor": 200,
            "shipping_minor": 100,
            "total_minor": 2300,
        }
        intent = {
            "mandate_id": "i-1",
            "cart_digest": compute_cart_digest(cart),
            "currency": "USD",
            "max_amount_minor": 3000,
            "allowed_merchants": ["merchant-1"],
            "allowed_skus": ["SKU-1"],
            "issued_at": 1700000000,
            "expires_at": 1700001800,
        }
        intent["signature"] = sign_mandate(intent, secret=user_sec, signer_role="user", key_id="uk1")
        cart["signature"] = sign_mandate(cart, secret=merch_sec, signer_role="merchant", key_id="mk1")
        return intent, cart, user_sec, merch_sec

    def test_valid_mandates_pass(self):
        intent, cart, u_sec, m_sec = self._signed_pair()
        rep = verify_ap2_mandates(intent, cart, user_secret=u_sec, merchant_secret=m_sec, now_ts=1700000500)
        self.assertTrue(rep.valid)
        self.assertTrue(rep.digest_matched)
        self.assertTrue(rep.intent_signature_valid)
        self.assertTrue(rep.cart_signature_valid)
        self.assertEqual(rep.computed_total_minor, 2300)

    def test_cart_tampering_and_spend_limit_blocked(self):
        intent, cart, u_sec, m_sec = self._signed_pair()
        cart["items"][0]["unit_price_minor"] = 2000
        cart["total_minor"] = 4300
        cart["signature"] = sign_mandate(cart, secret=m_sec, signer_role="merchant", key_id="mk1")
        rep = verify_ap2_mandates(intent, cart, user_secret=u_sec, merchant_secret=m_sec, now_ts=1700000500)
        codes = {f.code for f in rep.findings}
        self.assertFalse(rep.valid)
        self.assertIn("CART_DIGEST_MISMATCH", codes)
        self.assertIn("SPEND_LIMIT_EXCEEDED", codes)

    def test_merchant_sku_allowlist_and_currency_checks(self):
        intent, cart, u_sec, m_sec = self._signed_pair()
        cart["merchant_id"] = "rogue-merchant"
        cart["currency"] = "EUR"
        cart["items"][0]["sku"] = "SKU-BANNED"
        rep = verify_ap2_mandates(intent, cart, user_secret=u_sec, merchant_secret=m_sec, now_ts=1700000500)
        codes = {f.code for f in rep.findings}
        self.assertIn("MERCHANT_NOT_ALLOWLISTED", codes)
        self.assertIn("SKU_NOT_ALLOWLISTED", codes)
        self.assertIn("CURRENCY_MISMATCH", codes)

    def test_expired_and_invalid_signature_rejected(self):
        intent, cart, u_sec, m_sec = self._signed_pair()
        rep = verify_ap2_mandates(intent, cart, user_secret="wrong", merchant_secret=m_sec, now_ts=1700009999)
        codes = {f.code for f in rep.findings}
        self.assertIn("MANDATE_EXPIRED", codes)
        self.assertIn("SIGNATURE_INVALID", codes)
        self.assertFalse(rep.intent_signature_valid)

    def test_invalid_inputs_raise_error(self):
        with self.assertRaises(Ap2MandateError):
            compute_cart_digest("not-a-dict")  # type: ignore[arg-type]
        with self.assertRaises(Ap2MandateError):
            sign_mandate({}, secret="s", signer_role="invalid", key_id="k1")

    def test_cli_demo_and_input(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main(["--demo", "--json"])
        self.assertEqual(rc, 0)
        demo = json.loads(buf.getvalue())
        self.assertTrue(demo["reports"][0]["valid"])
        self.assertFalse(demo["reports"][1]["valid"])

        intent, cart, u_sec, m_sec = self._signed_pair()
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "ap2.json"
            p.write_text(
                json.dumps(
                    {
                        "intent_mandate": intent,
                        "cart_mandate": cart,
                        "user_secret": u_sec,
                        "merchant_secret": m_sec,
                        "now_ts": 1700000100,
                    }
                ),
                encoding="utf-8",
            )
            out = io.StringIO()
            with redirect_stdout(out):
                rc2 = main(["--input", str(p), "--json"])
            self.assertEqual(rc2, 0)
            self.assertTrue(json.loads(out.getvalue())["valid"])


if __name__ == "__main__":
    unittest.main()
