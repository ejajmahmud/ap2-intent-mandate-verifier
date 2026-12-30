"""CLI entrypoint for ap2-intent-mandate-verifier."""
import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from .core import Ap2MandateError, compute_cart_digest, sign_mandate, verify_ap2_mandates


def _demo_reports() -> List[Dict[str, Any]]:
    user_sec = "demo-user-secret"
    merch_sec = "demo-merchant-secret"
    cart = {
        "cart_id": "cart-demo-1",
        "merchant_id": "acme-store",
        "currency": "USD",
        "items": [{"sku": "WIDGET-A", "quantity": 2, "unit_price_minor": 1250}],
        "tax_minor": 200,
        "shipping_minor": 300,
        "total_minor": 3000,
    }
    digest = compute_cart_digest(cart)
    intent = {
        "mandate_id": "intent-demo-1",
        "cart_digest": digest,
        "currency": "USD",
        "max_amount_minor": 4000,
        "allowed_merchants": ["acme-store"],
        "allowed_skus": ["WIDGET-A"],
        "issued_at": 1700000000,
        "expires_at": 1700003600,
    }
    intent["signature"] = sign_mandate(intent, secret=user_sec, signer_role="user", key_id="user-k1")
    cart["signature"] = sign_mandate(cart, secret=merch_sec, signer_role="merchant", key_id="merch-k1")

    ok = verify_ap2_mandates(intent, cart, user_secret=user_sec, merchant_secret=merch_sec, now_ts=1700000100)
    tampered_cart = dict(cart)
    tampered_cart["total_minor"] = 9999
    bad = verify_ap2_mandates(intent, tampered_cart, user_secret=user_sec, merchant_secret=merch_sec, now_ts=1700000100)
    return [ok.to_dict(), bad.to_dict()]


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="ap2-intent-mandate-verifier",
        description="Verify AP2 Intent & Cart Mandates: digest binding, minor-unit limits, allowlists, TTL, and signatures.",
    )
    parser.add_argument("--demo", action="store_true", help="Run built-in valid and tampered AP2 mandate demos")
    parser.add_argument("--input", type=str, help="Path to JSON payload with intent_mandate, cart_mandate, and secrets")
    parser.add_argument("--json", action="store_true", help="Emit JSON output")
    args = parser.parse_args(argv)

    if args.demo:
        reports = _demo_reports()
        if args.json:
            print(json.dumps({"demo": True, "reports": reports}, indent=2))
        else:
            for idx, rep in enumerate(reports, start=1):
                print(
                    f"demo[{idx}] valid={rep['valid']} digest_matched={rep['digest_matched']} "
                    f"total_minor={rep['computed_total_minor']} findings={len(rep['findings'])}"
                )
        return 0

    if not args.input:
        parser.error("Provide --input <path> or --demo")

    try:
        data = json.loads(Path(args.input).read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise Ap2MandateError("input JSON must be an object")
        report = verify_ap2_mandates(
            data.get("intent_mandate", {}),
            data.get("cart_mandate", {}),
            user_secret=str(data.get("user_secret", "")),
            merchant_secret=str(data.get("merchant_secret", "")),
            now_ts=data.get("now_ts"),
        )
    except (OSError, json.JSONDecodeError, Ap2MandateError) as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(
            f"valid={report.valid} digest_matched={report.digest_matched} "
            f"total_minor={report.computed_total_minor} findings={len(report.findings)}"
        )
        for f in report.findings:
            print(f"[{f.severity}] {f.code} ({f.field}): {f.message}")
    return 0 if report.valid else 1


if __name__ == "__main__":
    raise SystemExit(main())
