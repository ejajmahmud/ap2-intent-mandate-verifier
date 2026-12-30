"""Core verifiers for Agent Payments Protocol (AP2) Intent and Cart Mandates."""
import hashlib
import hmac
import json
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


VALID_SIGNER_ROLES = {"user", "merchant", "agent"}


class Ap2MandateError(ValueError):
    """Raised when an AP2 mandate payload is structurally invalid."""


@dataclass(frozen=True)
class MandateFinding:
    """Single validation or cryptographic finding from AP2 mandate verification."""

    code: str
    severity: str
    field: str
    message: str

    def to_dict(self) -> Dict[str, str]:
        return {
            "code": self.code,
            "severity": self.severity,
            "field": self.field,
            "message": self.message,
        }


@dataclass(frozen=True)
class MandateVerificationReport:
    """Result of verifying an AP2 Intent Mandate against a Cart Mandate."""

    valid: bool
    cart_digest: str
    digest_matched: bool
    computed_total_minor: int
    intent_signature_valid: bool
    cart_signature_valid: bool
    findings: List[MandateFinding] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "valid": self.valid,
            "cart_digest": self.cart_digest,
            "digest_matched": self.digest_matched,
            "computed_total_minor": self.computed_total_minor,
            "intent_signature_valid": self.intent_signature_valid,
            "cart_signature_valid": self.cart_signature_valid,
            "findings": [f.to_dict() for f in self.findings],
        }


def _is_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _canonical_payload_bytes(mandate: Dict[str, Any]) -> bytes:
    unsigned = {k: v for k, v in mandate.items() if k != "signature"}
    return json.dumps(unsigned, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def compute_cart_digest(cart_mandate: Dict[str, Any]) -> str:
    """Compute canonical SHA-256 hex digest for an AP2 Cart Mandate (excluding signature)."""
    if not isinstance(cart_mandate, dict):
        raise Ap2MandateError("cart_mandate must be a dictionary")
    core_cart = {
        "cart_id": cart_mandate.get("cart_id", ""),
        "merchant_id": cart_mandate.get("merchant_id", ""),
        "currency": str(cart_mandate.get("currency", "")).upper(),
        "items": cart_mandate.get("items", []),
        "tax_minor": cart_mandate.get("tax_minor", 0),
        "shipping_minor": cart_mandate.get("shipping_minor", 0),
        "total_minor": cart_mandate.get("total_minor", 0),
    }
    encoded = json.dumps(core_cart, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def sign_mandate(
    mandate: Dict[str, Any],
    *,
    secret: str,
    signer_role: str,
    key_id: str,
) -> Dict[str, str]:
    """Sign an AP2 mandate using HMAC-SHA256 over canonical fields."""
    if not isinstance(mandate, dict):
        raise Ap2MandateError("mandate must be a dictionary")
    if not secret:
        raise Ap2MandateError("secret must be non-empty")
    if signer_role not in VALID_SIGNER_ROLES:
        raise Ap2MandateError(f"signer_role must be one of {sorted(VALID_SIGNER_ROLES)}")
    if not key_id:
        raise Ap2MandateError("key_id must be non-empty")

    payload_bytes = _canonical_payload_bytes(mandate)
    message = f"{signer_role}|{key_id}|".encode("utf-8") + payload_bytes
    sig_hex = hmac.new(secret.encode("utf-8"), message, hashlib.sha256).hexdigest()
    return {
        "alg": "HMAC-SHA256",
        "key_id": key_id,
        "signer_role": signer_role,
        "value": sig_hex,
    }


def verify_mandate_signature(
    mandate: Dict[str, Any],
    *,
    secret: str,
    expected_role: str,
    field_prefix: str,
) -> List[MandateFinding]:
    """Verify structural metadata and HMAC-SHA256 signature on an AP2 mandate."""
    findings: List[MandateFinding] = []
    sig_obj = mandate.get("signature")
    if not isinstance(sig_obj, dict):
        findings.append(
            MandateFinding("SIGNATURE_MISSING", "error", f"{field_prefix}.signature", "Mandate signature block missing")
        )
        return findings

    alg = sig_obj.get("alg")
    key_id = sig_obj.get("key_id")
    role = sig_obj.get("signer_role")
    value = sig_obj.get("value")

    if alg != "HMAC-SHA256":
        findings.append(
            MandateFinding(
                "SIGNATURE_ALG_UNSUPPORTED",
                "error",
                f"{field_prefix}.signature.alg",
                f"Expected alg HMAC-SHA256, got '{alg}'",
            )
        )
    if not isinstance(key_id, str) or not key_id.strip():
        findings.append(
            MandateFinding("SIGNATURE_KEY_ID_MISSING", "error", f"{field_prefix}.signature.key_id", "key_id required")
        )
    if role != expected_role:
        findings.append(
            MandateFinding(
                "SIGNATURE_ROLE_MISMATCH",
                "error",
                f"{field_prefix}.signature.signer_role",
                f"Expected signer_role '{expected_role}', got '{role}'",
            )
        )
    if not isinstance(value, str) or not value:
        findings.append(
            MandateFinding("SIGNATURE_VALUE_MISSING", "error", f"{field_prefix}.signature.value", "signature value missing")
        )
        return findings

    if not secret:
        findings.append(
            MandateFinding("VERIFICATION_SECRET_MISSING", "error", field_prefix, "Verification secret not provided")
        )
        return findings

    payload_bytes = _canonical_payload_bytes(mandate)
    expected_msg = f"{role}|{key_id}|".encode("utf-8") + payload_bytes
    expected_hex = hmac.new(secret.encode("utf-8"), expected_msg, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(value, expected_hex):
        findings.append(
            MandateFinding(
                "SIGNATURE_INVALID",
                "error",
                f"{field_prefix}.signature.value",
                "Mandate HMAC signature verification failed",
            )
        )
    return findings


def verify_ap2_mandates(
    intent_mandate: Dict[str, Any],
    cart_mandate: Dict[str, Any],
    *,
    user_secret: str,
    merchant_secret: str,
    now_ts: Optional[int] = None,
    max_ttl_seconds: int = 86400,
) -> MandateVerificationReport:
    """Verify Intent and Cart Mandates for digest binding, spend limits, allowlists, TTL, and signatures."""
    if not isinstance(intent_mandate, dict) or not isinstance(cart_mandate, dict):
        raise Ap2MandateError("intent_mandate and cart_mandate must be dictionaries")

    findings: List[MandateFinding] = []
    now = int(time.time()) if now_ts is None else int(now_ts)

    # 1. Cart arithmetic & minor-unit checks
    items = cart_mandate.get("items")
    computed_items_total = 0
    if not isinstance(items, list) or not items:
        findings.append(MandateFinding("CART_ITEMS_EMPTY", "error", "cart.items", "Cart must contain >= 1 line item"))
    else:
        for idx, item in enumerate(items):
            if not isinstance(item, dict):
                findings.append(MandateFinding("CART_ITEM_INVALID", "error", f"cart.items[{idx}]", "Item must be dict"))
                continue
            qty = item.get("quantity")
            unit_minor = item.get("unit_price_minor")
            if not _is_int(qty) or qty <= 0:
                findings.append(
                    MandateFinding("CART_QTY_INVALID", "error", f"cart.items[{idx}].quantity", "Quantity must be int > 0")
                )
            elif not _is_int(unit_minor) or unit_minor < 0:
                findings.append(
                    MandateFinding(
                        "CART_PRICE_NOT_MINOR_INT",
                        "error",
                        f"cart.items[{idx}].unit_price_minor",
                        "unit_price_minor must be non-negative integer minor units",
                    )
                )
            else:
                computed_items_total += qty * unit_minor

    tax_minor = cart_mandate.get("tax_minor", 0)
    shipping_minor = cart_mandate.get("shipping_minor", 0)
    declared_total = cart_mandate.get("total_minor")
    if not _is_int(tax_minor) or tax_minor < 0 or not _is_int(shipping_minor) or shipping_minor < 0:
        findings.append(
            MandateFinding("CART_FEES_INVALID", "error", "cart", "tax_minor and shipping_minor must be int >= 0")
        )
        computed_total = computed_items_total
    else:
        computed_total = computed_items_total + tax_minor + shipping_minor

    if not _is_int(declared_total) or declared_total < 0:
        findings.append(
            MandateFinding("CART_TOTAL_INVALID", "error", "cart.total_minor", "total_minor must be int >= 0")
        )
    elif declared_total != computed_total:
        findings.append(
            MandateFinding(
                "CART_TOTAL_MISMATCH",
                "error",
                "cart.total_minor",
                f"Declared total {declared_total} does not match computed {computed_total}",
            )
        )

    # 2. Digest binding
    actual_digest = compute_cart_digest(cart_mandate)
    expected_digest = str(intent_mandate.get("cart_digest", ""))
    digest_matched = bool(expected_digest) and hmac.compare_digest(actual_digest, expected_digest)
    if not digest_matched:
        findings.append(
            MandateFinding(
                "CART_DIGEST_MISMATCH",
                "error",
                "intent.cart_digest",
                "Intent cart_digest does not match canonical Cart Mandate SHA-256 digest",
            )
        )

    # 3. Currency & spend cap
    intent_cur = str(intent_mandate.get("currency", "")).upper()
    cart_cur = str(cart_mandate.get("currency", "")).upper()
    if len(intent_cur) != 3 or intent_cur != cart_cur:
        findings.append(
            MandateFinding(
                "CURRENCY_MISMATCH",
                "error",
                "currency",
                f"Currency mismatch between intent '{intent_cur}' and cart '{cart_cur}'",
            )
        )

    max_amount_minor = intent_mandate.get("max_amount_minor")
    if not _is_int(max_amount_minor) or max_amount_minor <= 0:
        findings.append(
            MandateFinding("INTENT_CAP_INVALID", "error", "intent.max_amount_minor", "max_amount_minor must be int > 0")
        )
    elif computed_total > max_amount_minor:
        findings.append(
            MandateFinding(
                "SPEND_LIMIT_EXCEEDED",
                "error",
                "cart.total_minor",
                f"Cart total {computed_total} exceeds intent cap {max_amount_minor}",
            )
        )

    # 4. Merchant & SKU allowlists
    merchant_id = str(cart_mandate.get("merchant_id", ""))
    allowed_merchants = intent_mandate.get("allowed_merchants")
    if isinstance(allowed_merchants, list) and allowed_merchants:
        if merchant_id not in allowed_merchants:
            findings.append(
                MandateFinding(
                    "MERCHANT_NOT_ALLOWLISTED",
                    "error",
                    "cart.merchant_id",
                    f"Merchant '{merchant_id}' is not in intent allowed_merchants",
                )
            )
    allowed_skus = intent_mandate.get("allowed_skus")
    if isinstance(allowed_skus, list) and allowed_skus and isinstance(items, list):
        for idx, item in enumerate(items):
            if isinstance(item, dict):
                sku = item.get("sku")
                if sku not in allowed_skus:
                    findings.append(
                        MandateFinding(
                            "SKU_NOT_ALLOWLISTED",
                            "error",
                            f"cart.items[{idx}].sku",
                            f"SKU '{sku}' is not in intent allowed_skus",
                        )
                    )

    # 5. TTL expiry
    issued_at = intent_mandate.get("issued_at")
    expires_at = intent_mandate.get("expires_at")
    if not _is_int(issued_at) or not _is_int(expires_at):
        findings.append(
            MandateFinding("MANDATE_TTL_MISSING", "error", "intent.expires_at", "issued_at and expires_at ints required")
        )
    else:
        if expires_at <= issued_at:
            findings.append(
                MandateFinding("MANDATE_TTL_INVERTED", "error", "intent.expires_at", "expires_at must exceed issued_at")
            )
        if expires_at < now:
            findings.append(
                MandateFinding("MANDATE_EXPIRED", "error", "intent.expires_at", "Intent mandate has expired")
            )
        if max_ttl_seconds > 0 and (expires_at - issued_at) > max_ttl_seconds:
            findings.append(
                MandateFinding(
                    "MANDATE_TTL_EXCEEDS_MAX",
                    "error",
                    "intent.expires_at",
                    f"Mandate TTL {expires_at - issued_at}s exceeds policy max {max_ttl_seconds}s",
                )
            )

    # 6. Dual HMAC signatures
    intent_sig_findings = verify_mandate_signature(
        intent_mandate, secret=user_secret, expected_role="user", field_prefix="intent"
    )
    cart_sig_findings = verify_mandate_signature(
        cart_mandate, secret=merchant_secret, expected_role="merchant", field_prefix="cart"
    )
    findings.extend(intent_sig_findings)
    findings.extend(cart_sig_findings)

    return MandateVerificationReport(
        valid=not any(f.severity == "error" for f in findings),
        cart_digest=actual_digest,
        digest_matched=digest_matched,
        computed_total_minor=computed_total,
        intent_signature_valid=len(intent_sig_findings) == 0,
        cart_signature_valid=len(cart_sig_findings) == 0,
        findings=findings,
    )
