# AP2 Intent Mandate Verifier ⚡

<p align="center">
  <img src="assets/architecture.svg" alt="AP2 Intent Mandate Verifier Architecture" width="100%">
</p>

<p align="center">
  <a href="https://github.com/ejajmahmud/ap2-intent-mandate-verifier/releases"><img src="https://img.shields.io/github/v/release/ejajmahmud/ap2-intent-mandate-verifier?color=blue&label=version" alt="GitHub release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT"></a>
  <a href="https://www.python.org/"><img src="https://img.shields.io/badge/python-3.9+-3776AB.svg?style=flat&logo=python&logoColor=white" alt="Python 3.9+"></a>
  <a href="https://github.com/ejajmahmud/ap2-intent-mandate-verifier/actions"><img src="https://img.shields.io/badge/tests-passing-brightgreen.svg" alt="Tests"></a>
</p>

**AP2 Intent Mandate Verifier** is a production-ready developer tool and connector: Verifies Agent Payments Protocol (AP2) Intent & Cart Mandates via SHA-256 cart-digest binding, minor-unit spend caps, merchant/SKU allowlists, TTL expiry, and HMAC signature verification.

---

## 🚀 Problem Statement

Autonomous commerce agents executing purchases via AP2 mandates can suffer cart substitution attacks, floating-point currency rounding bugs, expired intent reuse, or unauthorized merchant/SKU substitutions if Intent and Cart Mandates are not cryptographically bound and verified.

---

## ⚡ Architecture Flow

```mermaid
flowchart LR
    AP2["Intent + Cart Mandates"] --> Digest["SHA-256 Cart Digest Binder"]
    AP2 --> Caps["Minor-Unit Spend Limit Guard"]
    AP2 --> Allow["Merchant & SKU Allowlist"]
    AP2 --> Sig["TTL & HMAC-SHA256 Verifier"]
    Digest --> Rep["MandateVerificationReport"]
    Caps --> Rep
    Allow --> Rep
    Sig --> Rep
```

---

## 📊 Performance Benchmarks

| Metric | Float Price Check | Unsigned JSON Cart | AP2 Mandate Verifier | Improvement |
|---|---|---|---|---|
| Cart Substitution | Vulnerable | Hash unchecked | Canonical SHA-256 `cart_digest` binding | **100% cart tamper defense** |
| Currency Arithmetic | Float rounding drift | Unchecked line sums | Exact integer minor-unit validation | **Zero cent-level drift** |
| Mandate Authorization | Static API key | No expiry TTL | Dual HMAC-SHA256 + TTL + SKU allowlist | **Full AP2 mandate integrity** |

---

## 🛠️ Installation & Quickstart

```bash
pip install ap2_intent_mandate_verifier
```

### Python API

```python
from ap2_intent_mandate_verifier import compute_cart_digest, sign_mandate, verify_ap2_mandates

cart = {
    "cart_id": "cart-101",
    "merchant_id": "merchant-acme",
    "currency": "USD",
    "items": [{"sku": "SKU-BOOK-1", "quantity": 2, "unit_price_minor": 1500}],
    "tax_minor": 300,
    "total_minor": 3300,
}
digest = compute_cart_digest(cart)
intent = {
    "mandate_id": "int-101",
    "cart_digest": digest,
    "currency": "USD",
    "max_amount_minor": 5000,
    "allowed_merchants": ["merchant-acme"],
    "allowed_skus": ["SKU-BOOK-1"],
    "issued_at": 1700000000,
    "expires_at": 1700003600,
}
intent["signature"] = sign_mandate(intent, secret="user-secret", signer_role="user", key_id="k-user")
cart["signature"] = sign_mandate(cart, secret="merchant-secret", signer_role="merchant", key_id="k-merch")
report = verify_ap2_mandates(intent, cart, user_secret="user-secret", merchant_secret="merchant-secret", now_ts=1700000100)
print(report.valid, report.computed_total_minor)
```

### CLI Usage

```bash
ap2-intent-mandate-verifier --help
```

---

## 📄 License

MIT License © 2026 Ejaj Mahmud
