# Bitcoin SHA-256 post-quantum spending research

**Independent protocol draft · Python experiment · Not deployed**

This repository explores an opt-in Bitcoin spending path using SHA-256-based one-time signatures and a two-step commit–reveal construction. It is a place for reproducible experiments and technical review, not a Bitcoin Core implementation or an assigned Bitcoin Improvement Proposal (BIP).

> **Research only. Do not send funds to these scripts or use these keys in a wallet.** No cryptographic audit or consensus-level validation is established here. The proposed security assumptions, performance estimates and migration path are open research questions.

## Repository guide

| File | Purpose |
| --- | --- |
| [COMPLETE-BIP-PROPOSAL.md](COMPLETE-BIP-PROPOSAL.md) | Full draft, motivation, specification and candidate test cases |
| [bip-draft.mediawiki](bip-draft.mediawiki) | MediaWiki-format draft for technical discussion |
| [reference_implementation.py](reference_implementation.py) | Standalone Python experiment with deterministic synthetic assertions |

## What the prototype models

- SHA-256 hash chains with base-16 Winternitz-style encoding: 64 message chains plus 3 checksum chains.
- 67 × 32 bytes = **2,144 bytes** of signature data, not a complete Bitcoin transaction size.
- A commitment to a synthetic 32-byte message digest and salt, and a modeled six-block minimum delay.
- Signature verification for one-time test keys. Never reuse one-time secret keys.

The script uses simplified domain-separated SHA-256 chains. It is **not a demonstrated interoperable implementation of RFC 8391 WOTS+**.

## Reproduce the four synthetic checks

Use Python 3 with the standard library; no wallet or network access is required by this test script. Read the source before running locally.

    python3 reference_implementation.py

| Built-in test | Expected result |
| --- | --- |
| Valid synthetic reveal at +6 blocks | Accept |
| Premature synthetic reveal at +2 blocks | Reject |
| Changed synthetic message digest | Reject |
| Modified signature bytes | Reject |

On 2026-12-30, all four built-in assertions ran successfully against source blob c849e626e5ef520ada3e7f4717a4231face16b1e. They are examples of local behavior only, not proof of post-quantum security or actual Bitcoin consensus compliance.

## Review checklist

- Specify and validate transaction serialization, prevout and output-key binding, sighash rules and commitment linkage.
- Reconcile the signature construction with standardized WOTS+ or clearly specify and independently review a distinct construction.
- Establish key-state handling, replay and reorganization behavior, fee-bumping feasibility and wallet interoperability.
- Benchmark verification and block-weight trade-offs using reproducible measurements before making performance claims.
- Build independent negative test vectors and a consensus integration test harness before considering a production proposal.

Please share reproducible review feedback in [Issues](https://github.com/ForexfactoryVietnam/bitcoin-emergency-pqc-sha256/issues): source revision, relevant section, expected versus actual behavior, test environment and synthetic inputs are valuable. Never include seed phrases, wallet credentials or private keys.

## References

- [RFC 8391 — XMSS and WOTS+](https://www.rfc-editor.org/rfc/rfc8391.html)
- [BIP 3 — Updated BIP process](https://github.com/bitcoin/bips/blob/master/bip-0003.md)
- [Bitcoin Improvement Proposals repository](https://github.com/bitcoin/bips)

The draft documents state a BSD-2-Clause document license; verify applicable permissions for other files separately. This README does not grant any new license.

## Tiếng Việt

Đây là nghiên cứu độc lập về chữ ký một lần dựa trên SHA-256 và cơ chế commit–reveal cho Bitcoin. Mã Python chỉ kiểm tra dữ liệu tổng hợp; chưa tích hợp Bitcoin Core, chưa kiểm toán mật mã và không phải BIP đã được đánh số hoặc chấp nhận. Không dùng để giữ tiền, tạo địa chỉ nhận tiền hay ký giao dịch thật.

[FrogVu](https://frogvu.com/) · [Danh mục dự án](https://github.com/ForexfactoryVietnam)
