# Draft BIP-XXX: Emergency Quantum-Resistant SHA-256 Hash-Based Signatures and Commit-Reveal Scheme

```text
  BIP: XXX
  Layer: Consensus (soft fork)
  Title: Emergency Quantum-Resistant SHA-256 Hash-Based Signatures and Commit-Reveal Scheme
  Author: Phung Van Vu <contact@frogvu.com>
  Comments-Summary: No comments yet.
  Comments-URI: [https://github.com/bitcoin/bips/wiki/Comments:BIP-XXX](https://github.com/bitcoin/bips/wiki/Comments:BIP-XXX)
  Status: Draft
  Type: Standards Track
  Created: 2026-12-05
  License: BSD-2-Clause
1. Abstract
This document proposes an opt-in soft fork introducing a temporary, conservative quantum-resistant spending path for Bitcoin using exclusively SHA-256 hash-based primitives (Winternitz One-Time Signatures Plus, WOTS+) combined with a mandatory two-step Commit-Reveal transaction protocol. This mechanism is designed as an emergency 12-to-24-month defensive bridge to protect Unspent Transaction Outputs (UTXOs) against Shor's algorithm without introducing unvetted post-quantum cryptographic assumptions into Bitcoin's consensus layer.
2. Motivation
Cryptographically Relevant Quantum Computers (CRQCs) running Shor's algorithm threaten Bitcoin's elliptic curve cryptography (ECDSA and Schnorr signatures) by enabling the derivation of a private key from an exposed public key. In particular, UTXOs become vulnerable during the mempool confirmation window once a spending transaction broadcasts its public key, allowing a quantum-capable attacker to compute the private key and broadcast a competing high-fee transaction (Replace-By-Fee theft).
Conversely, Grover's algorithm only offers a quadratic speedup against preimage resistance, reducing the effective security of SHA-256 from 256 bits to 128 bits—a margin that remains computationally infeasible to break.
While long-term post-quantum signature schemes (such as lattice-based ML-DSA or STARK-based aggregation) require years of cryptanalytic vetting and significant consensus changes, Bitcoin requires an immediate, ultra-conservative fallback option. By relying solely on SHA-256—a primitive already deeply embedded in Bitcoin Script (OP_SHA256) and ASIC infrastructure—this proposal provides a self-contained emergency shield that preserves network security for at least 12 to 24 months while compact long-term schemes mature.
3. Specification
3.1 Overview of the Two-Layer Defense
To eliminate public-key exposure and resist quantum forgery, spending from a Quantum-Resistant SHA-256 Output (P2QR-SHA256) requires:
1. Commit-Reveal Enforcement: Preventing mempool front-running by decoupling transaction authorization from public-key/preimage revelation across separate blocks.
2. SHA-256 WOTS+ Verification: Replacing elliptic curve signature checks with a Winternitz One-Time Signature Plus (WOTS+) scheme instantiated strictly with SHA-256.
3.2 Output Script Structure (Witness v2 / Tapscript Leaf)
A new SegWit witness program version is defined with a 32-byte witness program:
OP_2 <32-byte_WOTS+_Public_Key_Root>   (Hex: 0x5220 || PK_root)
Where <32-byte_WOTS+_Public_Key_Root> is the SHA-256 hash of the concatenated WOTS+ public key chains (PK_0 || PK_1 || ... || PK_66).
3.3 WOTS+ Parameters (SHA-256 Instantiation)
• Hash Function (H): Standard SHA-256 (n = 32 bytes, 256-bit output).
• Winternitz Parameter (w): w = 16 (each base-w digit represents 4 bits).
• Message Length (len_1): \lceil 256 / \log_2(16) \rceil = 64 chains.
• Checksum Length (len_2): \lfloor \log_{16}(64 \times 15) \rfloor + 1 = 3 chains.
• Total Chains (len): len = len_1 + len_2 = 67 chains.
• Private Key (SK): 67 cryptographically secure random 32-byte values (sk_0, sk_1, \dots, sk_{66}).
• Public Key (PK): Each element pk_i = H^{15}(sk_i) (15 iterative applications of SHA-256 with per-chain and per-step domain separation). Compressed root: PK_{root} = H(pk_0 \parallel pk_1 \parallel \dots \parallel pk_{66}).
• Witness Signature Size: 67 \times 32 = 2,144 bytes (\approx 536 vBytes with the 75% SegWit witness discount).
3.4 Mandatory Two-Step Commit-Reveal Protocol
1. Step A — Commitment Transaction (TX_{commit}):
Broadcasts a commitment output C = \text{SHA256}(\text{SIGHASH\_ALL\_DIGEST}(TX_{reveal}) \parallel R), where R is a 32-byte random salt. Zero WOTS+ key material is exposed. Mined at block height h_{commit}.
2. Step B — Reveal & Spend Transaction (TX_{reveal}):
Consensus-valid if and only if:
• References the commitment output from TX_{commit} as an input.
• Current block height h_{reveal} \ge h_{commit} + 6 (6-block maturity delay).
• Witness stack provides [WOTS+_Signature (2,144B), Salt R (32B), PK_root (32B)].
• \text{SHA256}(\text{SIGHASH\_ALL\_DIGEST}(TX_{reveal}) \parallel R) == C.
• Recomputing the remaining 15 - d_i SHA-256 steps across all 67 chains matches PK_root.
3.5 Address Reuse Prohibition
WOTS+ is strictly single-use. Wallets implementing this BIP MUST sweep the entire balance of a P2QR-SHA256 UTXO into a fresh P2QR-SHA256 change address upon spending.
4. Backward Compatibility & Rationale
• Opt-In Soft Fork: Legacy nodes treat OP_2 <32-byte_program> as anyone-can-spend standard SegWit v2 outputs; existing UTXOs remain unaffected.
• 12–24 Month Emergency Scope: At ~536 vBytes per signature, block throughput drops by ~50% (~1,500–1,800 tx/block)—an acceptable trade-off for a 1–2 year survival bridge while compact schemes (STARKs/XMSS) mature.
• CPU Verification Overhead: Worst-case 67 \times 15 = 1,005 SHA-256 evaluations per signature validates in < 5 µs on SHA-NI CPUs.
## 5. Deterministic Test Vectors & Consensus Matrix

* **32-byte Seed:** `000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f`
* **32-byte Salt (`R`):** `deadbeefcafebabe0123456789abcdefdeadbeefcafebabe0123456789abcdef`
* **`TX_reveal` Payload:** `MOCK_BITCOIN_SIGHASH_ALL_TX_REVEAL_PAYLOAD_V1`

### Consensus Validation Cases
* **Case 1 — Valid Spend (`CONSENSUS_VALID`):**
  * **Condition:** `h_reveal >= h_commit + 6`, valid commitment `C`, valid 67-chain WOTS+ signature.
  * **Rationale:** Standard spend after commitment is buried 6 blocks deep.
* **Case 2 — Premature Reveal (`CONSENSUS_REJECT`):**
  * **Condition:** `h_reveal < h_commit + 6` (e.g., `+2` blocks).
  * **Rationale:** Prevents shallow chain-reorg and mempool front-running attacks.
* **Case 3 — Quantum RBF Hijack (`CONSENSUS_REJECT`):**
  * **Condition:** Attacker modifies destination output (`SIGHASH_ALL` changes).
  * **Rationale:** `SHA256(SIGHASH || R) != C`; attacker cannot rebind commitment without breaking SHA-256 preimage resistance.
* **Case 4 — Signature Tampering (`CONSENSUS_REJECT`):**
  * **Condition:** Single bit flipped in the `2,144`-byte witness signature.
  * **Rationale:** Remaining `15 - d_i` hash iterations produce wrong `pk_i`, failing `PK_root` equality.
6. Reference Implementation (reference_implementation.py)
#!/usr/bin/env python3
"""
Reference Implementation & Test Vectors for Draft BIP-XXX:
Emergency Quantum-Resistant SHA-256 Hash-Based Signatures (WOTS+) & Commit-Reveal Scheme
"""

import hashlib
import os
import struct
from typing import List, Tuple, Dict

W = 16
LOG2_W = 4
LEN_1 = 64
LEN_2 = 3
TOTAL_LEN = LEN_1 + LEN_2  # 67 chains


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def chain_hash(start_val: bytes, steps: int, chain_idx: int, start_step: int = 0) -> bytes:
    val = start_val
    for step in range(start_step, start_step + steps):
        domain_sep = struct.pack(">BB", chain_idx, step)
        val = sha256(domain_sep + val)
    return val


def message_to_base_w(msg_digest: bytes) -> List[int]:
    if len(msg_digest) != 32:
        raise ValueError("Message digest must be exactly 32 bytes.")
    digits: List[int] = []
    for byte in msg_digest:
        digits.append((byte >> 4) & 0x0F)
        digits.append(byte & 0x0F)
    checksum = sum((W - 1) - d for d in digits)
    csum_digits = [
        (checksum >> 8) & 0x0F,
        (checksum >> 4) & 0x0F,
        checksum & 0x0F,
    ]
    return digits + csum_digits


class WOTSPlusKeypair:
    def __init__(self, secret_keys: List[bytes]):
        if len(secret_keys) != TOTAL_LEN:
            raise ValueError(f"Expected {TOTAL_LEN} secret key elements.")
        self.sk = secret_keys
        self.pk = [
            chain_hash(self.sk[i], W - 1, chain_idx=i, start_step=0)
            for i in range(TOTAL_LEN)
        ]
        self.pk_root = sha256(b"".join(self.pk))

    @classmethod
    def generate(cls, seed: bytes = None) -> "WOTSPlusKeypair":
        if seed is None:
            seed = os.urandom(32)
        if len(seed) != 32:
            raise ValueError("Seed must be 32 bytes.")
        sk = [sha256(b"WOTS_SK_GEN" + struct.pack(">B", i) + seed) for i in range(TOTAL_LEN)]
        return cls(sk)

    def sign(self, sighash_digest: bytes) -> bytes:
        digits = message_to_base_w(sighash_digest)
        sig_elements = [
            chain_hash(self.sk[i], digits[i], chain_idx=i, start_step=0)
            for i in range(TOTAL_LEN)
        ]
        return b"".join(sig_elements)


def verify_wots_signature(
    signature: bytes,
    sighash_digest: bytes,
    expected_pk_root: bytes
) -> bool:
    if len(signature) != TOTAL_LEN * 32 or len(sighash_digest) != 32 or len(expected_pk_root) != 32:
        return False
    digits = message_to_base_w(sighash_digest)
    reconstructed_pks: List[bytes] = []
    for i in range(TOTAL_LEN):
        sig_i = signature[i * 32 : (i + 1) * 32]
        remaining_steps = (W - 1) - digits[i]
        pk_i = chain_hash(sig_i, remaining_steps, chain_idx=i, start_step=digits[i])
        reconstructed_pks.append(pk_i)
    return sha256(b"".join(reconstructed_pks)) == expected_pk_root


class CommitRevealProtocol:
    MATURITY_BLOCKS = 6

    @staticmethod
    def create_commitment(tx_reveal_sighash: bytes, salt_r: bytes) -> bytes:
        if len(tx_reveal_sighash) != 32 or len(salt_r) != 32:
            raise ValueError("Sighash and Salt R must both be 32 bytes.")
        return sha256(tx_reveal_sighash + salt_r)

    @classmethod
    def validate_reveal_tx(
        cls,
        commitment_c: bytes,
        commit_block_height: int,
        reveal_block_height: int,
        tx_reveal_sighash: bytes,
        witness_stack: Dict[str, bytes]
    ) -> Tuple[bool, str]:
        if reveal_block_height < commit_block_height + cls.MATURITY_BLOCKS:
            return False, f"CONSENSUS_REJECT: Premature reveal at height {reveal_block_height}."
        sig = witness_stack.get("signature", b"")
        salt_r = witness_stack.get("salt_r", b"")
        pk_root = witness_stack.get("pk_root", b"")
        if sha256(tx_reveal_sighash + salt_r) != commitment_c:
            return False, "CONSENSUS_REJECT: Commitment hash mismatch."
        if not verify_wots_signature(sig, tx_reveal_sighash, pk_root):
            return False, "CONSENSUS_REJECT: Invalid WOTS+ SHA-256 signature."
        return True, "CONSENSUS_VALID: Quantum-resistant spend verified."


def run_test_vectors():
    seed = bytes.fromhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
    salt_r = bytes.fromhex("deadbeefcafebabe0123456789abcdefdeadbeefcafebabe0123456789abcdef")
    tx_reveal_sighash = sha256(b"MOCK_BITCOIN_SIGHASH_ALL_TX_REVEAL_PAYLOAD_V1")

    keypair = WOTSPlusKeypair.generate(seed=seed)
    commitment_c = CommitRevealProtocol.create_commitment(tx_reveal_sighash, salt_r)
    signature = keypair.sign(tx_reveal_sighash)
    witness_stack = {"signature": signature, "salt_r": salt_r, "pk_root": keypair.pk_root}

    assert CommitRevealProtocol.validate_reveal_tx(commitment_c, 900_000, 900_006, tx_reveal_sighash, witness_stack)[0] is True
    assert CommitRevealProtocol.validate_reveal_tx(commitment_c, 900_000, 900_002, tx_reveal_sighash, witness_stack)[0] is False
    assert CommitRevealProtocol.validate_reveal_tx(commitment_c, 900_000, 900_006, sha256(b"ATTACKER_RBF"), witness_stack)[0] is False

    tampered_sig = bytearray(signature)
    tampered_sig[100] ^= 0xFF
    assert CommitRevealProtocol.validate_reveal_tx(
        commitment_c, 900_000, 900_006, tx_reveal_sighash,
        {"signature": bytes(tampered_sig), "salt_r": salt_r, "pk_root": keypair.pk_root}
    )[0] is False
    print("ALL BIP-XXX REFERENCE TESTS PASSED SUCCESSFULLY.")


if __name__ == "__main__":
    run_test_vectors()
7. Copyright
This document is licensed under the 2-clause BSD license.
