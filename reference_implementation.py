#!/usr/bin/env python3
"""
Reference Implementation & Test Vectors for Draft BIP-XXX:
Emergency Quantum-Resistant SHA-256 Hash-Based Signatures (WOTS+) & Commit-Reveal Scheme

Parameters:
- Hash Function (H): SHA-256 (32 bytes / 256 bits)
- Winternitz Parameter (w): 16 (4 bits per digit)
- Message Chains (len_1): 64
- Checksum Chains (len_2): 3
- Total Chains (len): 67
- Signature Size: 67 * 32 = 2,144 bytes (~536 vBytes with SegWit discount)
"""

import hashlib
import os
import struct
from typing import List, Tuple, Dict

# =====================================================================
# 1. CORE CRYPTOGRAPHIC PRIMITIVES (PURE SHA-256)
# =====================================================================

W = 16
LOG2_W = 4
LEN_1 = 64
LEN_2 = 3
TOTAL_LEN = LEN_1 + LEN_2  # 67 chains


def sha256(data: bytes) -> bytes:
    """Standard SHA-256 wrapper."""
    return hashlib.sha256(data).digest()


def chain_hash(start_val: bytes, steps: int, chain_idx: int, start_step: int = 0) -> bytes:
    """
    Iteratively applies SHA-256 with domain separation (chain_idx, step_idx)
    to prevent multi-target / cross-chain collision attacks.
    """
    val = start_val
    for step in range(start_step, start_step + steps):
        # Domain separator: chain_idx (1 byte) || step (1 byte) || val (32 bytes)
        domain_sep = struct.pack(">BB", chain_idx, step)
        val = sha256(domain_sep + val)
    return val


def message_to_base_w(msg_digest: bytes) -> List[int]:
    """
    Converts a 32-byte SHA-256 digest into 64 base-16 digits (4-bit nibbles)
    and appends 3 base-16 checksum digits. Total = 67 digits in [0..15].
    """
    if len(msg_digest) != 32:
        raise ValueError("Message digest must be exactly 32 bytes.")

    # 1. Extract 64 nibbles (len_1)
    digits: List[int] = []
    for byte in msg_digest:
        digits.append((byte >> 4) & 0x0F)
        digits.append(byte & 0x0F)

    # 2. Compute Winternitz checksum: sum(15 - d_i)
    checksum = sum((W - 1) - d for d in digits)

    # 3. Encode checksum into 3 base-16 digits (big-endian, max checksum = 64 * 15 = 960 < 16^3)
    csum_digits = [
        (checksum >> 8) & 0x0F,
        (checksum >> 4) & 0x0F,
        checksum & 0x0F,
    ]

    return digits + csum_digits


# =====================================================================
# 2. WOTS+ KEYGEN, SIGNING & VERIFICATION
# =====================================================================

class WOTSPlusKeypair:
    def __init__(self, secret_keys: List[bytes]):
        if len(secret_keys) != TOTAL_LEN:
            raise ValueError(f"Expected {TOTAL_LEN} secret key elements.")
        self.sk = secret_keys
        # Compute public key chains: pk_i = H^(W-1)(sk_i)
        self.pk = [
            chain_hash(self.sk[i], W - 1, chain_idx=i, start_step=0)
            for i in range(TOTAL_LEN)
        ]
        # Compressed 32-byte Witness Program Root: H(pk_0 || pk_1 || ... || pk_66)
        self.pk_root = sha256(b"".join(self.pk))

    @classmethod
    def generate(cls, seed: bytes = None) -> "WOTSPlusKeypair":
        """Generates a deterministic (from 32-byte seed) or random WOTS+ keypair."""
        if seed is None:
            seed = os.urandom(32)
        if len(seed) != 32:
            raise ValueError("Seed must be 32 bytes.")
        sk = [sha256(b"WOTS_SK_GEN" + struct.pack(">B", i) + seed) for i in range(TOTAL_LEN)]
        return cls(sk)

    def sign(self, sighash_digest: bytes) -> bytes:
        """
        Signs a 32-byte SIGHASH_ALL digest.
        Returns a 2,144-byte signature (67 * 32 bytes).
        """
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
    """
    Consensus verification logic for OP_2 <32-byte_WOTS+_Public_Key_Root>.
    Completes the remaining (15 - d_i) SHA-256 steps for all 67 chains
    and checks if H(pk_0 || ... || pk_66) == expected_pk_root.
    """
    if len(signature) != TOTAL_LEN * 32:
        return False
    if len(sighash_digest) != 32 or len(expected_pk_root) != 32:
        return False

    digits = message_to_base_w(sighash_digest)
    reconstructed_pks: List[bytes] = []

    for i in range(TOTAL_LEN):
        sig_i = signature[i * 32 : (i + 1) * 32]
        remaining_steps = (W - 1) - digits[i]
        pk_i = chain_hash(sig_i, remaining_steps, chain_idx=i, start_step=digits[i])
        reconstructed_pks.append(pk_i)

    computed_pk_root = sha256(b"".join(reconstructed_pks))
    return computed_pk_root == expected_pk_root


# =====================================================================
# 3. TWO-STEP COMMIT-REVEAL CONSENSUS PROTOCOL
# =====================================================================

class CommitRevealProtocol:
    MATURITY_BLOCKS = 6  # Minimum confirmation depth between TX_commit and TX_reveal

    @staticmethod
    def create_commitment(tx_reveal_sighash: bytes, salt_r: bytes) -> bytes:
        """
        Step A (TX_commit): C = SHA256(SIGHASH_ALL_DIGEST(TX_reveal) || R)
        Zero WOTS+ key material is exposed on-chain or in the mempool.
        """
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
        """
        Step B (TX_reveal): Consensus validation rules.
        witness_stack keys: 'signature' (2144B), 'salt_r' (32B), 'pk_root' (32B)
        """
        # Rule 1: Enforce 6-block maturity delay against shallow reorgs & front-running
        if reveal_block_height < commit_block_height + cls.MATURITY_BLOCKS:
            return False, (
                f"CONSENSUS_REJECT: Premature reveal at height {reveal_block_height} "
                f"(requires >= {commit_block_height + cls.MATURITY_BLOCKS})."
            )

        sig = witness_stack.get("signature", b"")
        salt_r = witness_stack.get("salt_r", b"")
        pk_root = witness_stack.get("pk_root", b"")

        # Rule 2: Verify Commitment binding
        if sha256(tx_reveal_sighash + salt_r) != commitment_c:
            return False, "CONSENSUS_REJECT: Commitment hash mismatch (SHA256(sighash || R) != C)."

        # Rule 3: Verify WOTS+ SHA-256 signature against PK_root
        if not verify_wots_signature(sig, tx_reveal_sighash, pk_root):
            return False, "CONSENSUS_REJECT: Invalid WOTS+ SHA-256 signature."

        return True, "CONSENSUS_VALID: Quantum-resistant spend verified."


# =====================================================================
# 4. DETERMINISTIC TEST VECTORS FOR BIP SPECIFICATION
# =====================================================================

def run_test_vectors():
    print("=" * 72)
    print("BIP-XXX REFERENCE IMPLEMENTATION & DETERMINISTIC TEST VECTORS")
    print("=" * 72)

    # Deterministic Seed & Salt for reproducible BIP Test Vectors
    seed = bytes.fromhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
    salt_r = bytes.fromhex("deadbeefcafebabe0123456789abcdefdeadbeefcafebabe0123456789abcdef")
    tx_reveal_sighash = sha256(b"MOCK_BITCOIN_SIGHASH_ALL_TX_REVEAL_PAYLOAD_V1")

    # 1. Key Generation
    keypair = WOTSPlusKeypair.generate(seed=seed)
    print(f"[Vector 1] Seed (32B):              {seed.hex()}")
    print(f"[Vector 2] Witness PK_root (32B):   {keypair.pk_root.hex()}")
    print(f"           SegWit v2 ScriptPubKey:  5220{keypair.pk_root.hex()}")

    # 2. Step A: Create Commitment
    commitment_c = CommitRevealProtocol.create_commitment(tx_reveal_sighash, salt_r)
    print(f"[Vector 3] TX_reveal Sighash (32B): {tx_reveal_sighash.hex()}")
    print(f"[Vector 4] Salt R (32B):            {salt_r.hex()}")
    print(f"[Vector 5] TX_commit Hash C (32B):  {commitment_c.hex()}")

    # 3. Sign Transaction
    signature = keypair.sign(tx_reveal_sighash)
    print(f"[Vector 6] WOTS+ Signature Size:    {len(signature)} bytes (~{len(signature)//4} vBytes)")
    print(f"           Sig First 32B (Chain 0): {signature[:32].hex()}")
    print(f"           Sig Last  32B (Chain 66):{signature[-32:].hex()}")

    witness_stack = {
        "signature": signature,
        "salt_r": salt_r,
        "pk_root": keypair.pk_root,
    }

    print("\n--- CONSENSUS VALIDATION TESTS ---")

    # Test Case 1: Valid Reveal after 6 blocks (height 900,000 -> 900,006)
    valid, msg = CommitRevealProtocol.validate_reveal_tx(
        commitment_c=commitment_c,
        commit_block_height=900_000,
        reveal_block_height=900_006,
        tx_reveal_sighash=tx_reveal_sighash,
        witness_stack=witness_stack,
    )
    print(f"[Test 1 - Valid Spend @ +6 blocks]:   {valid} -> {msg}")
    assert valid is True

    # Test Case 2: Premature Reveal (Mempool front-run / Reorg attempt @ +2 blocks)
    valid_early, msg_early = CommitRevealProtocol.validate_reveal_tx(
        commitment_c=commitment_c,
        commit_block_height=900_000,
        reveal_block_height=900_002,
        tx_reveal_sighash=tx_reveal_sighash,
        witness_stack=witness_stack,
    )
    print(f"[Test 2 - Premature Reveal @ +2 blk]: {valid_early} -> {msg_early}")
    assert valid_early is False

    # Test Case 3: Quantum Attacker RBF Theft (Modified destination output / sighash)
    attacker_sighash = sha256(b"ATTACKER_RBF_STEAL_FUNDS_TO_EVIL_ADDRESS")
    valid_rbf, msg_rbf = CommitRevealProtocol.validate_reveal_tx(
        commitment_c=commitment_c,
        commit_block_height=900_000,
        reveal_block_height=900_006,
        tx_reveal_sighash=attacker_sighash,
        witness_stack=witness_stack,
    )
    print(f"[Test 3 - Attacker RBF Hijack]:       {valid_rbf} -> {msg_rbf}")
    assert valid_rbf is False

    # Test Case 4: Corrupted Signature Byte
    tampered_sig = bytearray(signature)
    tampered_sig[100] ^= 0xFF
    valid_tamper, msg_tamper = CommitRevealProtocol.validate_reveal_tx(
        commitment_c=commitment_c,
        commit_block_height=900_000,
        reveal_block_height=900_006,
        tx_reveal_sighash=tx_reveal_sighash,
        witness_stack={
            "signature": bytes(tampered_sig),
            "salt_r": salt_r,
            "pk_root": keypair.pk_root,
        },
    )
    print(f"[Test 4 - Tampered Signature]:        {valid_tamper} -> {msg_tamper}")
    assert valid_tamper is False

    print("\nALL BIP-XXX REFERENCE TESTS PASSED SUCCESSFULLY.")


if __name__ == "__main__":
    run_test_vectors()
