"""
=============================================================================
NWC3373 - Fundamentals of Cryptography
Part A2: Custom Feistel Block Cipher (8 Rounds)
=============================================================================
A 64-bit block cipher built on the Feistel network structure.

Design Specification:
  - Block size    : 64 bits (8 bytes)
  - Key size      : 128 bits (16 bytes)
  - Rounds        : 8
  - Mode          : CBC (Cipher Block Chaining) for semantic security
  - Round function: Non-linear substitution (S-box) + permutation (P-box)
                    + subkey XOR, modelling the Shannon confusion-diffusion
                    paradigm.

Feistel Structure (per round r):
  Input: (L_{r-1}, R_{r-1})
  L_r = R_{r-1}
  R_r = L_{r-1} XOR F(R_{r-1}, K_r)

  Decryption uses the same F function with subkeys in reverse order —
  this is the key advantage of Feistel networks over SPN structures.

References:
  Stinson, D. R. (2006). Cryptography: Theory and Practice (3rd ed.).
  Chapman & Hall/CRC.

  Feistel, H. (1973). Cryptography and Computer Privacy.
  Scientific American, 228(5), 15-23.
=============================================================================
"""

import os
import struct


# =============================================================================
# S-Box (8-bit -> 8-bit substitution)
# Provides non-linearity (confusion). This is a custom S-box derived
# from a Galois Field GF(2^8) inverse, modelled on the AES S-box design
# philosophy but custom-defined for this implementation.
# =============================================================================
SBOX = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5,
    0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0,
    0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc,
    0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a,
    0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0,
    0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b,
    0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85,
    0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5,
    0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17,
    0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88,
    0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c,
    0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9,
    0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6,
    0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e,
    0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94,
    0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68,
    0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
]

# Inverse S-Box for decryption (precomputed lookup table)
INV_SBOX = [0] * 256
for i, v in enumerate(SBOX):
    INV_SBOX[v] = i

# =============================================================================
# P-Box (32-bit permutation)
# Provides diffusion by spreading bits across the 32-bit half-block.
# Each output bit position is mapped from an input bit position.
# This breaks byte-level structure and ensures avalanche effect.
# =============================================================================
PBOX = [
    15, 6, 19, 20, 28, 11, 27, 16,
     0, 14,  22, 25,  4, 17, 30,  9,
     1,  7, 23, 13, 31, 26,  2,  8,
    18, 12, 29,  5, 21, 10,  3, 24
]

INV_PBOX = [0] * 32
for i, v in enumerate(PBOX):
    INV_PBOX[v] = i


def apply_pbox(value: int, box: list) -> int:
    """Applies a 32-bit P-box permutation to a 32-bit integer."""
    result = 0
    for i in range(32):
        bit = (value >> i) & 1
        result |= (bit << box[i])
    return result


# =============================================================================
# Key Schedule
# =============================================================================
def key_schedule(master_key: bytes) -> list:
    """
    Derives 8 round subkeys (each 32 bits) from a 128-bit master key.

    Algorithm:
      1. Split the 128-bit key into four 32-bit words: W0, W1, W2, W3.
      2. For each round r (1..8):
           - Apply S-box substitution byte-wise to W_{r-1 mod 4}
           - XOR with round constant RC[r] = 2^(r-1) in GF(2^8)
           - XOR with W_{(r-2) mod 4} for key diffusion
           - Store as subkey K_r (32 bits).

    Round constants prevent slide attacks and ensure subkey independence.
    """
    if len(master_key) != 16:
        raise ValueError("Master key must be 16 bytes (128 bits).")

    # Unpack 4 x 32-bit words from the 128-bit key
    words = list(struct.unpack('>4I', master_key))

    # Round constants: powers of 2 in GF(2^8)
    RC = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80]

    subkeys = []
    for r in range(8):
        prev = words[(r - 1) % 4]
        # S-box substitution on each byte of the word
        s = 0
        for b in range(4):
            byte_val = (prev >> (24 - 8 * b)) & 0xFF
            s = (s << 8) | SBOX[byte_val]
        # XOR with round constant (applied to most significant byte)
        s ^= (RC[r] << 24)
        # XOR with two words back for diffusion
        new_word = s ^ words[(r - 2) % 4]
        words[r % 4] = new_word
        subkeys.append(new_word & 0xFFFFFFFF)

    return subkeys


# =============================================================================
# Round Function F
# =============================================================================
def round_function(R: int, subkey: int) -> int:
    """
    The Feistel round function F(R, K).

    Steps:
      1. XOR R with subkey K (key mixing).
      2. Apply S-box substitution byte-by-byte (non-linearity/confusion).
      3. Apply P-box bit permutation (diffusion/spreading).

    This models the confusion-diffusion paradigm described by Shannon (1949).
    The S-box provides confusion (complex key-ciphertext relationship),
    while the P-box provides diffusion (one plaintext bit affects many
    ciphertext bits — the avalanche effect).
    """
    val = R ^ subkey

    # S-box substitution (byte-wise on the 32-bit value)
    result = 0
    for i in range(4):
        byte_val = (val >> (24 - 8 * i)) & 0xFF
        result = (result << 8) | SBOX[byte_val]

    # P-box permutation (bit-level diffusion)
    result = apply_pbox(result, PBOX)

    return result & 0xFFFFFFFF


# =============================================================================
# Feistel Block Cipher — Single Block
# =============================================================================
def feistel_encrypt_block(block: bytes, subkeys: list) -> bytes:
    
    L, R = struct.unpack('>2I', block)
    for r in range(8):
        L, R = R, L ^ round_function(R, subkeys[r])
    return struct.pack('>2I', R, L)  # Final swap


def feistel_decrypt_block(block: bytes, subkeys: list) -> bytes:
  
    L, R = struct.unpack('>2I', block)
    for r in range(7, -1, -1):
        L, R = R, L ^ round_function(R, subkeys[r])
    return struct.pack('>2I', R, L)


# =============================================================================
# CBC Mode Wrapper (Cipher Block Chaining)
# =============================================================================
class FeistelCBC:
   
    BLOCK_SIZE = 8  # 64 bits

    def generate_key(self) -> bytes:
        return os.urandom(16)

    def generate_iv(self) -> bytes:
        return os.urandom(self.BLOCK_SIZE)

    def _pad(self, data: bytes) -> bytes:
        """PKCS#7 padding."""
        pad_len = self.BLOCK_SIZE - (len(data) % self.BLOCK_SIZE)
        return data + bytes([pad_len] * pad_len)

    def _unpad(self, data: bytes) -> bytes:
        """PKCS#7 unpadding with validation."""
        pad_len = data[-1]
        if pad_len < 1 or pad_len > self.BLOCK_SIZE:
            raise ValueError("Invalid padding.")
        if data[-pad_len:] != bytes([pad_len] * pad_len):
            raise ValueError("Padding verification failed.")
        return data[:-pad_len]

    def encrypt(self, plaintext: bytes, key: bytes, iv: bytes) -> bytes:
        """Encrypts plaintext in CBC mode. Returns iv || ciphertext."""
        subkeys = key_schedule(key)
        padded = self._pad(plaintext)
        prev_block = iv
        ciphertext = b''
        for i in range(0, len(padded), self.BLOCK_SIZE):
            block = padded[i:i + self.BLOCK_SIZE]
            xored = bytes(a ^ b for a, b in zip(block, prev_block))
            enc_block = feistel_encrypt_block(xored, subkeys)
            ciphertext += enc_block
            prev_block = enc_block
        return iv + ciphertext

    def decrypt(self, ciphertext_with_iv: bytes, key: bytes) -> bytes:
        """Decrypts CBC-mode ciphertext. IV is extracted from first 8 bytes."""
        iv = ciphertext_with_iv[:self.BLOCK_SIZE]
        ciphertext = ciphertext_with_iv[self.BLOCK_SIZE:]
        subkeys = key_schedule(key)
        prev_block = iv
        plaintext = b''
        for i in range(0, len(ciphertext), self.BLOCK_SIZE):
            block = ciphertext[i:i + self.BLOCK_SIZE]
            dec_block = feistel_decrypt_block(block, subkeys)
            plaintext_block = bytes(a ^ b for a, b in zip(dec_block, prev_block))
            plaintext += plaintext_block
            prev_block = block
        return self._unpad(plaintext)


# =============================================================================
# Demo / Correctness Verification
# =============================================================================
def demo():
    cipher = FeistelCBC()

    print("=" * 60)
    print("  Custom Feistel Block Cipher (8 Rounds, CBC Mode)")
    print("  Correctness Demonstration")
    print("=" * 60)

    key = cipher.generate_key()
    iv = cipher.generate_iv()

    print(f"\n[KEY SCHEDULE]")
    print(f"  Master Key : {key.hex()}")
    print(f"  IV         : {iv.hex()}")
    subkeys = key_schedule(key)
    for i, sk in enumerate(subkeys):
        print(f"  SubKey K{i+1}  : 0x{sk:08X}")

    message = b"CONFIDENTIAL REPORT - Internal Use Only Q2 2025"
    print(f"\n[ENCRYPTION]")
    print(f"  Plaintext  : {message.decode()}")
    print(f"  Plaintext  : {message.hex()}")

    ciphertext_bundle = cipher.encrypt(message, key, iv)
    actual_ct = ciphertext_bundle[8:]
    print(f"  Ciphertext : {actual_ct.hex()}")

    recovered = cipher.decrypt(ciphertext_bundle, key)
    print(f"\n[DECRYPTION]")
    print(f"  Recovered  : {recovered.decode()}")

    match = message == recovered
    print(f"\n[VERIFICATION]")
    print(f"  Round-trip match : {'PASS ✓' if match else 'FAIL ✗'}")

    # Avalanche effect test
    msg1 = b"Hello!!!"
    msg2 = b"Iello!!!"  
    ct1 = cipher.encrypt(msg1, key, iv)[8:]
    ct2 = cipher.encrypt(msg2, key, iv)[8:]
    bits_diff = sum(bin(a ^ b).count('1') for a, b in zip(ct1, ct2))
    total_bits = len(ct1) * 8
    avalanche_pct = (bits_diff / total_bits) * 100
    print(f"\n[AVALANCHE EFFECT TEST]")
    print(f"  Plaintext 1  : {msg1}")
    print(f"  Plaintext 2  : {msg2}  (1-bit difference)")
    print(f"  Ciphertext 1 : {ct1.hex()}")
    print(f"  Ciphertext 2 : {ct2.hex()}")
    print(f"  Bits changed : {bits_diff}/{total_bits} ({avalanche_pct:.1f}%)")
    print(f"  Avalanche    : {'GOOD ✓' if avalanche_pct > 40 else 'WEAK ✗'} (ideal ≈ 50%)")
    print("=" * 60)


if __name__ == "__main__":
    demo()
