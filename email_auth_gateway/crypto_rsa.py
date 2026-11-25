"""Pure-Python RSA-2048 cryptography for DKIM signing and verification.

Implements:
- Cryptographically secure prime generation (Miller-Rabin) and RSA-2048 keygen
- ASN.1 DER encoding/decoding for PKCS#8 PrivateKeyInfo and X.509 SubjectPublicKeyInfo
- PEM serialization/deserialization compatible with OpenSSL and standard DKIM DNS records
- RSASSA-PKCS1-v1_5 signing and verification with SHA-256 (and SHA-1 verification)
"""

from __future__ import annotations

import base64
import hashlib
import math
import secrets
from dataclasses import dataclass

# RFC 8017 DigestInfo DER prefixes
_DIGEST_INFO_PREFIXES: dict[str, bytes] = {
    "sha256": bytes.fromhex("3031300d060960864801650304020105000420"),
    "sha1": bytes.fromhex("3021300906052b0e03021a05000414"),
}

# OID for rsaEncryption (1.2.840.113549.1.1.1) + NULL parameters
_RSA_ALGORITHM_IDENTIFIER = bytes.fromhex("300d06092a864886f70d0101010500")

# Small primes for fast trial division before Miller-Rabin
_SMALL_PRIMES = (
    2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71,
    73, 79, 83, 89, 97, 101, 103, 107, 109, 113, 127, 131, 137, 139, 149, 151,
    157, 163, 167, 173, 179, 181, 191, 193, 197, 199, 211, 223, 227, 229, 233,
    239, 241, 251, 257, 263, 269, 271, 277, 281, 283, 293, 307, 311, 313, 317,
    331, 337, 347, 349, 353, 359, 367, 373, 379, 383, 389, 397, 401, 409, 419,
    421, 431, 433, 439, 443, 449, 457, 461, 463, 467, 479, 487, 491, 499,
)


@dataclass(frozen=True)
class RSAPublicKey:
    """RSA public key components."""

    n: int
    e: int

    @property
    def key_bits(self) -> int:
        return self.n.bit_length()

    def to_spki_der(self) -> bytes:
        """Encode as X.509 SubjectPublicKeyInfo DER (used by DKIM p= tag)."""
        rsa_pub_seq = _der_sequence(
            _der_integer(self.n) + _der_integer(self.e)
        )
        bit_string = _der_tlv(0x03, b"\x00" + rsa_pub_seq)
        return _der_sequence(_RSA_ALGORITHM_IDENTIFIER + bit_string)

    def to_dkim_p_tag(self) -> str:
        """Return base64-encoded SubjectPublicKeyInfo for DKIM DNS TXT p= tag."""
        return base64.b64encode(self.to_spki_der()).decode("ascii")

    def to_pem(self) -> str:
        """Serialize public key as PEM."""
        return _format_pem("PUBLIC KEY", self.to_spki_der())

    def fingerprint_sha256(self) -> str:
        """Return SHA-256 fingerprint of the DER public key."""
        digest = hashlib.sha256(self.to_spki_der()).hexdigest()
        return ":".join(digest[i : i + 2] for i in range(0, len(digest), 2))

    @classmethod
    def from_spki_der(cls, der_bytes: bytes) -> RSAPublicKey:
        """Parse X.509 SubjectPublicKeyInfo or raw PKCS#1 RSAPublicKey DER."""
        tag, outer = _parse_der_tlv(der_bytes, 0)[0:2]
        if tag != 0x30:
            raise ValueError("Invalid DER public key: expected SEQUENCE")

        items = _parse_der_sequence_items(outer)
        # SubjectPublicKeyInfo: [AlgorithmIdentifier SEQUENCE, BIT STRING]
        if len(items) == 2 and items[0][0] == 0x30 and items[1][0] == 0x03:
            bit_payload = items[1][1]
            if not bit_payload or bit_payload[0] != 0:
                raise ValueError("Invalid BIT STRING padding in SubjectPublicKeyInfo")
            inner_tag, inner_val, _ = _parse_der_tlv(bit_payload[1:], 0)
            if inner_tag != 0x30:
                raise ValueError("Invalid inner RSAPublicKey SEQUENCE")
            items = _parse_der_sequence_items(inner_val)

        # PKCS#1 RSAPublicKey: [n INTEGER, e INTEGER]
        if len(items) != 2 or items[0][0] != 0x02 or items[1][0] != 0x02:
            raise ValueError("Unsupported RSA public key ASN.1 structure")

        n = int.from_bytes(items[0][1], "big")
        e = int.from_bytes(items[1][1], "big")
        if n <= 0 or e <= 1:
            raise ValueError("Invalid RSA modulus or exponent")
        return cls(n=n, e=e)

    @classmethod
    def from_dkim_p_tag(cls, p_b64: str) -> RSAPublicKey:
        """Parse base64 public key from a DKIM DNS record p= value."""
        cleaned = "".join(p_b64.split())
        if not cleaned:
            raise ValueError("Empty DKIM public key (key revoked)")
        der_bytes = base64.b64decode(cleaned, validate=True)
        return cls.from_spki_der(der_bytes)

    @classmethod
    def from_pem(cls, pem_text: str) -> RSAPublicKey:
        """Parse PEM-encoded PUBLIC KEY or RSA PUBLIC KEY."""
        der_bytes = _parse_pem(pem_text, {"PUBLIC KEY", "RSA PUBLIC KEY"})
        return cls.from_spki_der(der_bytes)


@dataclass(frozen=True)
class RSAPrivateKey:
    """RSA private key with CRT parameters."""

    n: int
    e: int
    d: int
    p: int
    q: int
    dp: int
    dq: int
    qinv: int

    @property
    def public_key(self) -> RSAPublicKey:
        return RSAPublicKey(n=self.n, e=self.e)

    @property
    def key_bits(self) -> int:
        return self.n.bit_length()

    def to_pkcs1_der(self) -> bytes:
        """Encode as PKCS#1 RSAPrivateKey DER."""
        body = (
            _der_integer(0)
            + _der_integer(self.n)
            + _der_integer(self.e)
            + _der_integer(self.d)
            + _der_integer(self.p)
            + _der_integer(self.q)
            + _der_integer(self.dp)
            + _der_integer(self.dq)
            + _der_integer(self.qinv)
        )
        return _der_sequence(body)

    def to_pkcs8_der(self) -> bytes:
        """Encode as PKCS#8 PrivateKeyInfo DER."""
        pkcs1 = self.to_pkcs1_der()
        return _der_sequence(
            _der_integer(0)
            + _RSA_ALGORITHM_IDENTIFIER
            + _der_tlv(0x04, pkcs1)
        )

    def to_pem(self, pkcs8: bool = True) -> str:
        """Serialize private key as PEM."""
        if pkcs8:
            return _format_pem("PRIVATE KEY", self.to_pkcs8_der())
        return _format_pem("RSA PRIVATE KEY", self.to_pkcs1_der())

    @classmethod
    def from_der(cls, der_bytes: bytes) -> RSAPrivateKey:
        """Parse PKCS#8 PrivateKeyInfo or PKCS#1 RSAPrivateKey DER."""
        tag, outer, _ = _parse_der_tlv(der_bytes, 0)
        if tag != 0x30:
            raise ValueError("Invalid DER private key: expected SEQUENCE")
        items = _parse_der_sequence_items(outer)

        # PKCS#8 PrivateKeyInfo: [version, AlgorithmIdentifier, OCTET STRING]
        if (
            len(items) >= 3
            and items[0][0] == 0x02
            and items[1][0] == 0x30
            and items[2][0] == 0x04
        ):
            inner_tag, inner_val, _ = _parse_der_tlv(items[2][1], 0)
            if inner_tag != 0x30:
                raise ValueError("Invalid PKCS#1 key inside PKCS#8 envelope")
            items = _parse_der_sequence_items(inner_val)

        if len(items) < 9 or any(item[0] != 0x02 for item in items[:9]):
            raise ValueError("Invalid PKCS#1 RSAPrivateKey structure")

        ints = [int.from_bytes(items[i][1], "big") for i in range(9)]
        _, n, e, d, p, q, dp, dq, qinv = ints
        return cls(n=n, e=e, d=d, p=p, q=q, dp=dp, dq=dq, qinv=qinv)

    @classmethod
    def from_pem(cls, pem_text: str) -> RSAPrivateKey:
        """Parse PEM-encoded PRIVATE KEY or RSA PRIVATE KEY."""
        der_bytes = _parse_pem(pem_text, {"PRIVATE KEY", "RSA PRIVATE KEY"})
        return cls.from_der(der_bytes)


def generate_rsa_keypair(bits: int = 2048, e: int = 65537) -> RSAPrivateKey:
    """Generate an RSA key pair using cryptographically secure randomness."""
    if bits < 1024 or bits % 2 != 0:
        raise ValueError("RSA key size must be an even integer >= 1024 bits")

    half = bits // 2
    while True:
        p = _generate_prime(half)
        q = _generate_prime(half)
        if p == q:
            continue
        # Ensure |p - q| is not trivially small
        if abs(p - q) < (1 << (half - 100)):
            continue
        n = p * q
        if n.bit_length() != bits:
            continue
        phi = (p - 1) * (q - 1)
        if math.gcd(e, phi) != 1:
            continue
        if p < q:
            p, q = q, p
        d = pow(e, -1, phi)
        dp = d % (p - 1)
        dq = d % (q - 1)
        qinv = pow(q, -1, p)
        return RSAPrivateKey(n=n, e=e, d=d, p=p, q=q, dp=dp, dq=dq, qinv=qinv)


def sign_pkcs1_v15(private_key: RSAPrivateKey, message: bytes, hash_alg: str = "sha256") -> bytes:
    """Sign message bytes with RSASSA-PKCS1-v1_5 and return signature bytes."""
    alg = hash_alg.lower()
    if alg not in _DIGEST_INFO_PREFIXES:
        raise ValueError(f"Unsupported signing hash algorithm: {hash_alg}")

    digest = hashlib.new(alg, message).digest()
    digest_info = _DIGEST_INFO_PREFIXES[alg] + digest
    k = (private_key.n.bit_length() + 7) // 8
    ps_len = k - len(digest_info) - 3
    if ps_len < 8:
        raise ValueError("RSA modulus too small for PKCS#1 v1.5 padding")

    em = b"\x00\x01" + (b"\xff" * ps_len) + b"\x00" + digest_info
    m_int = int.from_bytes(em, "big")

    # CRT exponentiation for speed
    m1 = pow(m_int, private_key.dp, private_key.p)
    m2 = pow(m_int, private_key.dq, private_key.q)
    h = (private_key.qinv * (m1 - m2)) % private_key.p
    s_int = m2 + h * private_key.q
    return s_int.to_bytes(k, "big")


def verify_pkcs1_v15(
    public_key: RSAPublicKey,
    message: bytes,
    signature: bytes,
    hash_alg: str = "sha256",
) -> bool:
    """Verify an RSASSA-PKCS1-v1_5 signature against message bytes."""
    alg = hash_alg.lower()
    if alg not in _DIGEST_INFO_PREFIXES:
        return False

    k = (public_key.n.bit_length() + 7) // 8
    if len(signature) != k:
        return False

    s_int = int.from_bytes(signature, "big")
    if s_int >= public_key.n:
        return False

    m_int = pow(s_int, public_key.e, public_key.n)
    em = m_int.to_bytes(k, "big")

    digest = hashlib.new(alg, message).digest()
    digest_info = _DIGEST_INFO_PREFIXES[alg] + digest
    ps_len = k - len(digest_info) - 3
    if ps_len < 8:
        return False

    expected = b"\x00\x01" + (b"\xff" * ps_len) + b"\x00" + digest_info
    return secrets.compare_digest(em, expected)


# ---------------------------------------------------------------------------
# Internal Prime Generation & ASN.1 DER / PEM Helpers
# ---------------------------------------------------------------------------

def _is_probable_prime(n: int, rounds: int = 40) -> bool:
    if n < 2:
        return False
    for p in _SMALL_PRIMES:
        if n == p:
            return True
        if n % p == 0:
            return False

    # Write n - 1 = 2^r * d
    r = 0
    d = n - 1
    while d % 2 == 0:
        r += 1
        d //= 2

    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _generate_prime(bits: int) -> int:
    while True:
        candidate = secrets.randbits(bits)
        # Ensure exact bit length (top two bits set so p*q has 2*bits) and odd
        candidate |= (1 << (bits - 1)) | (1 << (bits - 2)) | 1
        if _is_probable_prime(candidate):
            return candidate


def _der_length(length: int) -> bytes:
    if length < 0x80:
        return bytes([length])
    encoded = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(encoded)]) + encoded


def _der_tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + _der_length(len(value)) + value


def _der_sequence(content: bytes) -> bytes:
    return _der_tlv(0x30, content)


def _der_integer(value: int) -> bytes:
    if value < 0:
        raise ValueError("Negative ASN.1 integers are not supported")
    if value == 0:
        raw = b"\x00"
    else:
        raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
        if raw[0] & 0x80:
            raw = b"\x00" + raw
    return _der_tlv(0x02, raw)


def _parse_der_tlv(data: bytes, offset: int) -> tuple[int, bytes, int]:
    if offset >= len(data):
        raise ValueError("Unexpected end of DER data")
    tag = data[offset]
    offset += 1
    if offset >= len(data):
        raise ValueError("Truncated DER length")
    first_len = data[offset]
    offset += 1
    if first_len < 0x80:
        length = first_len
    else:
        num_bytes = first_len & 0x7F
        if num_bytes == 0 or offset + num_bytes > len(data):
            raise ValueError("Invalid DER length encoding")
        length = int.from_bytes(data[offset : offset + num_bytes], "big")
        offset += num_bytes
    if offset + length > len(data):
        raise ValueError("DER value exceeds input buffer")
    return tag, data[offset : offset + length], offset + length


def _parse_der_sequence_items(seq_body: bytes) -> list[tuple[int, bytes]]:
    items: list[tuple[int, bytes]] = []
    pos = 0
    while pos < len(seq_body):
        tag, val, pos = _parse_der_tlv(seq_body, pos)
        items.append((tag, val))
    return items


def _format_pem(label: str, der_bytes: bytes) -> str:
    b64 = base64.b64encode(der_bytes).decode("ascii")
    lines = [b64[i : i + 64] for i in range(0, len(b64), 64)]
    return f"-----BEGIN {label}-----\n" + "\n".join(lines) + f"\n-----END {label}-----\n"


def _parse_pem(pem_text: str, allowed_labels: set[str]) -> bytes:
    lines = [line.strip() for line in pem_text.strip().splitlines() if line.strip()]
    if len(lines) < 3 or not lines[0].startswith("-----BEGIN ") or not lines[-1].startswith("-----END "):
        raise ValueError("Invalid PEM format")
    label = lines[0][11:-5]
    end_label = lines[-1][9:-5]
    if label != end_label or label not in allowed_labels:
        raise ValueError(f"Unexpected PEM label: {label}")
    b64_payload = "".join(lines[1:-1])
    return base64.b64decode(b64_payload, validate=True)
