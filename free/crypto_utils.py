"""
CryptoDropKit — Zero-dependency multi-chain cryptographic primitives & validators.

Implements:
- Pure-Python Keccak-256 (0x01 padding, NOT NIST SHA3-256)
- Pure-Python RIPEMD-160 (works even when OpenSSL 3 disables legacy provider)
- Pure-Python Base58Check (Bitcoin & TRON)
- Pure-Python Bech32 / Bech32m (BIP-173 / BIP-350 for BTC SegWit v0 & Taproot)
- EIP-55 checksummed EVM address encoding & validation (Base, Polygon, Arbitrum, Ethereum)
- TRON base58 <-> 0x41-hex address conversion & validation
- Bitcoin P2PKH / P2SH / P2WPKH / P2WSH / P2TR validation
- secp256k1 private-key -> address derivation (using `cryptography` OpenSSL)

Zero external crypto SDKs required beyond `cryptography` for key derivation.
Address validation functions use only the Python standard library.
"""

from __future__ import annotations

import hashlib
import re
import struct
from typing import Optional, Tuple

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
B58_MAP = {c: i for i, c in enumerate(B58_ALPHABET)}
BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
BECH32_MAP = {c: i for i, c in enumerate(BECH32_CHARSET)}
BECH32M_CONST = 0x2BC830A3

# Official verified token contract addresses (6 decimals each)
CONTRACTS = {
    "usdt_trc20": {
        "network": "tron",
        "symbol": "USDT",
        "decimals": 6,
        "address": "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t",
    },
    "usdc_base": {
        "network": "base",
        "symbol": "USDC",
        "decimals": 6,
        "address": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
    },
    "usdc_polygon": {
        "network": "polygon",
        "symbol": "USDC",
        "decimals": 6,
        "address": "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359",
    },
}

ERC20_TRANSFER_TOPIC = (
    "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
)

# ---------------------------------------------------------------------------
# Pure-Python Keccak-256 (Ethereum/TRON original Keccak, domain pad 0x01)
# ---------------------------------------------------------------------------

_KECCAK_RC = (
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
)
_KECCAK_ROT = (
    (0, 36, 3, 41, 18),
    (1, 44, 10, 45, 2),
    (62, 6, 43, 15, 61),
    (28, 55, 25, 21, 56),
    (27, 20, 39, 8, 14),
)
_MASK64 = 0xFFFFFFFFFFFFFFFF


def _rol64(x: int, n: int) -> int:
    return ((x << n) | (x >> (64 - n))) & _MASK64


def _keccak_f1600(state: list[list[int]]) -> None:
    for rc in _KECCAK_RC:
        c = [state[x][0] ^ state[x][1] ^ state[x][2] ^ state[x][3] ^ state[x][4] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rol64(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            dx = d[x]
            for y in range(5):
                state[x][y] ^= dx
        b = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                b[y][(2 * x + 3 * y) % 5] = _rol64(state[x][y], _KECCAK_ROT[x][y])
        for x in range(5):
            for y in range(5):
                state[x][y] = b[x][y] ^ ((~b[(x + 1) % 5][y]) & b[(x + 2) % 5][y])
        state[0][0] ^= rc


def keccak256(data: bytes) -> bytes:
    """Compute Keccak-256 digest (Ethereum/TRON standard, 0x01 pad)."""
    rate = 136  # (1600 - 2*256) // 8
    buf = bytearray(data)
    buf.append(0x01)
    while len(buf) % rate != 0:
        buf.append(0x00)
    buf[-1] |= 0x80

    state = [[0] * 5 for _ in range(5)]
    for offset in range(0, len(buf), rate):
        block = buf[offset : offset + rate]
        for i in range(rate // 8):
            lane = int.from_bytes(block[i * 8 : (i + 1) * 8], "little")
            state[i % 5][i // 5] ^= lane
        _keccak_f1600(state)

    out = bytearray()
    for i in range(4):
        out.extend(state[i % 5][i // 5].to_bytes(8, "little"))
    return bytes(out)


# ---------------------------------------------------------------------------
# Pure-Python RIPEMD-160 (independent of OpenSSL legacy provider)
# ---------------------------------------------------------------------------

_RMD_RL = (
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
    7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
    3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12,
    1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
    4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13,
)
_RMD_RR = (
    5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12,
    6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
    15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13,
    8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
    12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11,
)
_RMD_SL = (
    11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8,
    7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
    11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5,
    11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
    9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6,
)
_RMD_SR = (
    8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6,
    9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
    9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5,
    15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
    8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11,
)
_RMD_KL = (0x00000000, 0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xA953FD4E)
_RMD_KR = (0x50A28BE6, 0x5C4DD124, 0x6D703EF3, 0x7A6D76E9, 0x00000000)


def _rol32(x: int, n: int) -> int:
    return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF


def _rmd_f(j: int, x: int, y: int, z: int) -> int:
    if j < 16:
        return x ^ y ^ z
    if j < 32:
        return (x & y) | (~x & z)
    if j < 48:
        return (x | (~y & 0xFFFFFFFF)) ^ z
    if j < 64:
        return (x & z) | (y & ~z)
    return x ^ (y | (~z & 0xFFFFFFFF))


def ripemd160(data: bytes) -> bytes:
    """Compute RIPEMD-160 digest."""
    bit_len = (len(data) * 8) & 0xFFFFFFFFFFFFFFFF
    padded = bytearray(data)
    padded.append(0x80)
    while len(padded) % 64 != 56:
        padded.append(0x00)
    padded.extend(struct.pack("<Q", bit_len))

    h0, h1, h2, h3, h4 = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0
    for i in range(0, len(padded), 64):
        x = struct.unpack("<16I", padded[i : i + 64])
        al, bl, cl, dl, el = h0, h1, h2, h3, h4
        ar, br, cr, dr, er = h0, h1, h2, h3, h4
        for j in range(80):
            g = j // 16
            t = (_rol32((al + _rmd_f(j, bl, cl, dl) + x[_RMD_RL[j]] + _RMD_KL[g]) & 0xFFFFFFFF, _RMD_SL[j]) + el) & 0xFFFFFFFF
            al, el, dl, cl, bl = el, dl, _rol32(cl, 10), bl, t

            t = (_rol32((ar + _rmd_f(79 - j, br, cr, dr) + x[_RMD_RR[j]] + _RMD_KR[g]) & 0xFFFFFFFF, _RMD_SR[j]) + er) & 0xFFFFFFFF
            ar, er, dr, cr, br = er, dr, _rol32(cr, 10), br, t

        t = (h1 + cl + dr) & 0xFFFFFFFF
        h1 = (h2 + dl + er) & 0xFFFFFFFF
        h2 = (h3 + el + ar) & 0xFFFFFFFF
        h3 = (h4 + al + br) & 0xFFFFFFFF
        h4 = (h0 + bl + cr) & 0xFFFFFFFF
        h0 = t

    return struct.pack("<5I", h0, h1, h2, h3, h4)


def hash160(data: bytes) -> bytes:
    return ripemd160(hashlib.sha256(data).digest())


def sha256d(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


# ---------------------------------------------------------------------------
# Base58Check
# ---------------------------------------------------------------------------

def b58encode(raw: bytes) -> str:
    n = int.from_bytes(raw, "big")
    out = []
    while n > 0:
        n, r = divmod(n, 58)
        out.append(B58_ALPHABET[r])
    pad = len(raw) - len(raw.lstrip(b"\x00"))
    return "1" * pad + "".join(reversed(out))


def b58decode(s: str) -> bytes:
    if not s or any(c not in B58_MAP for c in s):
        bad = sorted(set(c for c in s if c not in B58_MAP))
        raise ValueError(f"Invalid Base58 characters: {bad}")
    n = 0
    for c in s:
        n = n * 58 + B58_MAP[c]
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big") if n > 0 else b""
    pad = len(s) - len(s.lstrip("1"))
    return b"\x00" * pad + raw


def b58encode_check(payload: bytes) -> str:
    return b58encode(payload + sha256d(payload)[:4])


def b58decode_check(s: str) -> bytes:
    raw = b58decode(s)
    if len(raw) < 5:
        raise ValueError("Base58Check string too short")
    payload, chk = raw[:-4], raw[-4:]
    if sha256d(payload)[:4] != chk:
        raise ValueError("Base58Check checksum mismatch")
    return payload


# ---------------------------------------------------------------------------
# Bech32 / Bech32m (BIP-173 / BIP-350)
# ---------------------------------------------------------------------------

def _bech32_polymod(values: list[int]) -> int:
    gen = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    chk = 1
    for v in values:
        b = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            chk ^= gen[i] if ((b >> i) & 1) else 0
    return chk


def _bech32_hrp_expand(hrp: str) -> list[int]:
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def _convertbits(data: bytes | list[int], frombits: int, tobits: int, pad: bool = True) -> Optional[list[int]]:
    acc = 0
    bits = 0
    ret = []
    maxv = (1 << tobits) - 1
    max_acc = (1 << (frombits + tobits - 1)) - 1
    for value in data:
        if value < 0 or (value >> frombits):
            return None
        acc = ((acc << frombits) | value) & max_acc
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad:
        if bits:
            ret.append((acc << (tobits - bits)) & maxv)
    elif bits >= frombits or ((acc << (tobits - bits)) & maxv):
        return None
    return ret


def bech32_encode(hrp: str, witver: int, witprog: bytes) -> str:
    data = [witver] + (_convertbits(witprog, 8, 5, True) or [])
    const = 1 if witver == 0 else BECH32M_CONST
    values = _bech32_hrp_expand(hrp) + data + [0, 0, 0, 0, 0, 0]
    polymod = _bech32_polymod(values) ^ const
    checksum = [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + "1" + "".join(BECH32_CHARSET[d] for d in data + checksum)


def bech32_decode_segwit(addr: str) -> Tuple[str, int, bytes]:
    if addr.lower() != addr and addr.upper() != addr:
        raise ValueError("Mixed-case Bech32 address")
    s = addr.lower()
    pos = s.rfind("1")
    if pos < 1 or pos + 7 > len(s) or len(s) > 90:
        raise ValueError("Invalid Bech32 length or separator")
    hrp, data_part = s[:pos], s[pos + 1 :]
    if any(c not in BECH32_MAP for c in data_part):
        raise ValueError("Invalid Bech32 characters")
    data = [BECH32_MAP[c] for c in data_part]
    spec = _bech32_polymod(_bech32_hrp_expand(hrp) + data)
    if spec == 1:
        encoding = "bech32"
    elif spec == BECH32M_CONST:
        encoding = "bech32m"
    else:
        raise ValueError("Bech32 checksum mismatch")
    witver = data[0]
    if witver > 16:
        raise ValueError("Invalid witness version")
    if witver == 0 and encoding != "bech32":
        raise ValueError("SegWit v0 must use Bech32")
    if witver != 0 and encoding != "bech32m":
        raise ValueError("SegWit v1+ must use Bech32m")
    decoded = _convertbits(data[1:-6], 5, 8, False)
    if decoded is None or len(decoded) < 2 or len(decoded) > 40:
        raise ValueError("Invalid witness program length")
    if witver == 0 and len(decoded) not in (20, 32):
        raise ValueError("Invalid SegWit v0 program length")
    if witver == 1 and len(decoded) != 32:
        raise ValueError("Invalid Taproot program length")
    return hrp, witver, bytes(decoded)


# ---------------------------------------------------------------------------
# Address Encoding & Validation
# ---------------------------------------------------------------------------

def eip55_checksum(address: str) -> str:
    clean = address.strip().lower()
    if clean.startswith("0x"):
        clean = clean[2:]
    if not re.fullmatch(r"[0-9a-f]{40}", clean):
        raise ValueError("Invalid EVM hex address")
    digest = keccak256(clean.encode("ascii")).hex()
    out = []
    for ch, h in zip(clean, digest):
        out.append(ch.upper() if ch in "abcdef" and int(h, 16) >= 8 else ch)
    return "0x" + "".join(out)


def validate_evm_address(addr: str, require_checksum: bool = False) -> Tuple[bool, str]:
    s = (addr or "").strip()
    if not re.fullmatch(r"0x[0-9a-fA-F]{40}", s):
        return False, "Must be 0x followed by 40 hexadecimal characters."
    checksummed = eip55_checksum(s)
    is_mixed = s[2:] != s[2:].lower() and s[2:] != s[2:].upper()
    if (is_mixed or require_checksum) and s != checksummed:
        return False, f"EIP-55 checksum mismatch (expected {checksummed})."
    return True, f"Valid EVM address (EIP-55: {checksummed})."


def validate_tron_address(addr: str) -> Tuple[bool, str]:
    s = (addr or "").strip()
    if not s.startswith("T"):
        return False, "TRON Base58 address must start with 'T'."
    if len(s) != 34:
        return False, f"TRON Base58 address must be 34 characters (got {len(s)})."
    try:
        payload = b58decode_check(s)
    except ValueError as exc:
        return False, str(exc)
    if len(payload) != 21 or payload[0] != 0x41:
        return False, f"Invalid TRON payload (len={len(payload)}, version=0x{payload[0]:02x})."
    return True, f"Valid TRON TRC20 address (hex: {payload.hex()})."


def tron_base58_to_hex(addr: str) -> str:
    ok, msg = validate_tron_address(addr)
    if not ok:
        raise ValueError(msg)
    return b58decode_check(addr.strip()).hex()


def tron_hex_to_base58(hex_addr: str) -> str:
    clean = hex_addr.strip().lower()
    if clean.startswith("0x"):
        clean = clean[2:]
    if len(clean) == 40:
        clean = "41" + clean
    if not re.fullmatch(r"41[0-9a-f]{40}", clean):
        raise ValueError("Invalid TRON hex address")
    return b58encode_check(bytes.fromhex(clean))


def validate_btc_address(addr: str) -> Tuple[bool, str]:
    s = (addr or "").strip()
    if not s:
        return False, "Empty Bitcoin address."
    if s.lower().startswith("bc1"):
        try:
            hrp, witver, prog = bech32_decode_segwit(s)
            if hrp != "bc":
                return False, f"Expected mainnet 'bc' prefix, got '{hrp}'."
            kind = "P2WPKH" if (witver == 0 and len(prog) == 20) else (
                "P2WSH" if (witver == 0 and len(prog) == 32) else (
                    "P2TR (Taproot)" if witver == 1 else f"SegWit v{witver}"
                )
            )
            return True, f"Valid BTC {kind} address."
        except ValueError as exc:
            return False, str(exc)
    if s[0] in ("1", "3"):
        try:
            payload = b58decode_check(s)
            if len(payload) != 21:
                return False, f"Invalid Base58Check payload length: {len(payload)}."
            if payload[0] == 0x00 and s[0] == "1":
                return True, "Valid BTC P2PKH legacy address."
            if payload[0] == 0x05 and s[0] == "3":
                return True, "Valid BTC P2SH address."
            return False, f"Version byte 0x{payload[0]:02x} does not match prefix '{s[0]}'."
        except ValueError as exc:
            return False, str(exc)
    return False, "Unrecognized BTC mainnet address format (expected bc1..., 1..., or 3...)."


def validate_address(chain: str, addr: str) -> Tuple[bool, str]:
    c = (chain or "").strip().lower()
    if c in ("btc", "bitcoin"):
        return validate_btc_address(addr)
    if c in ("tron", "trx", "trc20", "usdt_trc20"):
        return validate_tron_address(addr)
    if c in ("evm", "eth", "ethereum", "base", "polygon", "arbitrum", "erc20", "usdc_base", "usdc_polygon"):
        return validate_evm_address(addr)
    return False, f"Unsupported chain: {chain}"


# ---------------------------------------------------------------------------
# Key Derivation (secp256k1 via cryptography OpenSSL)
# ---------------------------------------------------------------------------

def _pubkey_from_privkey(privkey_bytes: bytes) -> Tuple[bytes, bytes]:
    if len(privkey_bytes) != 32:
        raise ValueError("Private key must be 32 bytes.")
    scalar = int.from_bytes(privkey_bytes, "big")
    if not (1 <= scalar < SECP256K1_N):
        raise ValueError("Private key scalar out of secp256k1 range.")
    from cryptography.hazmat.primitives.asymmetric import ec

    key = ec.derive_private_key(scalar, ec.SECP256K1())
    nums = key.public_key().public_numbers()
    x_b = nums.x.to_bytes(32, "big")
    y_b = nums.y.to_bytes(32, "big")
    compressed = (b"\x02" if nums.y % 2 == 0 else b"\x03") + x_b
    uncompressed = b"\x04" + x_b + y_b
    return compressed, uncompressed


def derive_evm_address(privkey_bytes: bytes) -> str:
    _, uncompressed = _pubkey_from_privkey(privkey_bytes)
    raw_addr = keccak256(uncompressed[1:])[-20:]
    return eip55_checksum("0x" + raw_addr.hex())


def derive_tron_address(privkey_bytes: bytes) -> str:
    _, uncompressed = _pubkey_from_privkey(privkey_bytes)
    raw_addr = keccak256(uncompressed[1:])[-20:]
    return b58encode_check(b"\x41" + raw_addr)


def derive_btc_p2pkh(privkey_bytes: bytes) -> str:
    compressed, _ = _pubkey_from_privkey(privkey_bytes)
    return b58encode_check(b"\x00" + hash160(compressed))


def derive_btc_p2wpkh(privkey_bytes: bytes) -> str:
    compressed, _ = _pubkey_from_privkey(privkey_bytes)
    return bech32_encode("bc", 0, hash160(compressed))


def derive_btc_wif(privkey_bytes: bytes) -> str:
    if len(privkey_bytes) != 32:
        raise ValueError("Private key must be 32 bytes.")
    return b58encode_check(b"\x80" + privkey_bytes + b"\x01")


def self_test() -> None:
    """Verify all cryptographic primitives against canonical published test vectors."""
    assert keccak256(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    assert keccak256(b"abc").hex() == "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
    assert ripemd160(b"").hex() == "9c1185a5c5e9fc54612808977ee8f548b2258d31"
    assert ripemd160(b"abc").hex() == "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"
    assert ripemd160(b"message digest").hex() == "5d0689ef49d2fae572b881b123a85ffa21595f36"

    # Canonical secp256k1 private key = 1 vectors
    k1 = (1).to_bytes(32, "big")
    assert derive_evm_address(k1) == "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf"
    assert derive_btc_p2pkh(k1) == "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH"
    assert derive_btc_p2wpkh(k1) == "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
    assert derive_btc_wif(k1) == "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn"
    tron_k1 = derive_tron_address(k1)
    assert tron_k1 == "TMVQGm1qAQYVdetCeGRRkTWYYrLXuHK2HC", f"Unexpected TRON k=1: {tron_k1}"
    assert validate_tron_address(tron_k1)[0]
    assert validate_tron_address(CONTRACTS["usdt_trc20"]["address"])[0]
    assert validate_evm_address(CONTRACTS["usdc_base"]["address"], require_checksum=True)[0]
    assert validate_evm_address(CONTRACTS["usdc_polygon"]["address"], require_checksum=True)[0]


if __name__ == "__main__":
    self_test()
    print("OK: All Keccak-256, RIPEMD-160, Base58Check, Bech32, EIP-55, and secp256k1 vectors passed.")
