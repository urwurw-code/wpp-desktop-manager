"""Минимальная реализация ChaCha20-Poly1305 (RFC 8439) без внешних зависимостей.

Используется только для локального шифрования секретов. Формат:
12-байтная nonce + ciphertext + 16-байтный Poly1305 tag. Ключ — 32 байта.
"""

from __future__ import annotations

import hmac
import os
import struct

_CONST = struct.unpack("<4I", b"expand 32-byte k")
_MASK32 = 0xFFFFFFFF


def _rotl(value: int, bits: int) -> int:
    return ((value << bits) & _MASK32) | (value >> (32 - bits))


def _quarter_round(state: list[int], a: int, b: int, c: int, d: int) -> None:
    state[a] = (state[a] + state[b]) & _MASK32
    state[d] = _rotl(state[d] ^ state[a], 16)
    state[c] = (state[c] + state[d]) & _MASK32
    state[b] = _rotl(state[b] ^ state[c], 12)
    state[a] = (state[a] + state[b]) & _MASK32
    state[d] = _rotl(state[d] ^ state[a], 8)
    state[c] = (state[c] + state[d]) & _MASK32
    state[b] = _rotl(state[b] ^ state[c], 7)


def chacha20_block(key: bytes, counter: int, nonce: bytes) -> bytes:
    if len(key) != 32 or len(nonce) != 12:
        raise ValueError("ChaCha20 требует ключ 32 байта и nonce 12 байт")
    initial = list(_CONST) + list(struct.unpack("<8I", key)) + [counter & _MASK32] + list(struct.unpack("<3I", nonce))
    working = initial[:]
    for _ in range(10):
        _quarter_round(working, 0, 4, 8, 12)
        _quarter_round(working, 1, 5, 9, 13)
        _quarter_round(working, 2, 6, 10, 14)
        _quarter_round(working, 3, 7, 11, 15)
        _quarter_round(working, 0, 5, 10, 15)
        _quarter_round(working, 1, 6, 11, 12)
        _quarter_round(working, 2, 7, 8, 13)
        _quarter_round(working, 3, 4, 9, 14)
    result = [(working[i] + initial[i]) & _MASK32 for i in range(16)]
    return struct.pack("<16I", *result)


def _chacha20_xor(key: bytes, nonce: bytes, data: bytes, counter: int = 1) -> bytes:
    output = bytearray()
    for offset in range(0, len(data), 64):
        block = chacha20_block(key, counter + offset // 64, nonce)
        chunk = data[offset : offset + 64]
        output.extend(a ^ b for a, b in zip(chunk, block))
    return bytes(output)


def poly1305_mac(key: bytes, message: bytes) -> bytes:
    if len(key) != 32:
        raise ValueError("Poly1305 требует 32-байтный ключ")
    r = int.from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key[16:], "little")
    modulus = (1 << 130) - 5
    accumulator = 0
    for offset in range(0, len(message), 16):
        chunk = message[offset : offset + 16]
        accumulator = ((accumulator + int.from_bytes(chunk + b"\x01", "little")) * r) % modulus
    return ((accumulator + s) & ((1 << 128) - 1)).to_bytes(16, "little")


def _pad16(data: bytes) -> bytes:
    return b"\x00" * ((16 - len(data) % 16) % 16)


def _tag(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytes:
    one_time = chacha20_block(key, 0, nonce)[:32]
    mac_data = (
        aad
        + _pad16(aad)
        + ciphertext
        + _pad16(ciphertext)
        + struct.pack("<QQ", len(aad), len(ciphertext))
    )
    return poly1305_mac(one_time, mac_data)


def aead_encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    """Возвращает ciphertext || tag (nonce передаётся отдельно)."""
    if len(nonce) != 12 or len(key) != 32:
        raise ValueError("Неверная длина ключа или nonce")
    ciphertext = _chacha20_xor(key, nonce, plaintext, 1)
    return ciphertext + _tag(key, nonce, ciphertext, aad)


def aead_decrypt(key: bytes, nonce: bytes, sealed: bytes, aad: bytes = b"") -> bytes:
    if len(sealed) < 16:
        raise ValueError("Шифротекст слишком короткий")
    ciphertext, tag = sealed[:-16], sealed[-16:]
    if not hmac.compare_digest(tag, _tag(key, nonce, ciphertext, aad)):
        raise ValueError("Проверка целостности не пройдена")
    return _chacha20_xor(key, nonce, ciphertext, 1)


def random_nonce() -> bytes:
    return os.urandom(12)


def random_key() -> bytes:
    return os.urandom(32)

