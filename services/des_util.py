"""DES-CBC 加解密（与 C# ClearUtil.DESEncrypt 完全兼容），算法移植自 Ly.Tools key-manager-skill

- 密钥派生：MD5(密钥) 前 4 字节转大写十六进制（8 个 ASCII 字符），同时作为 DES 密钥和 IV
- 加密模式：DES-CBC + PKCS7 填充，密文输出为大写十六进制字符串
- 文本编码：GBK（对应 C# 在中文 Windows 下的 Encoding.Default）
- 纯 Python 实现：新版 cryptography 库已移除 DES，故自带实现（与 Ly.Tools 逐位一致）
"""

import hashlib

_IP = [
    58, 50, 42, 34, 26, 18, 10, 2,
    60, 52, 44, 36, 28, 20, 12, 4,
    62, 54, 46, 38, 30, 22, 14, 6,
    64, 56, 48, 40, 32, 24, 16, 8,
    57, 49, 41, 33, 25, 17, 9, 1,
    59, 51, 43, 35, 27, 19, 11, 3,
    61, 53, 45, 37, 29, 21, 13, 5,
    63, 55, 47, 39, 31, 23, 15, 7,
]
_FP = [
    40, 8, 48, 16, 56, 24, 64, 32,
    39, 7, 47, 15, 55, 23, 63, 31,
    38, 6, 46, 14, 54, 22, 62, 30,
    37, 5, 45, 13, 53, 21, 61, 29,
    36, 4, 44, 12, 52, 20, 60, 28,
    35, 3, 43, 11, 51, 19, 59, 27,
    34, 2, 42, 10, 50, 18, 58, 26,
    33, 1, 41, 9, 49, 17, 57, 25,
]
_E = [
    32, 1, 2, 3, 4, 5,
    4, 5, 6, 7, 8, 9,
    8, 9, 10, 11, 12, 13,
    12, 13, 14, 15, 16, 17,
    16, 17, 18, 19, 20, 21,
    20, 21, 22, 23, 24, 25,
    24, 25, 26, 27, 28, 29,
    28, 29, 30, 31, 32, 1,
]
_P = [
    16, 7, 20, 21, 29, 12, 28, 17,
    1, 15, 23, 26, 5, 18, 31, 10,
    2, 8, 24, 14, 32, 27, 3, 9,
    19, 13, 30, 6, 22, 11, 4, 25,
]
_PC1 = [
    57, 49, 41, 33, 25, 17, 9,
    1, 58, 50, 42, 34, 26, 18,
    10, 2, 59, 51, 43, 35, 27,
    19, 11, 3, 60, 52, 44, 36,
    63, 55, 47, 39, 31, 23, 15,
    7, 62, 54, 46, 38, 30, 22,
    14, 6, 61, 53, 45, 37, 29,
    21, 13, 5, 28, 20, 12, 4,
]
_PC2 = [
    14, 17, 11, 24, 1, 5,
    3, 28, 15, 6, 21, 10,
    23, 19, 12, 4, 26, 8,
    16, 7, 27, 20, 13, 2,
    41, 52, 31, 37, 47, 55,
    30, 40, 51, 45, 33, 48,
    44, 49, 39, 56, 34, 53,
    46, 42, 50, 36, 29, 32,
]
_SHIFTS = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1]
_SBOXES = [
    [14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7,
     0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8,
     4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0,
     15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13],
    [15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10,
     3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5,
     0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15,
     13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9],
    [10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8,
     13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1,
     13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7,
     1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12],
    [7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15,
     13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9,
     10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4,
     3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14],
    [2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9,
     14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6,
     4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14,
     11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3],
    [12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11,
     10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8,
     9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6,
     4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13],
    [4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1,
     13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6,
     1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2,
     6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12],
    [13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7,
     1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2,
     7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8,
     2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11],
]


def _permute(x: int, table: list, inbits: int) -> int:
    y = 0
    for pos in table:
        y = (y << 1) | ((x >> (inbits - pos)) & 1)
    return y


def _subkeys(key8: bytes) -> list:
    k = _permute(int.from_bytes(key8, "big"), _PC1, 64)
    c, d = k >> 28, k & 0x0FFFFFFF
    keys = []
    for s in _SHIFTS:
        c = ((c << s) | (c >> (28 - s))) & 0x0FFFFFFF
        d = ((d << s) | (d >> (28 - s))) & 0x0FFFFFFF
        keys.append(_permute((c << 28) | d, _PC2, 56))
    return keys


def _des_block(block8: bytes, keys: list, decrypt: bool = False) -> bytes:
    b = _permute(int.from_bytes(block8, "big"), _IP, 64)
    l, r = b >> 32, b & 0xFFFFFFFF
    for k in (reversed(keys) if decrypt else keys):
        er = _permute(r, _E, 32) ^ k
        s = 0
        for i in range(8):
            chunk = (er >> (42 - 6 * i)) & 0x3F
            row = ((chunk & 0x20) >> 4) | (chunk & 1)
            col = (chunk >> 1) & 0xF
            s = (s << 4) | _SBOXES[i][row * 16 + col]
        l, r = r, l ^ _permute(s, _P, 32)
    return _permute((r << 32) | l, _FP, 64).to_bytes(8, "big")


def _derive_key8(key: str) -> bytes:
    """MD5(密钥) 前 4 字节转大写十六进制（8 字符），与 C# 侧 BitConverter.ToString(hash, 0, 4) 一致"""
    return hashlib.md5(key.encode("gbk")).hexdigest()[:8].upper().encode("ascii")


def _des_cbc_encrypt(data: bytes, key8: bytes) -> bytes:
    keys = _subkeys(key8)
    pad = 8 - len(data) % 8  # PKCS7：整组时也补一整组
    data += bytes([pad]) * pad
    out, prev = bytearray(), key8  # IV 与密钥相同（ClearUtil 约定）
    for i in range(0, len(data), 8):
        block = bytes(a ^ b for a, b in zip(data[i:i + 8], prev))
        prev = _des_block(block, keys)
        out += prev
    return bytes(out)


def _des_cbc_decrypt(data: bytes, key8: bytes) -> bytes:
    if not data or len(data) % 8:
        raise ValueError("密文长度不是 8 的整数倍，数据已损坏")
    keys = _subkeys(key8)
    out, prev = bytearray(), key8  # IV 与密钥相同（ClearUtil 约定）
    for i in range(0, len(data), 8):
        block = data[i:i + 8]
        out += bytes(a ^ b for a, b in zip(_des_block(block, keys, decrypt=True), prev))
        prev = block
    pad = out[-1]
    if not 1 <= pad <= 8 or out[-pad:] != bytes([pad]) * pad:
        raise ValueError("解密失败：填充校验不通过（密钥错误或密文已损坏）")
    return bytes(out[:-pad])


def des_encrypt_text(text: str, key: str) -> str:
    """与 ClearUtil DESEncrypt.Encrypt 等价的加密（大写十六进制输出）"""
    return _des_cbc_encrypt(text.encode("gbk"), _derive_key8(key)).hex().upper()


def des_decrypt_text(cipher_hex: str, key: str) -> str:
    """与 ClearUtil DESEncrypt.Decrypt 等价的解密"""
    return _decode_hex_cipher(cipher_hex, lambda data: _des_cbc_decrypt(data, _derive_key8(key)).decode("gbk"))


def _parse_hex_cipher(cipher_hex: str) -> bytes:
    hex_text = (cipher_hex or "").strip()
    if not hex_text or len(hex_text) % 2:
        raise ValueError("密文必须是偶数长度的十六进制字符串")
    try:
        return bytes.fromhex(hex_text)
    except ValueError:
        raise ValueError("密文包含非十六进制字符，请检查格式")


def _decode_hex_cipher(cipher_hex: str, decode_fn) -> str:
    return decode_fn(_parse_hex_cipher(cipher_hex))


# ---------- RC4（对称流加密，加解密同一函数） ----------

def _rc4_crypt(key: bytes, data: bytes) -> bytes:
    s = list(range(256))
    j = 0
    for i in range(256):  # KSA
        j = (j + s[i] + key[i % len(key)]) % 256
        s[i], s[j] = s[j], s[i]
    out = bytearray()
    i = j = 0
    for b in data:  # PRGA
        i = (i + 1) % 256
        j = (j + s[i]) % 256
        s[i], s[j] = s[j], s[i]
        out.append(b ^ s[(s[i] + s[j]) % 256])
    return bytes(out)


