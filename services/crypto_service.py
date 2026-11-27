"""通用加解密/哈希/编码服务：md5、sha256、base64、AES（对齐 agent.py 路由词覆盖的场景）"""
import base64
import hashlib


def md5(text):
    """计算文本的 MD5 摘要（32 位小写 hex）"""
    return hashlib.md5(text.encode("utf-8")).hexdigest()


def sha256(text):
    """计算文本的 SHA-256 摘要（64 位小写 hex）"""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def base64_encode(text):
    """把文本 Base64 编码"""
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def base64_decode(text):
    """解码 Base64 文本，非法输入抛错"""
    return base64.b64decode(text.strip(), validate=True).decode("utf-8")


# ---------- AES-256-CBC（简单对称加解密，密钥由调用方传入，不落盘） ----------
import os
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding as _padding

_AES_KEY_MAX = 32  # AES-256 密钥长度（字节）


def _aes_key(secret):
    """密钥归一：不足 32 字节自动 SHA-256 补齐到 32 字节（AES-256），超长截断"""
    raw = secret.encode("utf-8")
    if len(raw) < _AES_KEY_MAX:
        raw = hashlib.sha256(raw).digest()
    return raw[:_AES_KEY_MAX]


def aes_encrypt(text, secret):
    """AES-256-CBC 加密，返回 Base64（IV 随机生成并拼在密文前 16 字节）"""
    # 随机 IV 每次加密结果不同；IV 明文随密文一起返回，解密方取前 16 字节即可；
    # PKCS7 填充对齐 AES 块大小。
    iv = os.urandom(16)
    padder = _padding.PKCS7(128).padder()
    padded = padder.update(text.encode("utf-8")) + padder.finalize()
    enc = Cipher(algorithms.AES(_aes_key(secret)), modes.CBC(iv)).encryptor()
    return base64.b64encode(iv + enc.update(padded) + enc.finalize()).decode("ascii")


def aes_decrypt(text_b64, secret):
    """解密 aes_encrypt 产生的 Base64 密文（前 16 字节为 IV），密码错误/内容损坏抛错"""
    blob = base64.b64decode(text_b64.strip(), validate=True)
    if len(blob) < 32 or len(blob) % 16 != 0:
        raise ValueError("密文格式无效")
    iv, ciphertext = blob[:16], blob[16:]
    dec = Cipher(algorithms.AES(_aes_key(secret)), modes.CBC(iv)).decryptor()
    padded = dec.update(ciphertext) + dec.finalize()
    unpadder = _padding.PKCS7(128).unpadder()
    return (unpadder.update(padded) + unpadder.finalize()).decode("utf-8")
