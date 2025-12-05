from typing import Tuple
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from argon2.low_level import hash_secret_raw, Type


def derive_key(passphrase: str, salt: bytes,
               time_cost: int = 3,
               memory_cost: int = 2 ** 16,
               parallelism: int = 2) -> bytes:
    """
    Derive a 256-bit AES key from a passphrase using Argon2id.
    """
    if not isinstance(passphrase, str):
        raise TypeError("passphrase must be str")
    return hash_secret_raw(
        secret=passphrase.encode("utf-8"),
        salt=salt,
        time_cost=time_cost,
        memory_cost=memory_cost,
        parallelism=parallelism,
        hash_len=32,
        type=Type.ID,
    )


def encrypt_message(plaintext: str, passphrase: str) -> Tuple[bytes, bytes, bytes]:
    """
    Encrypt plaintext using AES-GCM with a key derived from the passphrase via Argon2id.
    Returns (salt, nonce, ciphertext|tag).
    """
    if not plaintext:
        raise ValueError("plaintext cannot be empty")
    if not passphrase:
        raise ValueError("passphrase cannot be empty")

    salt = get_random_bytes(16)
    key = derive_key(passphrase, salt)
    cipher = AES.new(key, AES.MODE_GCM)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext.encode("utf-8"))
    return salt, cipher.nonce, ciphertext + tag


def decrypt_message(passphrase: str, salt: bytes, nonce: bytes, data: bytes) -> str:
    """
    Decrypt AES-GCM data using a key derived from the same passphrase and salt.
    The last 16 bytes of `data` are treated as the authentication tag.
    """
    if len(data) < 16:
        raise ValueError("Ciphertext too short")
    key = derive_key(passphrase, salt)
    ciphertext = data[:-16]
    tag = data[-16:]
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    plaintext = cipher.decrypt_and_verify(ciphertext, tag)
    return plaintext.decode("utf-8")
