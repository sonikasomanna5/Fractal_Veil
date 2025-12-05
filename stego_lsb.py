from typing import List
from PIL import Image
import numpy as np


def _bytes_to_bits(data: bytes) -> List[int]:
    return [(byte >> (7 - i)) & 1 for byte in data for i in range(8)]


def _bits_to_bytes(bits: List[int]) -> bytes:
    if len(bits) % 8 != 0:
        bits = bits[: len(bits) - (len(bits) % 8)]
    out = bytearray()
    for i in range(0, len(bits), 8):
        byte = 0
        for j in range(8):
            byte = (byte << 1) | bits[i + j]
        out.append(byte)
    return bytes(out)


def embed_data_in_image(image_path: str, out_path: str, payload: bytes) -> str:
    """
    Embeds payload into image LSBs with a 32-bit length header (in bytes).
    """
    img = Image.open(image_path).convert("RGB")
    arr = np.array(img, dtype=np.uint8)
    h, w, _ = arr.shape
    capacity = h * w * 3  # one bit per channel

    payload_len = len(payload)
    header = payload_len.to_bytes(4, byteorder="big")  # length in bytes
    full = header + payload
    bits = _bytes_to_bits(full)

    if len(bits) > capacity:
        raise ValueError("Payload too large for selected image")

    flat = arr.reshape(-1)
    for i, bit in enumerate(bits):
        flat[i] = (flat[i] & 0xFE) | bit  # clear LSB safely then set

    arr2 = flat.reshape(arr.shape)
    out_img = Image.fromarray(arr2, "RGB")
    out_img.save(out_path)
    return out_path


def extract_data_from_image(image_path: str) -> bytes:
    """
    Extracts payload from image LSBs, reading first 32 bits as length header.
    """
    img = Image.open(image_path).convert("RGB")
    arr = np.array(img, dtype=np.uint8).reshape(-1)
    bits = arr & 1

    # first 32 bits -> length header (bytes)
    header_bits = bits[:32].tolist()
    header_bytes = _bits_to_bytes(header_bits)
    payload_len = int.from_bytes(header_bytes, byteorder="big")

    payload_bits = bits[32 : 32 + payload_len * 8].tolist()
    payload = _bits_to_bytes(payload_bits)
    return payload
