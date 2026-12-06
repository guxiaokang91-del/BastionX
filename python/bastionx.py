"""BastionX v2.0 — 加强加密跨平台对称密码算法库 (Pure Python 3, Zero Dependencies)."""

from __future__ import annotations

import hmac as _std_hmac
import struct
from typing import Union

BLOCK_SIZE = 32
KEY_SIZE = 32
NONCE_SIZE = 24
TAG_SIZE = 32
ROUNDS = 24
ROUND_KEY_WORDS = (ROUNDS + 2) * 8
HMAC_BLOCK_SIZE = 64
RECOMMENDED_PBKDF2_ITERATIONS = 100_000

_MASK32 = 0xFFFFFFFF

_GM_R1, _GM_R2, _GM_R3, _GM_R4 = 13, 19, 23, 29
_GM_R5, _GM_R6, _GM_R7, _GM_R8, _GM_R9 = 7, 11, 5, 15, 17
_HM_R1, _HM_R2, _HM_R3, _HM_R4 = 9, 17, 21, 27
_HM_R5, _HM_R6, _HM_R7, _HM_R8, _HM_R9 = 3, 11, 7, 13, 25

_ARX_INIT_STATE = (
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
)

_XOF_NONCE = b"BastionX-v2-XOF-Nonce000"
_DK_PREFIX = b"BastionX-v2-DeriveKey\x00"
_DK_EXPAND_INFO = b"BastionX-v2-DK-Expand"
_AEAD_ENC_INFO = b"BastionX-v2-AEAD-Enc"
_AEAD_MAC_INFO = b"BastionX-v2-AEAD-Mac"
_AEAD_COMMIT_INFO = b"BastionX-v2-AEAD-Commit"
_SIV_MAC_INFO = b"BastionX-v2-SIV-Mac"
_SIV_ENC_INFO = b"BastionX-v2-SIV-Enc"
_SIV_COMMIT_INFO = b"BastionX-v2-SIV-Commit"
_CBCHMAC_ENC_INFO = b"BastionX-v2-CBCHMAC-Enc"
_CBCHMAC_MAC_INFO = b"BastionX-v2-CBCHMAC-Mac"

_PI_HEX = (
    "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89"
    "452821E638D01377BE5466CF34E90C6CC0AC29B7C97C50DD3F84D5B5B5470917"
    "9216D5D98979FB1BD1310BA698DFB5AC2FFD72DBD01ADFB7B8E1AFED6A267E96"
    "BA7C9045F12C7F9924A19947B3916CF70801F2E2858EFC16636920D871574E69"
    "A458FEA3F4933D7E0D95748F728EB658718BCD5882154AEE7B54A41DC25A59B5"
    "9C30D5392AF26013C5D1B023286085F0CA417918B8DB38EF8E79DCB0603A180E"
    "6C9E0E8BB01E8A3ED71577C1BD314B2778AF2FDA55605C60E65525F3AA55AB94"
    "5748986263E8144055CA396A2AAB10B6B4CC5C341141E8CEA15486AF7C72E993"
    "B3EE1411636FBC2A2BA9C55D741831F6CE5C3E169B87931EAFD6BA336C24CF5C"
    "7A325381289586773B8F48986B4BB9AFC4BFE81B6628219361D809CCFB21A991"
    "487CAC605DEC8032EF845D5DE98575B1DC262302EB651B8823893E81D396ACC5"
    "0F6D6FF383F442392E0B4482A484200469C8F04A9E1F9B5E21C66842F6E96C9A"
    "670C9C61ABD388F06A51A0D2D8542F68960FA728AB5133A36EEF0B6C137A3BE4"
    "BA3BF0507EFB2A98A1F1651D39AF017666CA593E82430E888CEE8619456F9FB4"
    "7D84A5C33B8B5EBEE06F75D885C12073401A449F56C16AA64ED3AA62363F7706"
    "1BFEDF72429B023D37D0D724D00A1248DB0FEAD349F1C09B075372C980991B7B"
    "25D479D8F6E8DEF7E3FE501AB6794C3B976CE0BD04C006BAC1A94FB6409F60C4"
    "5E5C9EC2196A246368FB6FAF3E6C53B51339B2EB3B52EC6F6DFC511F9B30952C"
    "CC814544AF5EBD09BEE3D004DE334AFD660F2807192E4BB3C0CBA85745C8740F"
    "D20B5F39B9D3FBDB5579C0BD1A60320AD6A100C6402C7279679F25FEFB1FA3CC"
    "8EA5E9F8DB3222F83C7516DFFD616B152F501EC8AD0552AB323DB5FAFD238760"
    "53317B483E00DF829E5C57BBCA6F8CA01A87562EDF1769DBD542A8F6287EFFC3"
    "AC6732C68C4F5573695B27B0BBCA58C8E1FFA35DB8F011A010FA3D98FD2183B8"
    "4AFCB56C2DD1D35B9A53E479B6F84565D28E49BC4BFB9790E1DDF2DAA4CB7E33"
    "62FB1341CEE4C6E8EF20CADA36774C01D07E9EFE2BF11FB495DBDA4DAE909198"
)

_RC = tuple(
    tuple(int(_PI_HEX[(r * 8 + j) * 8 : (r * 8 + j + 1) * 8], 16) for j in range(8))
    for r in range(ROUNDS)
)
_FINAL_CONST = tuple(
    int(_PI_HEX[(ROUNDS * 8 + j) * 8 : (ROUNDS * 8 + j + 1) * 8], 16) for j in range(8)
)


class BastionXError(ValueError):
    """Uniform authentication / decryption error."""


def _to_bytes(x: Union[bytes, bytearray, memoryview, str]) -> bytes:
    if isinstance(x, str):
        return x.encode("utf-8")
    if isinstance(x, (bytes, bytearray, memoryview)):
        return bytes(x)
    raise TypeError("Expected bytes-like object or str")


def _wipe(buf: bytearray) -> None:
    for i in range(len(buf)):
        buf[i] = 0


def constant_time_compare(a: bytes, b: bytes) -> bool:
    return _std_hmac.compare_digest(a, b)


def _rotr32(x: int, r: int) -> int:
    return ((x >> r) | ((x << (32 - r)) & _MASK32)) & _MASK32


def _rotl32(x: int, r: int) -> int:
    return (((x << r) & _MASK32) | (x >> (32 - r))) & _MASK32


def _gf8_mul(a: int, b: int, poly: int) -> int:
    res = 0
    for _ in range(8):
        if b & 1:
            res ^= a
        carry = a & 0x80
        a = (a << 1) & 0xFF
        if carry:
            a ^= poly
        b >>= 1
    return res


def _gf8_inv(a: int, poly: int) -> int:
    if a == 0:
        return 0
    res, base, exp = 1, a, 254
    while exp > 0:
        if exp & 1:
            res = _gf8_mul(res, base, poly)
        base = _gf8_mul(base, base, poly)
        exp >>= 1
    return res


def _build_sbox(poly: int, rows: tuple[int, ...], c: int) -> tuple[int, ...]:
    out = []
    for x in range(256):
        inv = _gf8_inv(x, poly)
        v = 0
        for bit, row in enumerate(rows):
            if bin(inv & row).count("1") & 1:
                v |= 1 << bit
        out.append((v ^ c) & 0xFF)
    return tuple(out)


_SBOX0 = _build_sbox(0x2D, (0xBA, 0xDC, 0x6E, 0x37, 0x9B, 0xCD, 0x67, 0xB1), 0xAD)
_SBOX1 = _build_sbox(0x1B, (0xF1, 0xE3, 0xC7, 0x8F, 0x1F, 0x3E, 0x7C, 0xF8), 0x63)
_SBOX2 = _build_sbox(0x1D, (0xD5, 0xAB, 0x57, 0xAE, 0x5D, 0xBA, 0x75, 0xEA), 0x9B)
_SBOX3 = _build_sbox(0x2B, (0xE5, 0xCB, 0x97, 0x2F, 0x5E, 0xBC, 0x79, 0xF2), 0x53)


def _sbox_word(x: int) -> int:
    return (
        _SBOX0[x & 0xFF]
        | (_SBOX1[(x >> 8) & 0xFF] << 8)
        | (_SBOX2[(x >> 16) & 0xFF] << 16)
        | (_SBOX3[(x >> 24) & 0xFF] << 24)
    )


def _mix_channel(s: list[int], i0: int, i2: int, i4: int, i6: int,
                 r1: int, r2: int, r3: int, r4: int,
                 r5: int, r6: int, r7: int, r8: int, r9: int) -> None:
    a, b, c, d = s[i0], s[i2], s[i4], s[i6]
    a = (a + _rotr32(b, r5)) & _MASK32
    d = _rotr32(d ^ a, r1)
    c = (c + _rotr32(d, r6)) & _MASK32
    b = _rotr32(b ^ c, r2)
    a ^= _rotr32(c, r9)
    a = (a + _rotr32(b, r7)) & _MASK32
    d = _rotr32(d ^ a, r3)
    c = (c + _rotr32(d, r8)) & _MASK32
    b = _rotr32(b ^ c, r4)
    s[i0], s[i2], s[i4], s[i6] = a, b, c, d


def _inv_mix_channel(s: list[int], i0: int, i2: int, i4: int, i6: int,
                     r1: int, r2: int, r3: int, r4: int,
                     r5: int, r6: int, r7: int, r8: int, r9: int) -> None:
    a, b, c, d = s[i0], s[i2], s[i4], s[i6]
    b = _rotl32(b, r4) ^ c
    c = (c - _rotr32(d, r8)) & _MASK32
    d = _rotl32(d, r3) ^ a
    a = (a - _rotr32(b, r7)) & _MASK32
    a ^= _rotr32(c, r9)
    b = _rotl32(b, r2) ^ c
    c = (c - _rotr32(d, r6)) & _MASK32
    d = _rotl32(d, r1) ^ a
    a = (a - _rotr32(b, r5)) & _MASK32
    s[i0], s[i2], s[i4], s[i6] = a, b, c, d


def _g_mix(s: list[int]) -> None:
    _mix_channel(s, 0, 2, 4, 6, _GM_R1, _GM_R2, _GM_R3, _GM_R4, _GM_R5, _GM_R6, _GM_R7, _GM_R8, _GM_R9)
    _mix_channel(s, 1, 3, 5, 7, _GM_R1, _GM_R2, _GM_R3, _GM_R4, _GM_R5, _GM_R6, _GM_R7, _GM_R8, _GM_R9)


def _inv_g_mix(s: list[int]) -> None:
    _inv_mix_channel(s, 0, 2, 4, 6, _GM_R1, _GM_R2, _GM_R3, _GM_R4, _GM_R5, _GM_R6, _GM_R7, _GM_R8, _GM_R9)
    _inv_mix_channel(s, 1, 3, 5, 7, _GM_R1, _GM_R2, _GM_R3, _GM_R4, _GM_R5, _GM_R6, _GM_R7, _GM_R8, _GM_R9)


def _h_mix(s: list[int]) -> None:
    _mix_channel(s, 0, 2, 4, 6, _HM_R1, _HM_R2, _HM_R3, _HM_R4, _HM_R5, _HM_R6, _HM_R7, _HM_R8, _HM_R9)
    _mix_channel(s, 1, 3, 5, 7, _HM_R1, _HM_R2, _HM_R3, _HM_R4, _HM_R5, _HM_R6, _HM_R7, _HM_R8, _HM_R9)


def _inv_h_mix(s: list[int]) -> None:
    _inv_mix_channel(s, 0, 2, 4, 6, _HM_R1, _HM_R2, _HM_R3, _HM_R4, _HM_R5, _HM_R6, _HM_R7, _HM_R8, _HM_R9)
    _inv_mix_channel(s, 1, 3, 5, 7, _HM_R1, _HM_R2, _HM_R3, _HM_R4, _HM_R5, _HM_R6, _HM_R7, _HM_R8, _HM_R9)


def _cross_mix(s: list[int]) -> None:
    s[0] ^= _rotr32(s[1], 7)
    s[2] ^= _rotr32(s[3], 11)
    s[4] ^= _rotr32(s[5], 19)
    s[6] ^= _rotr32(s[7], 23)
    s[1] = (s[1] + _rotr32(s[2], 5)) & _MASK32
    s[3] = (s[3] + _rotr32(s[4], 13)) & _MASK32
    s[5] = (s[5] + _rotr32(s[6], 17)) & _MASK32
    s[7] = (s[7] + _rotr32(s[0], 29)) & _MASK32


def _inv_cross_mix(s: list[int]) -> None:
    s[7] = (s[7] - _rotr32(s[0], 29)) & _MASK32
    s[5] = (s[5] - _rotr32(s[6], 17)) & _MASK32
    s[3] = (s[3] - _rotr32(s[4], 13)) & _MASK32
    s[1] = (s[1] - _rotr32(s[2], 5)) & _MASK32
    s[6] ^= _rotr32(s[7], 23)
    s[4] ^= _rotr32(s[5], 19)
    s[2] ^= _rotr32(s[3], 11)
    s[0] ^= _rotr32(s[1], 7)


def _shift_rows(s: list[int]) -> None:
    t = s[0]
    s[0] = s[2]; s[2] = s[7]; s[7] = s[1]; s[1] = s[5]
    s[5] = s[4]; s[4] = s[3]; s[3] = s[6]; s[6] = t


def _inv_shift_rows(s: list[int]) -> None:
    t = s[0]
    s[0] = s[6]; s[6] = s[3]; s[3] = s[4]; s[4] = s[5]
    s[5] = s[1]; s[1] = s[7]; s[7] = s[2]; s[2] = t


def _expand_key(key: bytes) -> list[int]:
    if len(key) != KEY_SIZE:
        raise ValueError("Key must be 32 bytes")
    ks = list(struct.unpack("<8I", key))
    w = list(ks)
    for step in range(1, ROUNDS + 2):
        rc_row = _RC[(step - 1) % ROUNDS]
        step_mul = (step * 0x9E3779B9) & _MASK32
        for j in range(8):
            ks[j] ^= (rc_row[j] + step_mul) & _MASK32
        for j in range(8):
            ks[j] = _sbox_word(ks[j])
        _g_mix(ks); _cross_mix(ks); _shift_rows(ks)
        _h_mix(ks); _cross_mix(ks); _shift_rows(ks)
        w.extend(ks)
    return w


def _encrypt_block_raw(w: list[int], block: bytes) -> bytes:
    s = [a ^ b for a, b in zip(struct.unpack("<8I", block), w[:8])]
    for r in range(ROUNDS):
        if (r & 1) == 0:
            _g_mix(s)
        else:
            _h_mix(s)
        _cross_mix(s)
        _shift_rows(s)
        base = 8 + r * 8
        if (r & 1) == 0:
            for i in range(8):
                s[i] ^= w[base + i]
        else:
            for i in range(8):
                s[i] = (s[i] + w[base + i]) & _MASK32
    out_base = (ROUNDS + 1) * 8
    return struct.pack("<8I", *(s[i] ^ w[out_base + i] for i in range(8)))


def _decrypt_block_raw(w: list[int], block: bytes) -> bytes:
    out_base = (ROUNDS + 1) * 8
    s = [a ^ b for a, b in zip(struct.unpack("<8I", block), w[out_base : out_base + 8])]
    for r in range(ROUNDS - 1, -1, -1):
        base = 8 + r * 8
        if (r & 1) == 0:
            for i in range(8):
                s[i] ^= w[base + i]
        else:
            for i in range(8):
                s[i] = (s[i] - w[base + i]) & _MASK32
        _inv_shift_rows(s)
        _inv_cross_mix(s)
        if (r & 1) == 0:
            _inv_g_mix(s)
        else:
            _inv_h_mix(s)
    return struct.pack("<8I", *(s[i] ^ w[i] for i in range(8)))


def block_encrypt(key: Union[bytes, str], plaintext: Union[bytes, str]) -> bytes:
    k = _to_bytes(key)
    p = _to_bytes(plaintext)
    if len(p) != BLOCK_SIZE:
        raise ValueError("Plaintext block must be 32 bytes")
    w = _expand_key(k)
    return _encrypt_block_raw(w, p)


def block_decrypt(key: Union[bytes, str], ciphertext: Union[bytes, str]) -> bytes:
    k = _to_bytes(key)
    c = _to_bytes(ciphertext)
    if len(c) != BLOCK_SIZE:
        raise ValueError("Ciphertext block must be 32 bytes")
    w = _expand_key(k)
    return _decrypt_block_raw(w, c)


def ctr_crypt(key: Union[bytes, str], nonce: Union[bytes, str], data: Union[bytes, str]) -> bytes:
    k = _to_bytes(key)
    n = _to_bytes(nonce)
    d = _to_bytes(data)
    if len(n) != NONCE_SIZE:
        raise ValueError("Nonce must be 24 bytes")
    w = _expand_key(k)
    out = bytearray(len(d))
    counter = 0
    max_u64 = 0xFFFFFFFFFFFFFFFF
    off = 0
    while off < len(d):
        ks = _encrypt_block_raw(w, n + struct.pack("<Q", counter))
        chunk = min(BLOCK_SIZE, len(d) - off)
        for i in range(chunk):
            out[off + i] = d[off + i] ^ ks[i]
        off += chunk
        if off < len(d):
            if counter == max_u64:
                _wipe(out)
                raise OverflowError("CTR 64-bit counter overflow")
            counter += 1
    return bytes(out)


def cbc_encrypt(key: Union[bytes, str], iv: Union[bytes, str], plaintext: Union[bytes, str]) -> bytes:
    k = _to_bytes(key)
    ivb = _to_bytes(iv)
    p = _to_bytes(plaintext)
    if len(ivb) != BLOCK_SIZE:
        raise ValueError("IV must be 32 bytes")
    pad_len = BLOCK_SIZE - (len(p) % BLOCK_SIZE)
    padded = p + bytes([pad_len]) * pad_len
    w = _expand_key(k)
    out = bytearray()
    prev = ivb
    for off in range(0, len(padded), BLOCK_SIZE):
        blk = bytes(a ^ b for a, b in zip(padded[off : off + BLOCK_SIZE], prev))
        ct = _encrypt_block_raw(w, blk)
        out.extend(ct)
        prev = ct
    return bytes(out)


def cbc_decrypt(key: Union[bytes, str], iv: Union[bytes, str], ciphertext: Union[bytes, str]) -> bytes:
    k = _to_bytes(key)
    ivb = _to_bytes(iv)
    c = _to_bytes(ciphertext)
    if len(ivb) != BLOCK_SIZE:
        raise ValueError("IV must be 32 bytes")
    if len(c) == 0 or (len(c) % BLOCK_SIZE) != 0:
        raise BastionXError("BastionX authentication/decryption failed")
    w = _expand_key(k)
    out = bytearray(len(c))
    prev = ivb
    for off in range(0, len(c), BLOCK_SIZE):
        ct = c[off : off + BLOCK_SIZE]
        dec = _decrypt_block_raw(w, ct)
        for i in range(BLOCK_SIZE):
            out[off + i] = dec[i] ^ prev[i]
        prev = ct
    # Constant-time PKCS#7 validation
    last_off = len(out) - BLOCK_SIZE
    pad_len = out[-1]
    bad = 0 if (1 <= pad_len <= BLOCK_SIZE) else 1
    for i in range(BLOCK_SIZE):
        dist = BLOCK_SIZE - i
        in_pad = 1 if dist <= pad_len else 0
        bad |= (out[last_off + i] ^ pad_len) & (-in_pad & 0xFF)
    if bad != 0:
        _wipe(out)
        raise BastionXError("BastionX authentication/decryption failed")
    res = bytes(out[:-pad_len])
    _wipe(out)
    return res


def _gf_mul2_256(tweak: bytearray) -> None:
    carry = (tweak[0] >> 7) & 1
    for i in range(31):
        tweak[i] = ((tweak[i] << 1) | (tweak[i + 1] >> 7)) & 0xFF
    tweak[31] = (tweak[31] << 1) & 0xFF
    mask = (-carry) & 0xFF
    tweak[30] ^= 0x04 & mask
    tweak[31] ^= 0x25 & mask


def _xts_tweak(w2: list[int], sector_num: int) -> bytearray:
    return bytearray(_encrypt_block_raw(w2, bytes(24) + struct.pack("<Q", sector_num)))


def xts_encrypt(key1: Union[bytes, str], key2: Union[bytes, str], sector_num: int, plaintext: Union[bytes, str]) -> bytes:
    k1, k2, p = _to_bytes(key1), _to_bytes(key2), _to_bytes(plaintext)
    if len(k1) != KEY_SIZE or len(k2) != KEY_SIZE:
        raise ValueError("XTS keys must each be 32 bytes")
    if constant_time_compare(k1, k2):
        raise ValueError("XTS key1 and key2 must not be identical")
    if len(p) < BLOCK_SIZE:
        raise ValueError("XTS data must be at least 32 bytes")
    w1, w2 = _expand_key(k1), _expand_key(k2)
    tweak = _xts_tweak(w2, sector_num)
    out = bytearray(len(p))
    full = len(p) // BLOCK_SIZE
    rem = len(p) % BLOCK_SIZE
    if rem == 0:
        for b in range(full):
            off = b * BLOCK_SIZE
            tmp = bytes(p[off + i] ^ tweak[i] for i in range(BLOCK_SIZE))
            enc = _encrypt_block_raw(w1, tmp)
            for i in range(BLOCK_SIZE):
                out[off + i] = enc[i] ^ tweak[i]
            _gf_mul2_256(tweak)
    else:
        for b in range(full - 1):
            off = b * BLOCK_SIZE
            tmp = bytes(p[off + i] ^ tweak[i] for i in range(BLOCK_SIZE))
            enc = _encrypt_block_raw(w1, tmp)
            for i in range(BLOCK_SIZE):
                out[off + i] = enc[i] ^ tweak[i]
            _gf_mul2_256(tweak)
        last_off = (full - 1) * BLOCK_SIZE
        tmp = bytes(p[last_off + i] ^ tweak[i] for i in range(BLOCK_SIZE))
        enc = _encrypt_block_raw(w1, tmp)
        c_prev = bytes(enc[i] ^ tweak[i] for i in range(BLOCK_SIZE))
        out[full * BLOCK_SIZE :] = c_prev[:rem]
        combined = p[full * BLOCK_SIZE :] + c_prev[rem:]
        _gf_mul2_256(tweak)
        tmp = bytes(combined[i] ^ tweak[i] for i in range(BLOCK_SIZE))
        enc = _encrypt_block_raw(w1, tmp)
        for i in range(BLOCK_SIZE):
            out[last_off + i] = enc[i] ^ tweak[i]
    return bytes(out)


def xts_decrypt(key1: Union[bytes, str], key2: Union[bytes, str], sector_num: int, ciphertext: Union[bytes, str]) -> bytes:
    k1, k2, c = _to_bytes(key1), _to_bytes(key2), _to_bytes(ciphertext)
    if len(k1) != KEY_SIZE or len(k2) != KEY_SIZE:
        raise ValueError("XTS keys must each be 32 bytes")
    if constant_time_compare(k1, k2):
        raise ValueError("XTS key1 and key2 must not be identical")
    if len(c) < BLOCK_SIZE:
        raise ValueError("XTS data must be at least 32 bytes")
    w1, w2 = _expand_key(k1), _expand_key(k2)
    tweak = _xts_tweak(w2, sector_num)
    out = bytearray(len(c))
    full = len(c) // BLOCK_SIZE
    rem = len(c) % BLOCK_SIZE
    if rem == 0:
        for b in range(full):
            off = b * BLOCK_SIZE
            tmp = bytes(c[off + i] ^ tweak[i] for i in range(BLOCK_SIZE))
            dec = _decrypt_block_raw(w1, tmp)
            for i in range(BLOCK_SIZE):
                out[off + i] = dec[i] ^ tweak[i]
            _gf_mul2_256(tweak)
    else:
        for b in range(full - 1):
            off = b * BLOCK_SIZE
            tmp = bytes(c[off + i] ^ tweak[i] for i in range(BLOCK_SIZE))
            dec = _decrypt_block_raw(w1, tmp)
            for i in range(BLOCK_SIZE):
                out[off + i] = dec[i] ^ tweak[i]
            _gf_mul2_256(tweak)
        tweak_prev = bytearray(tweak)
        _gf_mul2_256(tweak)
        last_off = (full - 1) * BLOCK_SIZE
        tmp = bytes(c[last_off + i] ^ tweak[i] for i in range(BLOCK_SIZE))
        dec = _decrypt_block_raw(w1, tmp)
        combined = bytes(dec[i] ^ tweak[i] for i in range(BLOCK_SIZE))
        out[full * BLOCK_SIZE :] = combined[:rem]
        c_prev = c[full * BLOCK_SIZE :] + combined[rem:]
        tmp = bytes(c_prev[i] ^ tweak_prev[i] for i in range(BLOCK_SIZE))
        dec = _decrypt_block_raw(w1, tmp)
        for i in range(BLOCK_SIZE):
            out[last_off + i] = dec[i] ^ tweak_prev[i]
    return bytes(out)


def _compress_block(state: list[int], block: bytes, is_last: bool) -> None:
    m = struct.unpack("<8I", block)
    orig = list(state)
    s = [
        (orig[i] + m[i] + (_FINAL_CONST[i] if is_last else 0)) & _MASK32
        for i in range(8)
    ]
    for r in range(ROUNDS):
        if (r & 1) == 0:
            _g_mix(s)
        else:
            _h_mix(s)
        _cross_mix(s)
        _shift_rows(s)
        rc_row = _RC[r]
        for i in range(8):
            s[i] ^= rc_row[i]
    for i in range(8):
        state[i] = ((s[i] ^ orig[i]) + m[i]) & _MASK32


def hash_bytes(data: Union[bytes, str]) -> bytes:
    d = _to_bytes(data)
    state = list(_ARX_INIT_STATE)
    full = len(d) // BLOCK_SIZE
    for b in range(full):
        _compress_block(state, d[b * BLOCK_SIZE : (b + 1) * BLOCK_SIZE], False)
    rem = len(d) % BLOCK_SIZE
    bit_len = len(d) * 8
    need_two = rem > (BLOCK_SIZE - 9)
    pad_buf = bytearray(BLOCK_SIZE * 2 if need_two else BLOCK_SIZE)
    pad_buf[:rem] = d[full * BLOCK_SIZE :]
    pad_buf[rem] = 0x80
    struct.pack_into("<Q", pad_buf, len(pad_buf) - 8, bit_len)
    if need_two:
        _compress_block(state, bytes(pad_buf[:BLOCK_SIZE]), False)
        _compress_block(state, bytes(pad_buf[BLOCK_SIZE:]), True)
    else:
        _compress_block(state, bytes(pad_buf), True)
    return struct.pack("<8I", *state)


def xof(data: Union[bytes, str], length: int) -> bytes:
    d = _to_bytes(data)
    if length < 0:
        raise ValueError("length must be >= 0")
    if length == 0:
        return b""
    seed = hash_bytes(b"\x01" + d)
    return ctr_crypt(seed, _XOF_NONCE, bytes(length))


def hmac(key: Union[bytes, str], data: Union[bytes, str]) -> bytes:
    k = _to_bytes(key)
    d = _to_bytes(data)
    if len(k) > HMAC_BLOCK_SIZE:
        k = hash_bytes(k)
    k = k.ljust(HMAC_BLOCK_SIZE, b"\x00")
    ipad = bytes(b ^ 0x36 for b in k)
    opad = bytes(b ^ 0x5C for b in k)
    return hash_bytes(opad + hash_bytes(ipad + d))


def hkdf_extract(salt: Union[bytes, str, None], ikm: Union[bytes, str]) -> bytes:
    s = _to_bytes(salt) if salt else bytes(BLOCK_SIZE)
    if len(s) == 0:
        s = bytes(BLOCK_SIZE)
    return hmac(s, _to_bytes(ikm))


def hkdf_expand(prk: Union[bytes, str], info: Union[bytes, str, None], length: int) -> bytes:
    p = _to_bytes(prk)
    inf = _to_bytes(info) if info else b""
    if length < 0 or length > 255 * BLOCK_SIZE:
        raise ValueError("Invalid HKDF output length")
    if length == 0:
        return b""
    n = (length + BLOCK_SIZE - 1) // BLOCK_SIZE
    okm = bytearray()
    prev = b""
    for i in range(1, n + 1):
        prev = hmac(p, prev + inf + bytes([i]))
        okm.extend(prev)
    return bytes(okm[:length])


def hkdf(ikm: Union[bytes, str], salt: Union[bytes, str, None], info: Union[bytes, str, None], length: int) -> bytes:
    return hkdf_expand(hkdf_extract(salt, ikm), info, length)


def pbkdf2(password: Union[bytes, str], salt: Union[bytes, str], iterations: int, key_len: int) -> bytes:
    pw, s = _to_bytes(password), _to_bytes(salt)
    if iterations < 1 or key_len < 1:
        raise ValueError("iterations and key_len must be >= 1")
    blocks = (key_len + BLOCK_SIZE - 1) // BLOCK_SIZE
    dk = bytearray()
    for i in range(1, blocks + 1):
        u = hmac(pw, s + struct.pack(">I", i))
        f = bytearray(u)
        for _ in range(2, iterations + 1):
            u = hmac(pw, u)
            for j in range(BLOCK_SIZE):
                f[j] ^= u[j]
        dk.extend(f)
    return bytes(dk[:key_len])


def derive_key(context: Union[bytes, str], key_material: Union[bytes, str], length: int) -> bytes:
    ctx, km = _to_bytes(context), _to_bytes(key_material)
    if length < 1 or length > 255 * BLOCK_SIZE:
        raise ValueError("Invalid derive_key length")
    base_key = hmac(bytes(BLOCK_SIZE), _DK_PREFIX + struct.pack("<Q", len(ctx)) + ctx + km)
    return hkdf_expand(base_key, _DK_EXPAND_INFO, length)


def cbc_hmac_encrypt(key: Union[bytes, str], iv: Union[bytes, str], plaintext: Union[bytes, str]) -> bytes:
    k, ivb, p = _to_bytes(key), _to_bytes(iv), _to_bytes(plaintext)
    if len(k) != KEY_SIZE or len(ivb) != BLOCK_SIZE:
        raise ValueError("Key and IV must be 32 bytes")
    prk = hkdf_extract(ivb, k)
    enc_key = hkdf_expand(prk, _CBCHMAC_ENC_INFO, KEY_SIZE)
    mac_key = hkdf_expand(prk, _CBCHMAC_MAC_INFO, KEY_SIZE)
    ct = cbc_encrypt(enc_key, ivb, p)
    tag = hmac(mac_key, ivb + ct + struct.pack("<Q", len(ct)))
    return ct + tag


def cbc_hmac_decrypt(key: Union[bytes, str], iv: Union[bytes, str], ciphertext_with_tag: Union[bytes, str]) -> bytes:
    k, ivb, ct_tag = _to_bytes(key), _to_bytes(iv), _to_bytes(ciphertext_with_tag)
    if len(k) != KEY_SIZE or len(ivb) != BLOCK_SIZE:
        raise ValueError("Key and IV must be 32 bytes")
    if len(ct_tag) < BLOCK_SIZE + TAG_SIZE:
        raise BastionXError("BastionX authentication/decryption failed")
    ct, tag = ct_tag[:-TAG_SIZE], ct_tag[-TAG_SIZE:]
    prk = hkdf_extract(ivb, k)
    enc_key = hkdf_expand(prk, _CBCHMAC_ENC_INFO, KEY_SIZE)
    mac_key = hkdf_expand(prk, _CBCHMAC_MAC_INFO, KEY_SIZE)
    expected = hmac(mac_key, ivb + ct + struct.pack("<Q", len(ct)))
    if not constant_time_compare(tag, expected):
        raise BastionXError("BastionX authentication/decryption failed")
    return cbc_decrypt(enc_key, ivb, ct)


def aead_encrypt(key: Union[bytes, str], nonce: Union[bytes, str],
                 plaintext: Union[bytes, str], ad: Union[bytes, str, None] = b"") -> bytes:
    k, n, p = _to_bytes(key), _to_bytes(nonce), _to_bytes(plaintext)
    a = _to_bytes(ad) if ad else b""
    if len(k) != KEY_SIZE or len(n) != NONCE_SIZE:
        raise ValueError("Key must be 32 bytes and nonce must be 24 bytes")
    prk = hkdf_extract(n, k)
    enc_key = hkdf_expand(prk, _AEAD_ENC_INFO, KEY_SIZE)
    mac_key = hkdf_expand(prk, _AEAD_MAC_INFO, KEY_SIZE)
    commit_key = hkdf_expand(prk, _AEAD_COMMIT_INFO, KEY_SIZE)
    ct = ctr_crypt(enc_key, n, p)
    tag = hmac(mac_key, commit_key + n + a + ct + struct.pack("<QQ", len(a), len(ct)))
    return ct + tag


def aead_decrypt(key: Union[bytes, str], nonce: Union[bytes, str],
                 ciphertext_with_tag: Union[bytes, str], ad: Union[bytes, str, None] = b"") -> bytes:
    k, n, ct_tag = _to_bytes(key), _to_bytes(nonce), _to_bytes(ciphertext_with_tag)
    a = _to_bytes(ad) if ad else b""
    if len(k) != KEY_SIZE or len(n) != NONCE_SIZE:
        raise ValueError("Key must be 32 bytes and nonce must be 24 bytes")
    if len(ct_tag) < TAG_SIZE:
        raise BastionXError("BastionX authentication/decryption failed")
    ct, tag = ct_tag[:-TAG_SIZE], ct_tag[-TAG_SIZE:]
    prk = hkdf_extract(n, k)
    enc_key = hkdf_expand(prk, _AEAD_ENC_INFO, KEY_SIZE)
    mac_key = hkdf_expand(prk, _AEAD_MAC_INFO, KEY_SIZE)
    commit_key = hkdf_expand(prk, _AEAD_COMMIT_INFO, KEY_SIZE)
    expected = hmac(mac_key, commit_key + n + a + ct + struct.pack("<QQ", len(a), len(ct)))
    if not constant_time_compare(tag, expected):
        raise BastionXError("BastionX authentication/decryption failed")
    return ctr_crypt(enc_key, n, ct)


def aead_siv_encrypt(key: Union[bytes, str], nonce: Union[bytes, str],
                     plaintext: Union[bytes, str], ad: Union[bytes, str, None] = b"") -> bytes:
    k, n, p = _to_bytes(key), _to_bytes(nonce), _to_bytes(plaintext)
    a = _to_bytes(ad) if ad else b""
    if len(k) != KEY_SIZE or len(n) != NONCE_SIZE:
        raise ValueError("Key must be 32 bytes and nonce must be 24 bytes")
    prk = hkdf_extract(n, k)
    siv_key = hkdf_expand(prk, _SIV_MAC_INFO, KEY_SIZE)
    enc_key = hkdf_expand(prk, _SIV_ENC_INFO, KEY_SIZE)
    commit_key = hkdf_expand(prk, _SIV_COMMIT_INFO, KEY_SIZE)
    tag = hmac(siv_key, commit_key + n + a + p + struct.pack("<QQ", len(a), len(p)))
    ct = ctr_crypt(enc_key, tag[:NONCE_SIZE], p)
    return ct + tag


def aead_siv_decrypt(key: Union[bytes, str], nonce: Union[bytes, str],
                     ciphertext_with_tag: Union[bytes, str], ad: Union[bytes, str, None] = b"") -> bytes:
    k, n, ct_tag = _to_bytes(key), _to_bytes(nonce), _to_bytes(ciphertext_with_tag)
    a = _to_bytes(ad) if ad else b""
    if len(k) != KEY_SIZE or len(n) != NONCE_SIZE:
        raise ValueError("Key must be 32 bytes and nonce must be 24 bytes")
    if len(ct_tag) < TAG_SIZE:
        raise BastionXError("BastionX authentication/decryption failed")
    ct, tag = ct_tag[:-TAG_SIZE], ct_tag[-TAG_SIZE:]
    prk = hkdf_extract(n, k)
    siv_key = hkdf_expand(prk, _SIV_MAC_INFO, KEY_SIZE)
    enc_key = hkdf_expand(prk, _SIV_ENC_INFO, KEY_SIZE)
    commit_key = hkdf_expand(prk, _SIV_COMMIT_INFO, KEY_SIZE)
    pt = bytearray(ctr_crypt(enc_key, tag[:NONCE_SIZE], ct))
    expected = hmac(siv_key, commit_key + n + a + bytes(pt) + struct.pack("<QQ", len(a), len(pt)))
    if not constant_time_compare(tag, expected):
        _wipe(pt)
        raise BastionXError("BastionX authentication/decryption failed")
    res = bytes(pt)
    _wipe(pt)
    return res
