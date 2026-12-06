import json
import os
import bastionx as bx

VEC_PATH = os.path.join(os.path.dirname(__file__), "..", "vectors", "test_vectors.json")
with open(VEC_PATH, "r", encoding="utf-8") as f:
    v = json.load(f)

hx = bytes.fromhex

# 1. Block
assert bx.block_encrypt(hx(v["block"]["key"]), hx(v["block"]["plaintext"])).hex() == v["block"]["ciphertext"]
assert bx.block_decrypt(hx(v["block"]["key"]), hx(v["block"]["ciphertext"])).hex() == v["block"]["plaintext"]

# 2. CTR
assert bx.ctr_crypt(hx(v["ctr"]["key"]), hx(v["ctr"]["nonce"]), hx(v["ctr"]["plaintext"])).hex() == v["ctr"]["ciphertext"]
assert bx.ctr_crypt(hx(v["ctr"]["key"]), hx(v["ctr"]["nonce"]), hx(v["ctr"]["ciphertext"])).hex() == v["ctr"]["plaintext"]

# 3. CBC
assert bx.cbc_encrypt(hx(v["cbc"]["key"]), hx(v["cbc"]["iv"]), hx(v["cbc"]["plaintext"])).hex() == v["cbc"]["ciphertext"]
assert bx.cbc_decrypt(hx(v["cbc"]["key"]), hx(v["cbc"]["iv"]), hx(v["cbc"]["ciphertext"])).hex() == v["cbc"]["plaintext"]

# 4. CBC-HMAC
assert bx.cbc_hmac_encrypt(hx(v["cbc_hmac"]["key"]), hx(v["cbc_hmac"]["iv"]), hx(v["cbc_hmac"]["plaintext"])).hex() == v["cbc_hmac"]["ciphertext_with_tag"]
assert bx.cbc_hmac_decrypt(hx(v["cbc_hmac"]["key"]), hx(v["cbc_hmac"]["iv"]), hx(v["cbc_hmac"]["ciphertext_with_tag"])).hex() == v["cbc_hmac"]["plaintext"]

# 5. XTS
assert bx.xts_encrypt(hx(v["xts_exact"]["key1"]), hx(v["xts_exact"]["key2"]), v["xts_exact"]["sector"], hx(v["xts_exact"]["plaintext"])).hex() == v["xts_exact"]["ciphertext"]
assert bx.xts_decrypt(hx(v["xts_exact"]["key1"]), hx(v["xts_exact"]["key2"]), v["xts_exact"]["sector"], hx(v["xts_exact"]["ciphertext"])).hex() == v["xts_exact"]["plaintext"]
assert bx.xts_encrypt(hx(v["xts_cts"]["key1"]), hx(v["xts_cts"]["key2"]), v["xts_cts"]["sector"], hx(v["xts_cts"]["plaintext"])).hex() == v["xts_cts"]["ciphertext"]
assert bx.xts_decrypt(hx(v["xts_cts"]["key1"]), hx(v["xts_cts"]["key2"]), v["xts_cts"]["sector"], hx(v["xts_cts"]["ciphertext"])).hex() == v["xts_cts"]["plaintext"]

# 6. Hash / XOF / HMAC
assert bx.hash_bytes(b"").hex() == v["hash"]["empty"]
assert bx.hash_bytes("Hello, BastionX v2.0!").hex() == v["hash"]["hello"]
assert bx.hash_bytes(hx(v["hash"]["long100_input"])).hex() == v["hash"]["long100"]
assert bx.xof(v["xof"]["input_utf8"], v["xof"]["length"]).hex() == v["xof"]["output"]
assert bx.hmac(hx(v["hmac"]["key"]), v["hmac"]["message_utf8"]).hex() == v["hmac"]["output"]
assert bx.hmac(hx(v["hmac"]["long_key"]), v["hmac"]["long_message_utf8"]).hex() == v["hmac"]["long_output"]

# 7. HKDF / PBKDF2 / DeriveKey
assert bx.hkdf(hx(v["hkdf"]["ikm"]), hx(v["hkdf"]["salt"]), v["hkdf"]["info_utf8"], v["hkdf"]["length"]).hex() == v["hkdf"]["output"]
assert bx.pbkdf2(v["pbkdf2"]["password_utf8"], v["pbkdf2"]["salt_utf8"], v["pbkdf2"]["iterations"], v["pbkdf2"]["length"]).hex() == v["pbkdf2"]["output"]
assert bx.derive_key(v["derive_key"]["context_utf8"], hx(v["derive_key"]["key_material"]), v["derive_key"]["length"]).hex() == v["derive_key"]["output"]

# 8. AEAD & AEAD-SIV
assert bx.aead_encrypt(hx(v["aead"]["key"]), hx(v["aead"]["nonce"]), hx(v["aead"]["plaintext"]), v["aead"]["ad_utf8"]).hex() == v["aead"]["ciphertext_with_tag"]
assert bx.aead_decrypt(hx(v["aead"]["key"]), hx(v["aead"]["nonce"]), hx(v["aead"]["ciphertext_with_tag"]), v["aead"]["ad_utf8"]).hex() == v["aead"]["plaintext"]
assert bx.aead_siv_encrypt(hx(v["aead_siv"]["key"]), hx(v["aead_siv"]["nonce"]), hx(v["aead_siv"]["plaintext"]), v["aead_siv"]["ad_utf8"]).hex() == v["aead_siv"]["ciphertext_with_tag"]
assert bx.aead_siv_decrypt(hx(v["aead_siv"]["key"]), hx(v["aead_siv"]["nonce"]), hx(v["aead_siv"]["ciphertext_with_tag"]), v["aead_siv"]["ad_utf8"]).hex() == v["aead_siv"]["plaintext"]

# Negative tests
try:
    bad = bytearray(hx(v["aead"]["ciphertext_with_tag"]))
    bad[-1] ^= 1
    bx.aead_decrypt(hx(v["aead"]["key"]), hx(v["aead"]["nonce"]), bytes(bad), v["aead"]["ad_utf8"])
    raise AssertionError("AEAD tamper should fail")
except bx.BastionXError:
    pass

try:
    bad = bytearray(hx(v["aead_siv"]["ciphertext_with_tag"]))
    bad[0] ^= 1
    bx.aead_siv_decrypt(hx(v["aead_siv"]["key"]), hx(v["aead_siv"]["nonce"]), bytes(bad), v["aead_siv"]["ad_utf8"])
    raise AssertionError("AEAD-SIV tamper should fail")
except bx.BastionXError:
    pass

print("[Python] All BastionX v2.0 cross-platform test vectors PASSED!")
