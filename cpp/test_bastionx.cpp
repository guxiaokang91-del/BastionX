#include "BastionX.h"

#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

static std::vector<uint8_t> hexToBytes(const std::string& hex) {
    assert(hex.size() % 2 == 0);
    std::vector<uint8_t> out(hex.size() / 2);
    for (size_t i = 0; i < out.size(); ++i) {
        out[i] = static_cast<uint8_t>(std::stoul(hex.substr(i * 2, 2), nullptr, 16));
    }
    return out;
}

static std::string bytesToHex(const uint8_t* data, size_t len) {
    static const char* kHex = "0123456789abcdef";
    std::string s;
    s.reserve(len * 2);
    for (size_t i = 0; i < len; ++i) {
        s.push_back(kHex[(data[i] >> 4) & 0xF]);
        s.push_back(kHex[data[i] & 0xF]);
    }
    return s;
}

// Minimal JSON string field extractor scoped to a top-level section
static std::string getJsonString(const std::string& json, const std::string& section, const std::string& key) {
    std::string secPat = "\"" + section + "\"";
    size_t secPos = json.find(secPat);
    assert(secPos != std::string::npos);
    std::string keyPat = "\"" + key + "\"";
    size_t keyPos = json.find(keyPat, secPos);
    assert(keyPos != std::string::npos);
    size_t colon = json.find(':', keyPos + keyPat.size());
    size_t q1 = json.find('"', colon + 1);
    size_t q2 = json.find('"', q1 + 1);
    return json.substr(q1 + 1, q2 - q1 - 1);
}

static uint64_t getJsonUint(const std::string& json, const std::string& section, const std::string& key) {
    std::string secPat = "\"" + section + "\"";
    size_t secPos = json.find(secPat);
    assert(secPos != std::string::npos);
    std::string keyPat = "\"" + key + "\"";
    size_t keyPos = json.find(keyPat, secPos);
    assert(keyPos != std::string::npos);
    size_t colon = json.find(':', keyPos + keyPat.size());
    return std::stoull(json.substr(colon + 1));
}

int main(int argc, char** argv) {
    std::string vecPath = (argc > 1) ? argv[1] : "../vectors/test_vectors.json";
    std::ifstream ifs(vecPath);
    if (!ifs) {
        std::cerr << "Failed to open test vectors: " << vecPath << "\n";
        return 1;
    }
    std::stringstream ss;
    ss << ifs.rdbuf();
    std::string json = ss.str();

    // 1. Block Cipher
    {
        auto key = hexToBytes(getJsonString(json, "block", "key"));
        auto pt = hexToBytes(getJsonString(json, "block", "plaintext"));
        auto expected = getJsonString(json, "block", "ciphertext");
        uint8_t ct[32], dec[32];
        assert(BastionX_BlockEncrypt(key.data(), key.size(), pt.data(), pt.size(), ct, sizeof(ct)) == BastionX::OK);
        assert(bytesToHex(ct, 32) == expected);
        assert(BastionX_BlockDecrypt(key.data(), key.size(), ct, 32, dec, sizeof(dec)) == BastionX::OK);
        assert(bytesToHex(dec, 32) == bytesToHex(pt.data(), pt.size()));
    }

    // 2. CTR
    {
        auto key = hexToBytes(getJsonString(json, "ctr", "key"));
        auto nonce = hexToBytes(getJsonString(json, "ctr", "nonce"));
        auto pt = hexToBytes(getJsonString(json, "ctr", "plaintext"));
        auto expected = getJsonString(json, "ctr", "ciphertext");
        std::vector<uint8_t> ct(pt.size()), dec(pt.size());
        assert(BastionX_CTRCrypt(key.data(), key.size(), nonce.data(), nonce.size(), pt.data(), pt.size(), ct.data(), ct.size()) == BastionX::OK);
        assert(bytesToHex(ct.data(), ct.size()) == expected);
        assert(BastionX_CTRCrypt(key.data(), key.size(), nonce.data(), nonce.size(), ct.data(), ct.size(), dec.data(), dec.size()) == BastionX::OK);
        assert(dec == pt);
    }

    // 3. CBC + Tamper Zeroing Check
    {
        auto key = hexToBytes(getJsonString(json, "cbc", "key"));
        auto iv = hexToBytes(getJsonString(json, "cbc", "iv"));
        auto pt = hexToBytes(getJsonString(json, "cbc", "plaintext"));
        auto expected = getJsonString(json, "cbc", "ciphertext");
        std::vector<uint8_t> ct(pt.size() + 32), dec(pt.size() + 32, 0xAA);
        size_t ctLen = 0, decLen = 0;
        assert(BastionX_CBCEncrypt(key.data(), key.size(), iv.data(), iv.size(), pt.data(), pt.size(), ct.data(), ct.size(), &ctLen) == BastionX::OK);
        assert(bytesToHex(ct.data(), ctLen) == expected);
        assert(BastionX_CBCDecrypt(key.data(), key.size(), iv.data(), iv.size(), ct.data(), ctLen, dec.data(), dec.size(), &decLen) == BastionX::OK);
        assert(decLen == pt.size() && std::memcmp(dec.data(), pt.data(), pt.size()) == 0);

        // Tamper test -> must fail AND wipe output buffer
        ct[ctLen - 1] ^= 0x01;
        std::fill(dec.begin(), dec.end(), static_cast<uint8_t>(0xAA));
        assert(BastionX_CBCDecrypt(key.data(), key.size(), iv.data(), iv.size(), ct.data(), ctLen, dec.data(), dec.size(), &decLen) == BastionX::ERR_AUTH_FAILED);
        assert(decLen == 0);
        for (uint8_t b : dec) assert(b == 0);
    }

    // 4. CBC-HMAC
    {
        auto key = hexToBytes(getJsonString(json, "cbc_hmac", "key"));
        auto iv = hexToBytes(getJsonString(json, "cbc_hmac", "iv"));
        auto pt = hexToBytes(getJsonString(json, "cbc_hmac", "plaintext"));
        auto expected = getJsonString(json, "cbc_hmac", "ciphertext_with_tag");
        std::vector<uint8_t> out(pt.size() + 64), dec(pt.size() + 64);
        size_t outLen = 0, decLen = 0;
        assert(BastionX_CBCHMACEncrypt(key.data(), key.size(), iv.data(), iv.size(), pt.data(), pt.size(), out.data(), out.size(), &outLen) == BastionX::OK);
        assert(bytesToHex(out.data(), outLen) == expected);
        assert(BastionX_CBCHMACDecrypt(key.data(), key.size(), iv.data(), iv.size(), out.data(), outLen, dec.data(), dec.size(), &decLen) == BastionX::OK);
        assert(decLen == pt.size() && std::memcmp(dec.data(), pt.data(), pt.size()) == 0);
    }

    // 5. XTS (exact + CTS + reject key1==key2)
    {
        auto k1 = hexToBytes(getJsonString(json, "xts_exact", "key1"));
        auto k2 = hexToBytes(getJsonString(json, "xts_exact", "key2"));
        uint64_t sec = getJsonUint(json, "xts_exact", "sector");
        auto pt = hexToBytes(getJsonString(json, "xts_exact", "plaintext"));
        auto expected = getJsonString(json, "xts_exact", "ciphertext");
        std::vector<uint8_t> ct(pt.size()), dec(pt.size());
        assert(BastionX_XTSEncrypt(k1.data(), k1.size(), k2.data(), k2.size(), sec, pt.data(), pt.size(), ct.data(), ct.size()) == BastionX::OK);
        assert(bytesToHex(ct.data(), ct.size()) == expected);
        assert(BastionX_XTSDecrypt(k1.data(), k1.size(), k2.data(), k2.size(), sec, ct.data(), ct.size(), dec.data(), dec.size()) == BastionX::OK);
        assert(dec == pt);
        assert(BastionX_XTSEncrypt(k1.data(), k1.size(), k1.data(), k1.size(), sec, pt.data(), pt.size(), ct.data(), ct.size()) == BastionX::ERR_INVALID_ARG);
    }
    {
        auto k1 = hexToBytes(getJsonString(json, "xts_cts", "key1"));
        auto k2 = hexToBytes(getJsonString(json, "xts_cts", "key2"));
        uint64_t sec = getJsonUint(json, "xts_cts", "sector");
        auto pt = hexToBytes(getJsonString(json, "xts_cts", "plaintext"));
        auto expected = getJsonString(json, "xts_cts", "ciphertext");
        std::vector<uint8_t> ct(pt.size()), dec(pt.size());
        assert(BastionX_XTSEncrypt(k1.data(), k1.size(), k2.data(), k2.size(), sec, pt.data(), pt.size(), ct.data(), ct.size()) == BastionX::OK);
        assert(bytesToHex(ct.data(), ct.size()) == expected);
        assert(BastionX_XTSDecrypt(k1.data(), k1.size(), k2.data(), k2.size(), sec, ct.data(), ct.size(), dec.data(), dec.size()) == BastionX::OK);
        assert(dec == pt);
    }

    // 6. Hash / XOF / HMAC
    {
        uint8_t h[32];
        assert(BastionX_Hash(nullptr, 0, h) == BastionX::OK);
        assert(bytesToHex(h, 32) == getJsonString(json, "hash", "empty"));
        std::string hello = "Hello, BastionX v2.0!";
        assert(BastionX_Hash(reinterpret_cast<const uint8_t*>(hello.data()), hello.size(), h) == BastionX::OK);
        assert(bytesToHex(h, 32) == getJsonString(json, "hash", "hello"));
        auto longIn = hexToBytes(getJsonString(json, "hash", "long100_input"));
        assert(BastionX_Hash(longIn.data(), longIn.size(), h) == BastionX::OK);
        assert(bytesToHex(h, 32) == getJsonString(json, "hash", "long100"));

        std::vector<uint8_t> xofOut(64);
        assert(BastionX_XOF(reinterpret_cast<const uint8_t*>(hello.data()), hello.size(), xofOut.data(), xofOut.size()) == BastionX::OK);
        assert(bytesToHex(xofOut.data(), xofOut.size()) == getJsonString(json, "xof", "output"));

        auto hKey = hexToBytes(getJsonString(json, "hmac", "key"));
        assert(BastionX_HMAC(hKey.data(), hKey.size(), reinterpret_cast<const uint8_t*>(hello.data()), hello.size(), h) == BastionX::OK);
        assert(bytesToHex(h, 32) == getJsonString(json, "hmac", "output"));

        auto longKey = hexToBytes(getJsonString(json, "hmac", "long_key"));
        std::string longMsg = getJsonString(json, "hmac", "long_message_utf8");
        assert(BastionX_HMAC(longKey.data(), longKey.size(), reinterpret_cast<const uint8_t*>(longMsg.data()), longMsg.size(), h) == BastionX::OK);
        assert(bytesToHex(h, 32) == getJsonString(json, "hmac", "long_output"));
    }

    // 7. HKDF / PBKDF2 / DeriveKey
    {
        auto ikm = hexToBytes(getJsonString(json, "hkdf", "ikm"));
        auto salt = hexToBytes(getJsonString(json, "hkdf", "salt"));
        std::string info = getJsonString(json, "hkdf", "info_utf8");
        std::vector<uint8_t> out(48);
        assert(BastionX_HKDF(ikm.data(), ikm.size(), salt.data(), salt.size(), reinterpret_cast<const uint8_t*>(info.data()), info.size(), out.data(), out.size()) == BastionX::OK);
        assert(bytesToHex(out.data(), out.size()) == getJsonString(json, "hkdf", "output"));

        std::string pw = getJsonString(json, "pbkdf2", "password_utf8");
        std::string ps = getJsonString(json, "pbkdf2", "salt_utf8");
        uint32_t iters = static_cast<uint32_t>(getJsonUint(json, "pbkdf2", "iterations"));
        std::vector<uint8_t> dk(32);
        assert(BastionX_PBKDF2(reinterpret_cast<const uint8_t*>(pw.data()), pw.size(), reinterpret_cast<const uint8_t*>(ps.data()), ps.size(), iters, dk.data(), dk.size()) == BastionX::OK);
        assert(bytesToHex(dk.data(), dk.size()) == getJsonString(json, "pbkdf2", "output"));

        std::string ctx = getJsonString(json, "derive_key", "context_utf8");
        auto km = hexToBytes(getJsonString(json, "derive_key", "key_material"));
        std::vector<uint8_t> dko(48);
        assert(BastionX_DeriveKey(reinterpret_cast<const uint8_t*>(ctx.data()), ctx.size(), km.data(), km.size(), dko.data(), dko.size()) == BastionX::OK);
        assert(bytesToHex(dko.data(), dko.size()) == getJsonString(json, "derive_key", "output"));
    }

    // 8. AEAD & AEAD-SIV + Buffer Bounds + Tamper Zeroing
    {
        auto key = hexToBytes(getJsonString(json, "aead", "key"));
        auto nonce = hexToBytes(getJsonString(json, "aead", "nonce"));
        std::string ad = getJsonString(json, "aead", "ad_utf8");
        auto pt = hexToBytes(getJsonString(json, "aead", "plaintext"));
        auto expected = getJsonString(json, "aead", "ciphertext_with_tag");

        std::vector<uint8_t> out(pt.size() + 32), dec(pt.size(), 0xBB);
        size_t outLen = 0, decLen = 0;
        // Buffer too small check (V-5)
        assert(BastionX_AEADSeal(key.data(), key.size(), nonce.data(), nonce.size(), reinterpret_cast<const uint8_t*>(ad.data()), ad.size(), pt.data(), pt.size(), out.data(), pt.size() + 10, &outLen) == BastionX::ERR_BUFFER_TOO_SMALL);
        assert(BastionX_AEADSeal(key.data(), key.size(), nonce.data(), nonce.size(), reinterpret_cast<const uint8_t*>(ad.data()), ad.size(), pt.data(), pt.size(), out.data(), out.size(), &outLen) == BastionX::OK);
        assert(bytesToHex(out.data(), outLen) == expected);
        assert(BastionX_AEADOpen(key.data(), key.size(), nonce.data(), nonce.size(), reinterpret_cast<const uint8_t*>(ad.data()), ad.size(), out.data(), outLen, dec.data(), dec.size(), &decLen) == BastionX::OK);
        assert(decLen == pt.size() && dec == pt);

        // Tamper -> ERR_AUTH_FAILED + output zeroed (V-7)
        out[outLen - 1] ^= 0x01;
        std::fill(dec.begin(), dec.end(), static_cast<uint8_t>(0xBB));
        assert(BastionX_AEADOpen(key.data(), key.size(), nonce.data(), nonce.size(), reinterpret_cast<const uint8_t*>(ad.data()), ad.size(), out.data(), outLen, dec.data(), dec.size(), &decLen) == BastionX::ERR_AUTH_FAILED);
        assert(decLen == 0);
        for (uint8_t b : dec) assert(b == 0);
    }
    {
        auto key = hexToBytes(getJsonString(json, "aead_siv", "key"));
        auto nonce = hexToBytes(getJsonString(json, "aead_siv", "nonce"));
        std::string ad = getJsonString(json, "aead_siv", "ad_utf8");
        auto pt = hexToBytes(getJsonString(json, "aead_siv", "plaintext"));
        auto expected = getJsonString(json, "aead_siv", "ciphertext_with_tag");

        std::vector<uint8_t> out(pt.size() + 32), dec(pt.size(), 0xCC);
        size_t outLen = 0, decLen = 0;
        assert(BastionX_AEADSIVSeal(key.data(), key.size(), nonce.data(), nonce.size(), reinterpret_cast<const uint8_t*>(ad.data()), ad.size(), pt.data(), pt.size(), out.data(), out.size(), &outLen) == BastionX::OK);
        assert(bytesToHex(out.data(), outLen) == expected);
        assert(BastionX_AEADSIVOpen(key.data(), key.size(), nonce.data(), nonce.size(), reinterpret_cast<const uint8_t*>(ad.data()), ad.size(), out.data(), outLen, dec.data(), dec.size(), &decLen) == BastionX::OK);
        assert(decLen == pt.size() && dec == pt);

        out[0] ^= 0x01;
        std::fill(dec.begin(), dec.end(), static_cast<uint8_t>(0xCC));
        assert(BastionX_AEADSIVOpen(key.data(), key.size(), nonce.data(), nonce.size(), reinterpret_cast<const uint8_t*>(ad.data()), ad.size(), out.data(), outLen, dec.data(), dec.size(), &decLen) == BastionX::ERR_AUTH_FAILED);
        assert(decLen == 0);
        for (uint8_t b : dec) assert(b == 0);
    }

    std::cout << "[C++] All BastionX v2.0 cross-platform test vectors PASSED!\n";
    return 0;
}
