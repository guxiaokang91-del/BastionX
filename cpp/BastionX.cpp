#include "BastionX.h"

#include <algorithm>
#include <array>
#include <cstring>
#include <vector>

#if defined(_WIN32) || defined(_WIN64)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

namespace {

using namespace BastionX;

constexpr size_t ROUND_KEY_WORDS = (ROUNDS + 2) * 8;

constexpr uint32_t GM_R1 = 13, GM_R2 = 19, GM_R3 = 23, GM_R4 = 29;
constexpr uint32_t GM_R5 = 7,  GM_R6 = 11, GM_R7 = 5,  GM_R8 = 15, GM_R9 = 17;
constexpr uint32_t HM_R1 = 9,  HM_R2 = 17, HM_R3 = 21, HM_R4 = 27;
constexpr uint32_t HM_R5 = 3,  HM_R6 = 11, HM_R7 = 7,  HM_R8 = 13, HM_R9 = 25;

constexpr uint32_t ARX_INIT_STATE[8] = {
    0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
    0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u,
};

constexpr uint32_t RC[ROUNDS][8] = {
    {0x243F6A88u, 0x85A308D3u, 0x13198A2Eu, 0x03707344u, 0xA4093822u, 0x299F31D0u, 0x082EFA98u, 0xEC4E6C89u},
    {0x452821E6u, 0x38D01377u, 0xBE5466CFu, 0x34E90C6Cu, 0xC0AC29B7u, 0xC97C50DDu, 0x3F84D5B5u, 0xB5470917u},
    {0x9216D5D9u, 0x8979FB1Bu, 0xD1310BA6u, 0x98DFB5ACu, 0x2FFD72DBu, 0xD01ADFB7u, 0xB8E1AFEDu, 0x6A267E96u},
    {0xBA7C9045u, 0xF12C7F99u, 0x24A19947u, 0xB3916CF7u, 0x0801F2E2u, 0x858EFC16u, 0x636920D8u, 0x71574E69u},
    {0xA458FEA3u, 0xF4933D7Eu, 0x0D95748Fu, 0x728EB658u, 0x718BCD58u, 0x82154AEEu, 0x7B54A41Du, 0xC25A59B5u},
    {0x9C30D539u, 0x2AF26013u, 0xC5D1B023u, 0x286085F0u, 0xCA417918u, 0xB8DB38EFu, 0x8E79DCB0u, 0x603A180Eu},
    {0x6C9E0E8Bu, 0xB01E8A3Eu, 0xD71577C1u, 0xBD314B27u, 0x78AF2FDAu, 0x55605C60u, 0xE65525F3u, 0xAA55AB94u},
    {0x57489862u, 0x63E81440u, 0x55CA396Au, 0x2AAB10B6u, 0xB4CC5C34u, 0x1141E8CEu, 0xA15486AFu, 0x7C72E993u},
    {0xB3EE1411u, 0x636FBC2Au, 0x2BA9C55Du, 0x741831F6u, 0xCE5C3E16u, 0x9B87931Eu, 0xAFD6BA33u, 0x6C24CF5Cu},
    {0x7A325381u, 0x28958677u, 0x3B8F4898u, 0x6B4BB9AFu, 0xC4BFE81Bu, 0x66282193u, 0x61D809CCu, 0xFB21A991u},
    {0x487CAC60u, 0x5DEC8032u, 0xEF845D5Du, 0xE98575B1u, 0xDC262302u, 0xEB651B88u, 0x23893E81u, 0xD396ACC5u},
    {0x0F6D6FF3u, 0x83F44239u, 0x2E0B4482u, 0xA4842004u, 0x69C8F04Au, 0x9E1F9B5Eu, 0x21C66842u, 0xF6E96C9Au},
    {0x670C9C61u, 0xABD388F0u, 0x6A51A0D2u, 0xD8542F68u, 0x960FA728u, 0xAB5133A3u, 0x6EEF0B6Cu, 0x137A3BE4u},
    {0xBA3BF050u, 0x7EFB2A98u, 0xA1F1651Du, 0x39AF0176u, 0x66CA593Eu, 0x82430E88u, 0x8CEE8619u, 0x456F9FB4u},
    {0x7D84A5C3u, 0x3B8B5EBEu, 0xE06F75D8u, 0x85C12073u, 0x401A449Fu, 0x56C16AA6u, 0x4ED3AA62u, 0x363F7706u},
    {0x1BFEDF72u, 0x429B023Du, 0x37D0D724u, 0xD00A1248u, 0xDB0FEAD3u, 0x49F1C09Bu, 0x075372C9u, 0x80991B7Bu},
    {0x25D479D8u, 0xF6E8DEF7u, 0xE3FE501Au, 0xB6794C3Bu, 0x976CE0BDu, 0x04C006BAu, 0xC1A94FB6u, 0x409F60C4u},
    {0x5E5C9EC2u, 0x196A2463u, 0x68FB6FAFu, 0x3E6C53B5u, 0x1339B2EBu, 0x3B52EC6Fu, 0x6DFC511Fu, 0x9B30952Cu},
    {0xCC814544u, 0xAF5EBD09u, 0xBEE3D004u, 0xDE334AFDu, 0x660F2807u, 0x192E4BB3u, 0xC0CBA857u, 0x45C8740Fu},
    {0xD20B5F39u, 0xB9D3FBDBu, 0x5579C0BDu, 0x1A60320Au, 0xD6A100C6u, 0x402C7279u, 0x679F25FEu, 0xFB1FA3CCu},
    {0x8EA5E9F8u, 0xDB3222F8u, 0x3C7516DFu, 0xFD616B15u, 0x2F501EC8u, 0xAD0552ABu, 0x323DB5FAu, 0xFD238760u},
    {0x53317B48u, 0x3E00DF82u, 0x9E5C57BBu, 0xCA6F8CA0u, 0x1A87562Eu, 0xDF1769DBu, 0xD542A8F6u, 0x287EFFC3u},
    {0xAC6732C6u, 0x8C4F5573u, 0x695B27B0u, 0xBBCA58C8u, 0xE1FFA35Du, 0xB8F011A0u, 0x10FA3D98u, 0xFD2183B8u},
    {0x4AFCB56Cu, 0x2DD1D35Bu, 0x9A53E479u, 0xB6F84565u, 0xD28E49BCu, 0x4BFB9790u, 0xE1DDF2DAu, 0xA4CB7E33u},
};

constexpr uint32_t FINAL_CONST[8] = {
    0x62FB1341u, 0xCEE4C6E8u, 0xEF20CADAu, 0x36774C01u,
    0xD07E9EFEu, 0x2BF11FB4u, 0x95DBDA4Du, 0xAE909198u,
};

inline uint32_t rotr32(uint32_t x, uint32_t r) { return (x >> r) | (x << (32u - r)); }
inline uint32_t rotl32(uint32_t x, uint32_t r) { return (x << r) | (x >> (32u - r)); }

inline uint32_t readU32LE(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

inline void writeU32LE(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[2] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    p[3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
}

inline void writeU64LE(uint8_t* p, uint64_t v) {
    writeU32LE(p, static_cast<uint32_t>(v & 0xFFFFFFFFull));
    writeU32LE(p + 4, static_cast<uint32_t>((v >> 32) & 0xFFFFFFFFull));
}

inline uint8_t gf8Mul(uint8_t a, uint8_t b, uint8_t poly) {
    uint8_t res = 0;
    for (int i = 0; i < 8; ++i) {
        uint8_t mask = static_cast<uint8_t>(0u - (b & 1u));
        res ^= (a & mask);
        uint8_t carry = static_cast<uint8_t>(0u - ((a >> 7) & 1u));
        a = static_cast<uint8_t>((a << 1) ^ (poly & carry));
        b >>= 1;
    }
    return res;
}

inline uint8_t gf8Inv(uint8_t a, uint8_t poly) {
    if (a == 0) return 0;
    uint8_t res = 1;
    uint8_t base = a;
    for (int exp = 254; exp > 0; exp >>= 1) {
        if (exp & 1) res = gf8Mul(res, base, poly);
        base = gf8Mul(base, base, poly);
    }
    return res;
}

inline uint8_t parity8(uint8_t v) {
    v ^= v >> 4;
    v ^= v >> 2;
    v ^= v >> 1;
    return v & 1u;
}

struct SBoxTables {
    uint8_t s0[256], s1[256], s2[256], s3[256];
    SBoxTables() {
        const uint8_t r0[8] = {0xBA, 0xDC, 0x6E, 0x37, 0x9B, 0xCD, 0x67, 0xB1};
        const uint8_t r1[8] = {0xF1, 0xE3, 0xC7, 0x8F, 0x1F, 0x3E, 0x7C, 0xF8};
        const uint8_t r2[8] = {0xD5, 0xAB, 0x57, 0xAE, 0x5D, 0xBA, 0x75, 0xEA};
        const uint8_t r3[8] = {0xE5, 0xCB, 0x97, 0x2F, 0x5E, 0xBC, 0x79, 0xF2};
        auto build = [](uint8_t* dst, uint8_t poly, const uint8_t rows[8], uint8_t c) {
            for (int x = 0; x < 256; ++x) {
                uint8_t inv = gf8Inv(static_cast<uint8_t>(x), poly);
                uint8_t out = 0;
                for (int bit = 0; bit < 8; ++bit) {
                    out |= static_cast<uint8_t>(parity8(inv & rows[bit]) << bit);
                }
                dst[x] = static_cast<uint8_t>(out ^ c);
            }
        };
        build(s0, 0x2D, r0, 0xAD);
        build(s1, 0x1B, r1, 0x63);
        build(s2, 0x1D, r2, 0x9B);
        build(s3, 0x2B, r3, 0x53);
    }
};

const SBoxTables& getSBoxes() {
    static const SBoxTables tables;
    return tables;
}

inline uint32_t sboxWordApply32(uint32_t x) {
    const auto& sb = getSBoxes();
    return static_cast<uint32_t>(sb.s0[x & 0xFFu]) |
           (static_cast<uint32_t>(sb.s1[(x >> 8) & 0xFFu]) << 8) |
           (static_cast<uint32_t>(sb.s2[(x >> 16) & 0xFFu]) << 16) |
           (static_cast<uint32_t>(sb.s3[(x >> 24) & 0xFFu]) << 24);
}

inline void mixChannel(uint32_t s[8], int i0, int i2, int i4, int i6,
                       uint32_t r1, uint32_t r2, uint32_t r3, uint32_t r4,
                       uint32_t r5, uint32_t r6, uint32_t r7, uint32_t r8, uint32_t r9) {
    uint32_t a = s[i0], b = s[i2], c = s[i4], d = s[i6];
    a += rotr32(b, r5);
    d = rotr32(d ^ a, r1);
    c += rotr32(d, r6);
    b = rotr32(b ^ c, r2);
    a ^= rotr32(c, r9);
    a += rotr32(b, r7);
    d = rotr32(d ^ a, r3);
    c += rotr32(d, r8);
    b = rotr32(b ^ c, r4);
    s[i0] = a; s[i2] = b; s[i4] = c; s[i6] = d;
}

inline void invMixChannel(uint32_t s[8], int i0, int i2, int i4, int i6,
                          uint32_t r1, uint32_t r2, uint32_t r3, uint32_t r4,
                          uint32_t r5, uint32_t r6, uint32_t r7, uint32_t r8, uint32_t r9) {
    uint32_t a = s[i0], b = s[i2], c = s[i4], d = s[i6];
    b = rotl32(b, r4) ^ c;
    c -= rotr32(d, r8);
    d = rotl32(d, r3) ^ a;
    a -= rotr32(b, r7);
    a ^= rotr32(c, r9);
    b = rotl32(b, r2) ^ c;
    c -= rotr32(d, r6);
    d = rotl32(d, r1) ^ a;
    a -= rotr32(b, r5);
    s[i0] = a; s[i2] = b; s[i4] = c; s[i6] = d;
}

inline void gMix(uint32_t s[8]) {
    mixChannel(s, 0, 2, 4, 6, GM_R1, GM_R2, GM_R3, GM_R4, GM_R5, GM_R6, GM_R7, GM_R8, GM_R9);
    mixChannel(s, 1, 3, 5, 7, GM_R1, GM_R2, GM_R3, GM_R4, GM_R5, GM_R6, GM_R7, GM_R8, GM_R9);
}

inline void invGMix(uint32_t s[8]) {
    invMixChannel(s, 0, 2, 4, 6, GM_R1, GM_R2, GM_R3, GM_R4, GM_R5, GM_R6, GM_R7, GM_R8, GM_R9);
    invMixChannel(s, 1, 3, 5, 7, GM_R1, GM_R2, GM_R3, GM_R4, GM_R5, GM_R6, GM_R7, GM_R8, GM_R9);
}

inline void hMix(uint32_t s[8]) {
    mixChannel(s, 0, 2, 4, 6, HM_R1, HM_R2, HM_R3, HM_R4, HM_R5, HM_R6, HM_R7, HM_R8, HM_R9);
    mixChannel(s, 1, 3, 5, 7, HM_R1, HM_R2, HM_R3, HM_R4, HM_R5, HM_R6, HM_R7, HM_R8, HM_R9);
}

inline void invHMix(uint32_t s[8]) {
    invMixChannel(s, 0, 2, 4, 6, HM_R1, HM_R2, HM_R3, HM_R4, HM_R5, HM_R6, HM_R7, HM_R8, HM_R9);
    invMixChannel(s, 1, 3, 5, 7, HM_R1, HM_R2, HM_R3, HM_R4, HM_R5, HM_R6, HM_R7, HM_R8, HM_R9);
}

inline void crossMix(uint32_t s[8]) {
    s[0] ^= rotr32(s[1], 7);
    s[2] ^= rotr32(s[3], 11);
    s[4] ^= rotr32(s[5], 19);
    s[6] ^= rotr32(s[7], 23);
    s[1] += rotr32(s[2], 5);
    s[3] += rotr32(s[4], 13);
    s[5] += rotr32(s[6], 17);
    s[7] += rotr32(s[0], 29);
}

inline void invCrossMix(uint32_t s[8]) {
    s[7] -= rotr32(s[0], 29);
    s[5] -= rotr32(s[6], 17);
    s[3] -= rotr32(s[4], 13);
    s[1] -= rotr32(s[2], 5);
    s[6] ^= rotr32(s[7], 23);
    s[4] ^= rotr32(s[5], 19);
    s[2] ^= rotr32(s[3], 11);
    s[0] ^= rotr32(s[1], 7);
}

inline void shiftRows(uint32_t s[8]) {
    uint32_t t = s[0];
    s[0] = s[2]; s[2] = s[7]; s[7] = s[1]; s[1] = s[5];
    s[5] = s[4]; s[4] = s[3]; s[3] = s[6]; s[6] = t;
}

inline void invShiftRows(uint32_t s[8]) {
    uint32_t t = s[0];
    s[0] = s[6]; s[6] = s[3]; s[3] = s[4]; s[4] = s[5];
    s[5] = s[1]; s[1] = s[7]; s[7] = s[2]; s[2] = t;
}

void expandKey(const uint8_t key[KEY_SIZE], uint32_t w[ROUND_KEY_WORDS]) {
    uint32_t ks[8];
    for (int j = 0; j < 8; ++j) {
        ks[j] = readU32LE(key + j * 4);
        w[j] = ks[j];
    }
    for (int step = 1; step <= ROUNDS + 1; ++step) {
        const uint32_t* rcRow = RC[(step - 1) % ROUNDS];
        uint32_t stepMul = static_cast<uint32_t>(step) * 0x9E3779B9u;
        for (int j = 0; j < 8; ++j) ks[j] ^= (rcRow[j] + stepMul);
        for (int j = 0; j < 8; ++j) ks[j] = sboxWordApply32(ks[j]);
        gMix(ks); crossMix(ks); shiftRows(ks);
        hMix(ks); crossMix(ks); shiftRows(ks);
        for (int j = 0; j < 8; ++j) w[step * 8 + j] = ks[j];
    }
    BastionX_SecureZero(ks, sizeof(ks));
}

void encryptBlockRaw(const uint32_t w[ROUND_KEY_WORDS], const uint8_t in[BLOCK_SIZE], uint8_t out[BLOCK_SIZE]) {
    uint32_t s[8];
    for (int i = 0; i < 8; ++i) s[i] = readU32LE(in + i * 4) ^ w[i];
    for (int r = 0; r < ROUNDS; ++r) {
        if ((r & 1) == 0) gMix(s); else hMix(s);
        crossMix(s);
        shiftRows(s);
        int base = 8 + r * 8;
        if ((r & 1) == 0) {
            for (int i = 0; i < 8; ++i) s[i] ^= w[base + i];
        } else {
            for (int i = 0; i < 8; ++i) s[i] += w[base + i];
        }
    }
    int outBase = (ROUNDS + 1) * 8;
    for (int i = 0; i < 8; ++i) writeU32LE(out + i * 4, s[i] ^ w[outBase + i]);
    BastionX_SecureZero(s, sizeof(s));
}

void decryptBlockRaw(const uint32_t w[ROUND_KEY_WORDS], const uint8_t in[BLOCK_SIZE], uint8_t out[BLOCK_SIZE]) {
    uint32_t s[8];
    int outBase = (ROUNDS + 1) * 8;
    for (int i = 0; i < 8; ++i) s[i] = readU32LE(in + i * 4) ^ w[outBase + i];
    for (int r = ROUNDS - 1; r >= 0; --r) {
        int base = 8 + r * 8;
        if ((r & 1) == 0) {
            for (int i = 0; i < 8; ++i) s[i] ^= w[base + i];
        } else {
            for (int i = 0; i < 8; ++i) s[i] -= w[base + i];
        }
        invShiftRows(s);
        invCrossMix(s);
        if ((r & 1) == 0) invGMix(s); else invHMix(s);
    }
    for (int i = 0; i < 8; ++i) writeU32LE(out + i * 4, s[i] ^ w[i]);
    BastionX_SecureZero(s, sizeof(s));
}

void compressBlock(uint32_t state[8], const uint8_t block[BLOCK_SIZE], bool isLast) {
    uint32_t m[8], orig[8], s[8];
    for (int i = 0; i < 8; ++i) {
        m[i] = readU32LE(block + i * 4);
        orig[i] = state[i];
        s[i] = orig[i] + m[i] + (isLast ? FINAL_CONST[i] : 0u);
    }
    for (int r = 0; r < ROUNDS; ++r) {
        if ((r & 1) == 0) gMix(s); else hMix(s);
        crossMix(s);
        shiftRows(s);
        for (int i = 0; i < 8; ++i) s[i] ^= RC[r][i];
    }
    for (int i = 0; i < 8; ++i) state[i] = (s[i] ^ orig[i]) + m[i];
    BastionX_SecureZero(m, sizeof(m));
    BastionX_SecureZero(orig, sizeof(orig));
    BastionX_SecureZero(s, sizeof(s));
}

void gfMul2_256(uint8_t tweak[BLOCK_SIZE]) {
    uint8_t carry = static_cast<uint8_t>((tweak[0] >> 7) & 1u);
    for (int i = 0; i < 31; ++i) {
        tweak[i] = static_cast<uint8_t>((tweak[i] << 1) | (tweak[i + 1] >> 7));
    }
    tweak[31] = static_cast<uint8_t>(tweak[31] << 1);
    uint8_t mask = static_cast<uint8_t>(0u - carry);
    tweak[30] ^= static_cast<uint8_t>(0x04u & mask);
    tweak[31] ^= static_cast<uint8_t>(0x25u & mask);
}

int hkdfExtract(const uint8_t* salt, size_t saltLen, const uint8_t* ikm, size_t ikmLen, uint8_t prk[BLOCK_SIZE]) {
    uint8_t zeroSalt[BLOCK_SIZE] = {0};
    if (!salt || saltLen == 0) {
        return BastionX_HMAC(zeroSalt, BLOCK_SIZE, ikm, ikmLen, prk);
    }
    return BastionX_HMAC(salt, saltLen, ikm, ikmLen, prk);
}

int hkdfExpand(const uint8_t prk[BLOCK_SIZE], const uint8_t* info, size_t infoLen, uint8_t* out, size_t outLen) {
    if (outLen > 255u * BLOCK_SIZE) return ERR_INVALID_ARG;
    if (outLen == 0) return OK;
    if (!out) return ERR_INVALID_ARG;
    size_t n = (outLen + BLOCK_SIZE - 1) / BLOCK_SIZE;
    std::vector<uint8_t> prev;
    std::vector<uint8_t> inp;
    uint8_t block[BLOCK_SIZE];
    size_t written = 0;
    for (size_t i = 1; i <= n; ++i) {
        inp.clear();
        inp.insert(inp.end(), prev.begin(), prev.end());
        if (info && infoLen > 0) inp.insert(inp.end(), info, info + infoLen);
        inp.push_back(static_cast<uint8_t>(i));
        BastionX_HMAC(prk, BLOCK_SIZE, inp.data(), inp.size(), block);
        size_t take = std::min(BLOCK_SIZE, outLen - written);
        std::memcpy(out + written, block, take);
        written += take;
        prev.assign(block, block + BLOCK_SIZE);
    }
    BastionX_SecureZero(block, sizeof(block));
    if (!prev.empty()) BastionX_SecureZero(prev.data(), prev.size());
    if (!inp.empty()) BastionX_SecureZero(inp.data(), inp.size());
    return OK;
}

} // namespace

extern "C" {

void BastionX_SecureZero(void* ptr, size_t len) {
    if (!ptr || len == 0) return;
#if defined(_WIN32) || defined(_WIN64)
    SecureZeroMemory(ptr, len);
#else
    volatile uint8_t* p = static_cast<volatile uint8_t*>(ptr);
    while (len--) *p++ = 0;
#endif
}

int BastionX_ConstantTimeCompare(const uint8_t* a, const uint8_t* b, size_t len) {
    if (!a || !b) return 0;
    uint8_t diff = 0;
    for (size_t i = 0; i < len; ++i) diff |= static_cast<uint8_t>(a[i] ^ b[i]);
    return diff == 0 ? 1 : 0;
}

int BastionX_BlockEncrypt(const uint8_t* key, size_t keyLen,
                          const uint8_t* plaintext, size_t ptLen,
                          uint8_t* ciphertext, size_t outCap) {
    if (!key || !plaintext || !ciphertext || keyLen != KEY_SIZE || ptLen != BLOCK_SIZE) return ERR_INVALID_ARG;
    if (outCap < BLOCK_SIZE) return ERR_BUFFER_TOO_SMALL;
    uint32_t w[ROUND_KEY_WORDS];
    expandKey(key, w);
    encryptBlockRaw(w, plaintext, ciphertext);
    BastionX_SecureZero(w, sizeof(w));
    return OK;
}

int BastionX_BlockDecrypt(const uint8_t* key, size_t keyLen,
                          const uint8_t* ciphertext, size_t ctLen,
                          uint8_t* plaintext, size_t outCap) {
    if (!key || !ciphertext || !plaintext || keyLen != KEY_SIZE || ctLen != BLOCK_SIZE) return ERR_INVALID_ARG;
    if (outCap < BLOCK_SIZE) return ERR_BUFFER_TOO_SMALL;
    uint32_t w[ROUND_KEY_WORDS];
    expandKey(key, w);
    decryptBlockRaw(w, ciphertext, plaintext);
    BastionX_SecureZero(w, sizeof(w));
    return OK;
}

int BastionX_CTRCrypt(const uint8_t* key, size_t keyLen,
                      const uint8_t* nonce, size_t nonceLen,
                      const uint8_t* in, size_t inLen,
                      uint8_t* out, size_t outCap) {
    if (!key || !nonce || keyLen != KEY_SIZE || nonceLen != NONCE_SIZE) return ERR_INVALID_ARG;
    if (inLen > 0 && (!in || !out)) return ERR_INVALID_ARG;
    if (outCap < inLen) return ERR_BUFFER_TOO_SMALL;
    uint32_t w[ROUND_KEY_WORDS];
    expandKey(key, w);
    uint8_t counterBlock[BLOCK_SIZE];
    uint8_t ks[BLOCK_SIZE];
    std::memcpy(counterBlock, nonce, NONCE_SIZE);
    uint64_t counter = 0;
    size_t off = 0;
    int rc = OK;
    while (off < inLen) {
        writeU64LE(counterBlock + 24, counter);
        encryptBlockRaw(w, counterBlock, ks);
        size_t chunk = std::min(BLOCK_SIZE, inLen - off);
        for (size_t i = 0; i < chunk; ++i) out[off + i] = static_cast<uint8_t>(in[off + i] ^ ks[i]);
        off += chunk;
        if (off < inLen) {
            if (counter == UINT64_MAX) {
                BastionX_SecureZero(out, inLen);
                rc = ERR_COUNTER_OVERFLOW;
                break;
            }
            ++counter;
        }
    }
    BastionX_SecureZero(w, sizeof(w));
    BastionX_SecureZero(counterBlock, sizeof(counterBlock));
    BastionX_SecureZero(ks, sizeof(ks));
    return rc;
}

int BastionX_CBCEncrypt(const uint8_t* key, size_t keyLen,
                        const uint8_t* iv, size_t ivLen,
                        const uint8_t* plaintext, size_t ptLen,
                        uint8_t* out, size_t outCap, size_t* outLen) {
    if (!key || !iv || !out || !outLen || keyLen != KEY_SIZE || ivLen != BLOCK_SIZE) return ERR_INVALID_ARG;
    if (ptLen > 0 && !plaintext) return ERR_INVALID_ARG;
    size_t padLen = BLOCK_SIZE - (ptLen % BLOCK_SIZE);
    size_t totalLen = ptLen + padLen;
    if (outCap < totalLen) return ERR_BUFFER_TOO_SMALL;
    uint32_t w[ROUND_KEY_WORDS];
    expandKey(key, w);
    uint8_t prev[BLOCK_SIZE];
    uint8_t blk[BLOCK_SIZE];
    std::memcpy(prev, iv, BLOCK_SIZE);
    for (size_t off = 0; off < totalLen; off += BLOCK_SIZE) {
        for (size_t i = 0; i < BLOCK_SIZE; ++i) {
            size_t idx = off + i;
            uint8_t pb = idx < ptLen ? plaintext[idx] : static_cast<uint8_t>(padLen);
            blk[i] = static_cast<uint8_t>(pb ^ prev[i]);
        }
        encryptBlockRaw(w, blk, out + off);
        std::memcpy(prev, out + off, BLOCK_SIZE);
    }
    *outLen = totalLen;
    BastionX_SecureZero(w, sizeof(w));
    BastionX_SecureZero(prev, sizeof(prev));
    BastionX_SecureZero(blk, sizeof(blk));
    return OK;
}

int BastionX_CBCDecrypt(const uint8_t* key, size_t keyLen,
                        const uint8_t* iv, size_t ivLen,
                        const uint8_t* ciphertext, size_t ctLen,
                        uint8_t* out, size_t outCap, size_t* outLen) {
    if (!key || !iv || !ciphertext || !out || !outLen || keyLen != KEY_SIZE || ivLen != BLOCK_SIZE) return ERR_INVALID_ARG;
    if (ctLen == 0 || (ctLen % BLOCK_SIZE) != 0) return ERR_AUTH_FAILED;
    std::vector<uint8_t> tmp(ctLen);
    uint32_t w[ROUND_KEY_WORDS];
    expandKey(key, w);
    uint8_t prev[BLOCK_SIZE];
    uint8_t dec[BLOCK_SIZE];
    std::memcpy(prev, iv, BLOCK_SIZE);
    for (size_t off = 0; off < ctLen; off += BLOCK_SIZE) {
        decryptBlockRaw(w, ciphertext + off, dec);
        for (size_t i = 0; i < BLOCK_SIZE; ++i) tmp[off + i] = static_cast<uint8_t>(dec[i] ^ prev[i]);
        std::memcpy(prev, ciphertext + off, BLOCK_SIZE);
    }
    BastionX_SecureZero(w, sizeof(w));
    BastionX_SecureZero(prev, sizeof(prev));
    BastionX_SecureZero(dec, sizeof(dec));

    size_t lastOff = ctLen - BLOCK_SIZE;
    uint32_t padLen = tmp[ctLen - 1];
    uint32_t bad = ((padLen - 1u) >> 31) | ((static_cast<uint32_t>(BLOCK_SIZE) - padLen) >> 31);
    for (uint32_t i = 0; i < BLOCK_SIZE; ++i) {
        uint32_t dist = static_cast<uint32_t>(BLOCK_SIZE) - i;
        uint32_t inPad = ((dist - padLen - 1u) >> 31) & 1u;
        bad |= (tmp[lastOff + i] ^ padLen) & (0u - inPad);
    }
    if (bad != 0) {
        BastionX_SecureZero(tmp.data(), tmp.size());
        BastionX_SecureZero(out, outCap);
        *outLen = 0;
        return ERR_AUTH_FAILED;
    }
    size_t plainLen = ctLen - padLen;
    if (outCap < plainLen) {
        BastionX_SecureZero(tmp.data(), tmp.size());
        return ERR_BUFFER_TOO_SMALL;
    }
    if (plainLen > 0) std::memcpy(out, tmp.data(), plainLen);
    *outLen = plainLen;
    BastionX_SecureZero(tmp.data(), tmp.size());
    return OK;
}

int BastionX_CBCHMACEncrypt(const uint8_t* key, size_t keyLen,
                            const uint8_t* iv, size_t ivLen,
                            const uint8_t* plaintext, size_t ptLen,
                            uint8_t* out, size_t outCap, size_t* outLen) {
    if (!key || !iv || !out || !outLen || keyLen != KEY_SIZE || ivLen != BLOCK_SIZE) return ERR_INVALID_ARG;
    size_t ctLen = ptLen + (BLOCK_SIZE - (ptLen % BLOCK_SIZE));
    if (outCap < ctLen + TAG_SIZE) return ERR_BUFFER_TOO_SMALL;
    uint8_t prk[BLOCK_SIZE], encKey[KEY_SIZE], macKey[KEY_SIZE];
    hkdfExtract(iv, ivLen, key, keyLen, prk);
    static const char kEncInfo[] = "BastionX-v2-CBCHMAC-Enc";
    static const char kMacInfo[] = "BastionX-v2-CBCHMAC-Mac";
    hkdfExpand(prk, reinterpret_cast<const uint8_t*>(kEncInfo), sizeof(kEncInfo) - 1, encKey, KEY_SIZE);
    hkdfExpand(prk, reinterpret_cast<const uint8_t*>(kMacInfo), sizeof(kMacInfo) - 1, macKey, KEY_SIZE);
    size_t actualCt = 0;
    int rc = BastionX_CBCEncrypt(encKey, KEY_SIZE, iv, ivLen, plaintext, ptLen, out, outCap - TAG_SIZE, &actualCt);
    if (rc == OK) {
        std::vector<uint8_t> macIn(ivLen + actualCt + 8);
        std::memcpy(macIn.data(), iv, ivLen);
        std::memcpy(macIn.data() + ivLen, out, actualCt);
        writeU64LE(macIn.data() + ivLen + actualCt, static_cast<uint64_t>(actualCt));
        BastionX_HMAC(macKey, KEY_SIZE, macIn.data(), macIn.size(), out + actualCt);
        BastionX_SecureZero(macIn.data(), macIn.size());
        *outLen = actualCt + TAG_SIZE;
    }
    BastionX_SecureZero(prk, sizeof(prk));
    BastionX_SecureZero(encKey, sizeof(encKey));
    BastionX_SecureZero(macKey, sizeof(macKey));
    return rc;
}

int BastionX_CBCHMACDecrypt(const uint8_t* key, size_t keyLen,
                            const uint8_t* iv, size_t ivLen,
                            const uint8_t* ctWithTag, size_t ctWithTagLen,
                            uint8_t* out, size_t outCap, size_t* outLen) {
    if (!key || !iv || !ctWithTag || !out || !outLen || keyLen != KEY_SIZE || ivLen != BLOCK_SIZE) return ERR_INVALID_ARG;
    if (ctWithTagLen < BLOCK_SIZE + TAG_SIZE) {
        BastionX_SecureZero(out, outCap);
        *outLen = 0;
        return ERR_AUTH_FAILED;
    }
    size_t ctLen = ctWithTagLen - TAG_SIZE;
    const uint8_t* tag = ctWithTag + ctLen;
    uint8_t prk[BLOCK_SIZE], encKey[KEY_SIZE], macKey[KEY_SIZE], expected[TAG_SIZE];
    hkdfExtract(iv, ivLen, key, keyLen, prk);
    static const char kEncInfo[] = "BastionX-v2-CBCHMAC-Enc";
    static const char kMacInfo[] = "BastionX-v2-CBCHMAC-Mac";
    hkdfExpand(prk, reinterpret_cast<const uint8_t*>(kEncInfo), sizeof(kEncInfo) - 1, encKey, KEY_SIZE);
    hkdfExpand(prk, reinterpret_cast<const uint8_t*>(kMacInfo), sizeof(kMacInfo) - 1, macKey, KEY_SIZE);
    std::vector<uint8_t> macIn(ivLen + ctLen + 8);
    std::memcpy(macIn.data(), iv, ivLen);
    std::memcpy(macIn.data() + ivLen, ctWithTag, ctLen);
    writeU64LE(macIn.data() + ivLen + ctLen, static_cast<uint64_t>(ctLen));
    BastionX_HMAC(macKey, KEY_SIZE, macIn.data(), macIn.size(), expected);
    int ok = BastionX_ConstantTimeCompare(tag, expected, TAG_SIZE);
    BastionX_SecureZero(macIn.data(), macIn.size());
    BastionX_SecureZero(expected, sizeof(expected));
    int rc = ERR_AUTH_FAILED;
    if (ok) {
        rc = BastionX_CBCDecrypt(encKey, KEY_SIZE, iv, ivLen, ctWithTag, ctLen, out, outCap, outLen);
    } else {
        BastionX_SecureZero(out, outCap);
        *outLen = 0;
    }
    BastionX_SecureZero(prk, sizeof(prk));
    BastionX_SecureZero(encKey, sizeof(encKey));
    BastionX_SecureZero(macKey, sizeof(macKey));
    return rc;
}

int BastionX_XTSEncrypt(const uint8_t* key1, size_t key1Len,
                        const uint8_t* key2, size_t key2Len,
                        uint64_t sectorNum,
                        const uint8_t* plaintext, size_t ptLen,
                        uint8_t* out, size_t outCap) {
    if (!key1 || !key2 || !plaintext || !out || key1Len != KEY_SIZE || key2Len != KEY_SIZE || ptLen < BLOCK_SIZE) {
        return ERR_INVALID_ARG;
    }
    if (BastionX_ConstantTimeCompare(key1, key2, KEY_SIZE)) return ERR_INVALID_ARG;
    if (outCap < ptLen) return ERR_BUFFER_TOO_SMALL;
    uint32_t w1[ROUND_KEY_WORDS], w2[ROUND_KEY_WORDS];
    expandKey(key1, w1);
    expandKey(key2, w2);
    uint8_t tweakIn[BLOCK_SIZE] = {0}, tweak[BLOCK_SIZE], tmp[BLOCK_SIZE], enc[BLOCK_SIZE];
    writeU64LE(tweakIn + 24, sectorNum);
    encryptBlockRaw(w2, tweakIn, tweak);

    size_t full = ptLen / BLOCK_SIZE;
    size_t rem = ptLen % BLOCK_SIZE;
    if (rem == 0) {
        for (size_t b = 0; b < full; ++b) {
            size_t off = b * BLOCK_SIZE;
            for (size_t i = 0; i < BLOCK_SIZE; ++i) tmp[i] = static_cast<uint8_t>(plaintext[off + i] ^ tweak[i]);
            encryptBlockRaw(w1, tmp, enc);
            for (size_t i = 0; i < BLOCK_SIZE; ++i) out[off + i] = static_cast<uint8_t>(enc[i] ^ tweak[i]);
            gfMul2_256(tweak);
        }
    } else {
        for (size_t b = 0; b < full - 1; ++b) {
            size_t off = b * BLOCK_SIZE;
            for (size_t i = 0; i < BLOCK_SIZE; ++i) tmp[i] = static_cast<uint8_t>(plaintext[off + i] ^ tweak[i]);
            encryptBlockRaw(w1, tmp, enc);
            for (size_t i = 0; i < BLOCK_SIZE; ++i) out[off + i] = static_cast<uint8_t>(enc[i] ^ tweak[i]);
            gfMul2_256(tweak);
        }
        size_t lastOff = (full - 1) * BLOCK_SIZE;
        uint8_t cPrev[BLOCK_SIZE], combined[BLOCK_SIZE];
        for (size_t i = 0; i < BLOCK_SIZE; ++i) tmp[i] = static_cast<uint8_t>(plaintext[lastOff + i] ^ tweak[i]);
        encryptBlockRaw(w1, tmp, enc);
        for (size_t i = 0; i < BLOCK_SIZE; ++i) cPrev[i] = static_cast<uint8_t>(enc[i] ^ tweak[i]);
        std::memcpy(out + full * BLOCK_SIZE, cPrev, rem);
        std::memcpy(combined, plaintext + full * BLOCK_SIZE, rem);
        std::memcpy(combined + rem, cPrev + rem, BLOCK_SIZE - rem);
        gfMul2_256(tweak);
        for (size_t i = 0; i < BLOCK_SIZE; ++i) tmp[i] = static_cast<uint8_t>(combined[i] ^ tweak[i]);
        encryptBlockRaw(w1, tmp, enc);
        for (size_t i = 0; i < BLOCK_SIZE; ++i) out[lastOff + i] = static_cast<uint8_t>(enc[i] ^ tweak[i]);
        BastionX_SecureZero(cPrev, sizeof(cPrev));
        BastionX_SecureZero(combined, sizeof(combined));
    }
    BastionX_SecureZero(w1, sizeof(w1));
    BastionX_SecureZero(w2, sizeof(w2));
    BastionX_SecureZero(tweakIn, sizeof(tweakIn));
    BastionX_SecureZero(tweak, sizeof(tweak));
    BastionX_SecureZero(tmp, sizeof(tmp));
    BastionX_SecureZero(enc, sizeof(enc));
    return OK;
}

int BastionX_XTSDecrypt(const uint8_t* key1, size_t key1Len,
                        const uint8_t* key2, size_t key2Len,
                        uint64_t sectorNum,
                        const uint8_t* ciphertext, size_t ctLen,
                        uint8_t* out, size_t outCap) {
    if (!key1 || !key2 || !ciphertext || !out || key1Len != KEY_SIZE || key2Len != KEY_SIZE || ctLen < BLOCK_SIZE) {
        return ERR_INVALID_ARG;
    }
    if (BastionX_ConstantTimeCompare(key1, key2, KEY_SIZE)) return ERR_INVALID_ARG;
    if (outCap < ctLen) return ERR_BUFFER_TOO_SMALL;
    uint32_t w1[ROUND_KEY_WORDS], w2[ROUND_KEY_WORDS];
    expandKey(key1, w1);
    expandKey(key2, w2);
    uint8_t tweakIn[BLOCK_SIZE] = {0}, tweak[BLOCK_SIZE], tmp[BLOCK_SIZE], dec[BLOCK_SIZE];
    writeU64LE(tweakIn + 24, sectorNum);
    encryptBlockRaw(w2, tweakIn, tweak);

    size_t full = ctLen / BLOCK_SIZE;
    size_t rem = ctLen % BLOCK_SIZE;
    if (rem == 0) {
        for (size_t b = 0; b < full; ++b) {
            size_t off = b * BLOCK_SIZE;
            for (size_t i = 0; i < BLOCK_SIZE; ++i) tmp[i] = static_cast<uint8_t>(ciphertext[off + i] ^ tweak[i]);
            decryptBlockRaw(w1, tmp, dec);
            for (size_t i = 0; i < BLOCK_SIZE; ++i) out[off + i] = static_cast<uint8_t>(dec[i] ^ tweak[i]);
            gfMul2_256(tweak);
        }
    } else {
        for (size_t b = 0; b < full - 1; ++b) {
            size_t off = b * BLOCK_SIZE;
            for (size_t i = 0; i < BLOCK_SIZE; ++i) tmp[i] = static_cast<uint8_t>(ciphertext[off + i] ^ tweak[i]);
            decryptBlockRaw(w1, tmp, dec);
            for (size_t i = 0; i < BLOCK_SIZE; ++i) out[off + i] = static_cast<uint8_t>(dec[i] ^ tweak[i]);
            gfMul2_256(tweak);
        }
        uint8_t tweakPrev[BLOCK_SIZE], combined[BLOCK_SIZE], cPrev[BLOCK_SIZE];
        std::memcpy(tweakPrev, tweak, BLOCK_SIZE);
        gfMul2_256(tweak);
        size_t lastOff = (full - 1) * BLOCK_SIZE;
        for (size_t i = 0; i < BLOCK_SIZE; ++i) tmp[i] = static_cast<uint8_t>(ciphertext[lastOff + i] ^ tweak[i]);
        decryptBlockRaw(w1, tmp, dec);
        for (size_t i = 0; i < BLOCK_SIZE; ++i) combined[i] = static_cast<uint8_t>(dec[i] ^ tweak[i]);
        std::memcpy(out + full * BLOCK_SIZE, combined, rem);
        std::memcpy(cPrev, ciphertext + full * BLOCK_SIZE, rem);
        std::memcpy(cPrev + rem, combined + rem, BLOCK_SIZE - rem);
        for (size_t i = 0; i < BLOCK_SIZE; ++i) tmp[i] = static_cast<uint8_t>(cPrev[i] ^ tweakPrev[i]);
        decryptBlockRaw(w1, tmp, dec);
        for (size_t i = 0; i < BLOCK_SIZE; ++i) out[lastOff + i] = static_cast<uint8_t>(dec[i] ^ tweakPrev[i]);
        BastionX_SecureZero(tweakPrev, sizeof(tweakPrev));
        BastionX_SecureZero(combined, sizeof(combined));
        BastionX_SecureZero(cPrev, sizeof(cPrev));
    }
    BastionX_SecureZero(w1, sizeof(w1));
    BastionX_SecureZero(w2, sizeof(w2));
    BastionX_SecureZero(tweakIn, sizeof(tweakIn));
    BastionX_SecureZero(tweak, sizeof(tweak));
    BastionX_SecureZero(tmp, sizeof(tmp));
    BastionX_SecureZero(dec, sizeof(dec));
    return OK;
}

int BastionX_Hash(const uint8_t* data, size_t dataLen, uint8_t out[BLOCK_SIZE]) {
    if (!out || (dataLen > 0 && !data)) return ERR_INVALID_ARG;
    uint32_t state[8];
    std::memcpy(state, ARX_INIT_STATE, sizeof(state));
    size_t full = dataLen / BLOCK_SIZE;
    for (size_t b = 0; b < full; ++b) {
        compressBlock(state, data + b * BLOCK_SIZE, false);
    }
    size_t rem = dataLen % BLOCK_SIZE;
    uint64_t bitLen = static_cast<uint64_t>(dataLen) * 8ull;
    bool needTwo = rem > (BLOCK_SIZE - 9);
    uint8_t padBuf[BLOCK_SIZE * 2] = {0};
    size_t padTotal = needTwo ? BLOCK_SIZE * 2 : BLOCK_SIZE;
    if (rem > 0) std::memcpy(padBuf, data + full * BLOCK_SIZE, rem);
    padBuf[rem] = 0x80u;
    writeU64LE(padBuf + padTotal - 8, bitLen);
    if (needTwo) {
        compressBlock(state, padBuf, false);
        compressBlock(state, padBuf + BLOCK_SIZE, true);
    } else {
        compressBlock(state, padBuf, true);
    }
    for (int i = 0; i < 8; ++i) writeU32LE(out + i * 4, state[i]);
    BastionX_SecureZero(state, sizeof(state));
    BastionX_SecureZero(padBuf, sizeof(padBuf));
    return OK;
}

int BastionX_XOF(const uint8_t* data, size_t dataLen, uint8_t* out, size_t outLen) {
    if ((dataLen > 0 && !data) || (outLen > 0 && !out)) return ERR_INVALID_ARG;
    if (outLen == 0) return OK;
    std::vector<uint8_t> dom(1 + dataLen);
    dom[0] = 0x01u;
    if (dataLen > 0) std::memcpy(dom.data() + 1, data, dataLen);
    uint8_t seed[BLOCK_SIZE];
    BastionX_Hash(dom.data(), dom.size(), seed);
    std::vector<uint8_t> zeros(outLen, 0);
    static const char kXofNonce[] = "BastionX-v2-XOF-Nonce000";
    int rc = BastionX_CTRCrypt(seed, KEY_SIZE, reinterpret_cast<const uint8_t*>(kXofNonce), NONCE_SIZE,
                               zeros.data(), outLen, out, outLen);
    BastionX_SecureZero(dom.data(), dom.size());
    BastionX_SecureZero(seed, sizeof(seed));
    return rc;
}

int BastionX_HMAC(const uint8_t* key, size_t keyLen,
                  const uint8_t* data, size_t dataLen,
                  uint8_t out[BLOCK_SIZE]) {
    if (!out || (keyLen > 0 && !key) || (dataLen > 0 && !data)) return ERR_INVALID_ARG;
    uint8_t kBlock[HMAC_BLOCK_SIZE] = {0};
    if (keyLen > HMAC_BLOCK_SIZE) {
        BastionX_Hash(key, keyLen, kBlock);
    } else if (keyLen > 0) {
        std::memcpy(kBlock, key, keyLen);
    }
    uint8_t ipad[HMAC_BLOCK_SIZE], opad[HMAC_BLOCK_SIZE];
    for (size_t i = 0; i < HMAC_BLOCK_SIZE; ++i) {
        ipad[i] = static_cast<uint8_t>(kBlock[i] ^ 0x36u);
        opad[i] = static_cast<uint8_t>(kBlock[i] ^ 0x5Cu);
    }
    std::vector<uint8_t> innerIn(HMAC_BLOCK_SIZE + dataLen);
    std::memcpy(innerIn.data(), ipad, HMAC_BLOCK_SIZE);
    if (dataLen > 0) std::memcpy(innerIn.data() + HMAC_BLOCK_SIZE, data, dataLen);
    uint8_t innerHash[BLOCK_SIZE];
    BastionX_Hash(innerIn.data(), innerIn.size(), innerHash);

    uint8_t outerIn[HMAC_BLOCK_SIZE + BLOCK_SIZE];
    std::memcpy(outerIn, opad, HMAC_BLOCK_SIZE);
    std::memcpy(outerIn + HMAC_BLOCK_SIZE, innerHash, BLOCK_SIZE);
    BastionX_Hash(outerIn, sizeof(outerIn), out);

    BastionX_SecureZero(kBlock, sizeof(kBlock));
    BastionX_SecureZero(ipad, sizeof(ipad));
    BastionX_SecureZero(opad, sizeof(opad));
    BastionX_SecureZero(innerIn.data(), innerIn.size());
    BastionX_SecureZero(innerHash, sizeof(innerHash));
    BastionX_SecureZero(outerIn, sizeof(outerIn));
    return OK;
}

int BastionX_HKDF(const uint8_t* ikm, size_t ikmLen,
                  const uint8_t* salt, size_t saltLen,
                  const uint8_t* info, size_t infoLen,
                  uint8_t* out, size_t outLen) {
    if ((ikmLen > 0 && !ikm) || (outLen > 0 && !out)) return ERR_INVALID_ARG;
    uint8_t prk[BLOCK_SIZE];
    int rc = hkdfExtract(salt, saltLen, ikm, ikmLen, prk);
    if (rc == OK) rc = hkdfExpand(prk, info, infoLen, out, outLen);
    BastionX_SecureZero(prk, sizeof(prk));
    return rc;
}

int BastionX_PBKDF2(const uint8_t* password, size_t pwLen,
                    const uint8_t* salt, size_t saltLen,
                    uint32_t iterations,
                    uint8_t* out, size_t outLen) {
    if (iterations < 1 || outLen < 1 || !out || (pwLen > 0 && !password) || (saltLen > 0 && !salt)) {
        return ERR_INVALID_ARG;
    }
    size_t blocks = (outLen + BLOCK_SIZE - 1) / BLOCK_SIZE;
    std::vector<uint8_t> saltBlock(saltLen + 4);
    if (saltLen > 0) std::memcpy(saltBlock.data(), salt, saltLen);
    uint8_t u[BLOCK_SIZE], f[BLOCK_SIZE];
    size_t written = 0;
    for (size_t i = 1; i <= blocks; ++i) {
        saltBlock[saltLen]     = static_cast<uint8_t>((i >> 24) & 0xFFu);
        saltBlock[saltLen + 1] = static_cast<uint8_t>((i >> 16) & 0xFFu);
        saltBlock[saltLen + 2] = static_cast<uint8_t>((i >> 8) & 0xFFu);
        saltBlock[saltLen + 3] = static_cast<uint8_t>(i & 0xFFu);
        BastionX_HMAC(password, pwLen, saltBlock.data(), saltBlock.size(), u);
        std::memcpy(f, u, BLOCK_SIZE);
        for (uint32_t j = 2; j <= iterations; ++j) {
            BastionX_HMAC(password, pwLen, u, BLOCK_SIZE, u);
            for (size_t k = 0; k < BLOCK_SIZE; ++k) f[k] ^= u[k];
        }
        size_t take = std::min(BLOCK_SIZE, outLen - written);
        std::memcpy(out + written, f, take);
        written += take;
    }
    BastionX_SecureZero(u, sizeof(u));
    BastionX_SecureZero(f, sizeof(f));
    BastionX_SecureZero(saltBlock.data(), saltBlock.size());
    return OK;
}

int BastionX_DeriveKey(const uint8_t* context, size_t ctxLen,
                       const uint8_t* keyMaterial, size_t kmLen,
                       uint8_t* out, size_t outLen) {
    if (!out || outLen < 1 || outLen > 255u * BLOCK_SIZE || (ctxLen > 0 && !context) || (kmLen > 0 && !keyMaterial)) {
        return ERR_INVALID_ARG;
    }
    static const uint8_t kPrefix[] = "BastionX-v2-DeriveKey"; // includes trailing '\0' (22 bytes)
    static const char kExpand[] = "BastionX-v2-DK-Expand";
    std::vector<uint8_t> msg(sizeof(kPrefix) + 8 + ctxLen + kmLen);
    size_t pos = 0;
    std::memcpy(msg.data() + pos, kPrefix, sizeof(kPrefix)); pos += sizeof(kPrefix);
    writeU64LE(msg.data() + pos, static_cast<uint64_t>(ctxLen)); pos += 8;
    if (ctxLen > 0) { std::memcpy(msg.data() + pos, context, ctxLen); pos += ctxLen; }
    if (kmLen > 0) { std::memcpy(msg.data() + pos, keyMaterial, kmLen); pos += kmLen; }
    uint8_t zeroKey[BLOCK_SIZE] = {0};
    uint8_t baseKey[BLOCK_SIZE];
    BastionX_HMAC(zeroKey, BLOCK_SIZE, msg.data(), msg.size(), baseKey);
    int rc = hkdfExpand(baseKey, reinterpret_cast<const uint8_t*>(kExpand), sizeof(kExpand) - 1, out, outLen);
    BastionX_SecureZero(msg.data(), msg.size());
    BastionX_SecureZero(baseKey, sizeof(baseKey));
    return rc;
}

int BastionX_AEADSeal(const uint8_t* key, size_t keyLen,
                      const uint8_t* nonce, size_t nonceLen,
                      const uint8_t* ad, size_t adLen,
                      const uint8_t* plaintext, size_t ptLen,
                      uint8_t* out, size_t outCap, size_t* outLen) {
    if (!key || !nonce || !out || !outLen || keyLen != KEY_SIZE || nonceLen != NONCE_SIZE) return ERR_INVALID_ARG;
    if ((adLen > 0 && !ad) || (ptLen > 0 && !plaintext)) return ERR_INVALID_ARG;
    if (outCap < ptLen + TAG_SIZE) return ERR_BUFFER_TOO_SMALL;
    uint8_t prk[BLOCK_SIZE], encKey[KEY_SIZE], macKey[KEY_SIZE], commitKey[KEY_SIZE];
    hkdfExtract(nonce, nonceLen, key, keyLen, prk);
    static const char kEnc[] = "BastionX-v2-AEAD-Enc";
    static const char kMac[] = "BastionX-v2-AEAD-Mac";
    static const char kCom[] = "BastionX-v2-AEAD-Commit";
    hkdfExpand(prk, reinterpret_cast<const uint8_t*>(kEnc), sizeof(kEnc) - 1, encKey, KEY_SIZE);
    hkdfExpand(prk, reinterpret_cast<const uint8_t*>(kMac), sizeof(kMac) - 1, macKey, KEY_SIZE);
    hkdfExpand(prk, reinterpret_cast<const uint8_t*>(kCom), sizeof(kCom) - 1, commitKey, KEY_SIZE);
    int rc = BastionX_CTRCrypt(encKey, KEY_SIZE, nonce, nonceLen, plaintext, ptLen, out, ptLen);
    if (rc == OK) {
        std::vector<uint8_t> macIn(KEY_SIZE + nonceLen + adLen + ptLen + 16);
        size_t pos = 0;
        std::memcpy(macIn.data() + pos, commitKey, KEY_SIZE); pos += KEY_SIZE;
        std::memcpy(macIn.data() + pos, nonce, nonceLen); pos += nonceLen;
        if (adLen > 0) { std::memcpy(macIn.data() + pos, ad, adLen); pos += adLen; }
        if (ptLen > 0) { std::memcpy(macIn.data() + pos, out, ptLen); pos += ptLen; }
        writeU64LE(macIn.data() + pos, static_cast<uint64_t>(adLen)); pos += 8;
        writeU64LE(macIn.data() + pos, static_cast<uint64_t>(ptLen)); pos += 8;
        BastionX_HMAC(macKey, KEY_SIZE, macIn.data(), macIn.size(), out + ptLen);
        BastionX_SecureZero(macIn.data(), macIn.size());
        *outLen = ptLen + TAG_SIZE;
    }
    BastionX_SecureZero(prk, sizeof(prk));
    BastionX_SecureZero(encKey, sizeof(encKey));
    BastionX_SecureZero(macKey, sizeof(macKey));
    BastionX_SecureZero(commitKey, sizeof(commitKey));
    return rc;
}

int BastionX_AEADOpen(const uint8_t* key, size_t keyLen,
                      const uint8_t* nonce, size_t nonceLen,
                      const uint8_t* ad, size_t adLen,
                      const uint8_t* ctWithTag, size_t ctWithTagLen,
                      uint8_t* out, size_t outCap, size_t* outLen) {
    if (!key || !nonce || !ctWithTag || !outLen || keyLen != KEY_SIZE || nonceLen != NONCE_SIZE) return ERR_INVALID_ARG;
    if (adLen > 0 && !ad) return ERR_INVALID_ARG;
    if (ctWithTagLen < TAG_SIZE) {
        if (out) BastionX_SecureZero(out, outCap);
        *outLen = 0;
        return ERR_AUTH_FAILED;
    }
    size_t ctLen = ctWithTagLen - TAG_SIZE;
    if (ctLen > 0 && !out) return ERR_INVALID_ARG;
    if (outCap < ctLen) return ERR_BUFFER_TOO_SMALL;
    const uint8_t* tag = ctWithTag + ctLen;
    uint8_t prk[BLOCK_SIZE], encKey[KEY_SIZE], macKey[KEY_SIZE], commitKey[KEY_SIZE], expected[TAG_SIZE];
    hkdfExtract(nonce, nonceLen, key, keyLen, prk);
    static const char kEnc[] = "BastionX-v2-AEAD-Enc";
    static const char kMac[] = "BastionX-v2-AEAD-Mac";
    static const char kCom[] = "BastionX-v2-AEAD-Commit";
    hkdfExpand(prk, reinterpret_cast<const uint8_t*>(kEnc), sizeof(kEnc) - 1, encKey, KEY_SIZE);
    hkdfExpand(prk, reinterpret_cast<const uint8_t*>(kMac), sizeof(kMac) - 1, macKey, KEY_SIZE);
    hkdfExpand(prk, reinterpret_cast<const uint8_t*>(kCom), sizeof(kCom) - 1, commitKey, KEY_SIZE);

    std::vector<uint8_t> macIn(KEY_SIZE + nonceLen + adLen + ctLen + 16);
    size_t pos = 0;
    std::memcpy(macIn.data() + pos, commitKey, KEY_SIZE); pos += KEY_SIZE;
    std::memcpy(macIn.data() + pos, nonce, nonceLen); pos += nonceLen;
    if (adLen > 0) { std::memcpy(macIn.data() + pos, ad, adLen); pos += adLen; }
    if (ctLen > 0) { std::memcpy(macIn.data() + pos, ctWithTag, ctLen); pos += ctLen; }
    writeU64LE(macIn.data() + pos, static_cast<uint64_t>(adLen)); pos += 8;
    writeU64LE(macIn.data() + pos, static_cast<uint64_t>(ctLen)); pos += 8;
    BastionX_HMAC(macKey, KEY_SIZE, macIn.data(), macIn.size(), expected);
    int ok = BastionX_ConstantTimeCompare(tag, expected, TAG_SIZE);
    BastionX_SecureZero(macIn.data(), macIn.size());
    BastionX_SecureZero(expected, sizeof(expected));

    int rc = ERR_AUTH_FAILED;
    if (ok) {
        rc = BastionX_CTRCrypt(encKey, KEY_SIZE, nonce, nonceLen, ctWithTag, ctLen, out, outCap);
        *outLen = (rc == OK) ? ctLen : 0;
    } else {
        if (out) BastionX_SecureZero(out, outCap);
        *outLen = 0;
    }
    BastionX_SecureZero(prk, sizeof(prk));
    BastionX_SecureZero(encKey, sizeof(encKey));
    BastionX_SecureZero(macKey, sizeof(macKey));
    BastionX_SecureZero(commitKey, sizeof(commitKey));
    return rc;
}

int BastionX_AEADSIVSeal(const uint8_t* key, size_t keyLen,
                         const uint8_t* nonce, size_t nonceLen,
                         const uint8_t* ad, size_t adLen,
                         const uint8_t* plaintext, size_t ptLen,
                         uint8_t* out, size_t outCap, size_t* outLen) {
    if (!key || !nonce || !out || !outLen || keyLen != KEY_SIZE || nonceLen != NONCE_SIZE) return ERR_INVALID_ARG;
    if ((adLen > 0 && !ad) || (ptLen > 0 && !plaintext)) return ERR_INVALID_ARG;
    if (outCap < ptLen + TAG_SIZE) return ERR_BUFFER_TOO_SMALL;
    uint8_t prk[BLOCK_SIZE], sivKey[KEY_SIZE], encKey[KEY_SIZE], commitKey[KEY_SIZE], tag[TAG_SIZE];
    hkdfExtract(nonce, nonceLen, key, keyLen, prk);
    static const char kMac[] = "BastionX-v2-SIV-Mac";
    static const char kEnc[] = "BastionX-v2-SIV-Enc";
    static const char kCom[] = "BastionX-v2-SIV-Commit";
    hkdfExpand(prk, reinterpret_cast<const uint8_t*>(kMac), sizeof(kMac) - 1, sivKey, KEY_SIZE);
    hkdfExpand(prk, reinterpret_cast<const uint8_t*>(kEnc), sizeof(kEnc) - 1, encKey, KEY_SIZE);
    hkdfExpand(prk, reinterpret_cast<const uint8_t*>(kCom), sizeof(kCom) - 1, commitKey, KEY_SIZE);

    std::vector<uint8_t> macIn(KEY_SIZE + nonceLen + adLen + ptLen + 16);
    size_t pos = 0;
    std::memcpy(macIn.data() + pos, commitKey, KEY_SIZE); pos += KEY_SIZE;
    std::memcpy(macIn.data() + pos, nonce, nonceLen); pos += nonceLen;
    if (adLen > 0) { std::memcpy(macIn.data() + pos, ad, adLen); pos += adLen; }
    if (ptLen > 0) { std::memcpy(macIn.data() + pos, plaintext, ptLen); pos += ptLen; }
    writeU64LE(macIn.data() + pos, static_cast<uint64_t>(adLen)); pos += 8;
    writeU64LE(macIn.data() + pos, static_cast<uint64_t>(ptLen)); pos += 8;
    BastionX_HMAC(sivKey, KEY_SIZE, macIn.data(), macIn.size(), tag);
    BastionX_SecureZero(macIn.data(), macIn.size());

    int rc = BastionX_CTRCrypt(encKey, KEY_SIZE, tag, NONCE_SIZE, plaintext, ptLen, out, ptLen);
    if (rc == OK) {
        std::memcpy(out + ptLen, tag, TAG_SIZE);
        *outLen = ptLen + TAG_SIZE;
    }
    BastionX_SecureZero(prk, sizeof(prk));
    BastionX_SecureZero(sivKey, sizeof(sivKey));
    BastionX_SecureZero(encKey, sizeof(encKey));
    BastionX_SecureZero(commitKey, sizeof(commitKey));
    BastionX_SecureZero(tag, sizeof(tag));
    return rc;
}

int BastionX_AEADSIVOpen(const uint8_t* key, size_t keyLen,
                         const uint8_t* nonce, size_t nonceLen,
                         const uint8_t* ad, size_t adLen,
                         const uint8_t* ctWithTag, size_t ctWithTagLen,
                         uint8_t* out, size_t outCap, size_t* outLen) {
    if (!key || !nonce || !ctWithTag || !outLen || keyLen != KEY_SIZE || nonceLen != NONCE_SIZE) return ERR_INVALID_ARG;
    if (adLen > 0 && !ad) return ERR_INVALID_ARG;
    if (ctWithTagLen < TAG_SIZE) {
        if (out) BastionX_SecureZero(out, outCap);
        *outLen = 0;
        return ERR_AUTH_FAILED;
    }
    size_t ctLen = ctWithTagLen - TAG_SIZE;
    if (ctLen > 0 && !out) return ERR_INVALID_ARG;
    if (outCap < ctLen) return ERR_BUFFER_TOO_SMALL;
    const uint8_t* tag = ctWithTag + ctLen;
    uint8_t prk[BLOCK_SIZE], sivKey[KEY_SIZE], encKey[KEY_SIZE], commitKey[KEY_SIZE], expected[TAG_SIZE];
    hkdfExtract(nonce, nonceLen, key, keyLen, prk);
    static const char kMac[] = "BastionX-v2-SIV-Mac";
    static const char kEnc[] = "BastionX-v2-SIV-Enc";
    static const char kCom[] = "BastionX-v2-SIV-Commit";
    hkdfExpand(prk, reinterpret_cast<const uint8_t*>(kMac), sizeof(kMac) - 1, sivKey, KEY_SIZE);
    hkdfExpand(prk, reinterpret_cast<const uint8_t*>(kEnc), sizeof(kEnc) - 1, encKey, KEY_SIZE);
    hkdfExpand(prk, reinterpret_cast<const uint8_t*>(kCom), sizeof(kCom) - 1, commitKey, KEY_SIZE);

    std::vector<uint8_t> pt(ctLen);
    int rc = BastionX_CTRCrypt(encKey, KEY_SIZE, tag, NONCE_SIZE, ctWithTag, ctLen, pt.data(), ctLen);
    if (rc == OK) {
        std::vector<uint8_t> macIn(KEY_SIZE + nonceLen + adLen + ctLen + 16);
        size_t pos = 0;
        std::memcpy(macIn.data() + pos, commitKey, KEY_SIZE); pos += KEY_SIZE;
        std::memcpy(macIn.data() + pos, nonce, nonceLen); pos += nonceLen;
        if (adLen > 0) { std::memcpy(macIn.data() + pos, ad, adLen); pos += adLen; }
        if (ctLen > 0) { std::memcpy(macIn.data() + pos, pt.data(), ctLen); pos += ctLen; }
        writeU64LE(macIn.data() + pos, static_cast<uint64_t>(adLen)); pos += 8;
        writeU64LE(macIn.data() + pos, static_cast<uint64_t>(ctLen)); pos += 8;
        BastionX_HMAC(sivKey, KEY_SIZE, macIn.data(), macIn.size(), expected);
        int ok = BastionX_ConstantTimeCompare(tag, expected, TAG_SIZE);
        BastionX_SecureZero(macIn.data(), macIn.size());
        BastionX_SecureZero(expected, sizeof(expected));
        if (ok) {
            if (ctLen > 0) std::memcpy(out, pt.data(), ctLen);
            *outLen = ctLen;
            rc = OK;
        } else {
            if (out) BastionX_SecureZero(out, outCap);
            *outLen = 0;
            rc = ERR_AUTH_FAILED;
        }
    }
    if (!pt.empty()) BastionX_SecureZero(pt.data(), pt.size());
    BastionX_SecureZero(prk, sizeof(prk));
    BastionX_SecureZero(sivKey, sizeof(sivKey));
    BastionX_SecureZero(encKey, sizeof(encKey));
    BastionX_SecureZero(commitKey, sizeof(commitKey));
    return rc;
}

} // extern "C"
