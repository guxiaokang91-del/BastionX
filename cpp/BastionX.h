#pragma once

#include <cstddef>
#include <cstdint>

#if defined(_WIN32) || defined(_WIN64)
    #ifdef BASTIONX_EXPORTS
        #define BASTIONX_API __declspec(dllexport)
    #elif defined(BASTIONX_DLL)
        #define BASTIONX_API __declspec(dllimport)
    #else
        #define BASTIONX_API
    #endif
#else
    #define BASTIONX_API
#endif

namespace BastionX {
    constexpr size_t BLOCK_SIZE = 32;
    constexpr size_t KEY_SIZE = 32;
    constexpr size_t NONCE_SIZE = 24;
    constexpr size_t TAG_SIZE = 32;       // 256-bit authentication tag
    constexpr int ROUNDS = 24;
    constexpr size_t HMAC_BLOCK_SIZE = 64;
    constexpr uint32_t RECOMMENDED_PBKDF2_ITERATIONS = 100000;

    // Uniform error codes (no padding/tag distinction oracle)
    constexpr int OK = 0;
    constexpr int ERR_INVALID_ARG = -1;
    constexpr int ERR_BUFFER_TOO_SMALL = -2;
    constexpr int ERR_AUTH_FAILED = -3;
    constexpr int ERR_COUNTER_OVERFLOW = -4;
}

#ifdef __cplusplus
extern "C" {
#endif

// Secure memory zeroing & constant-time compare
BASTIONX_API void BastionX_SecureZero(void* ptr, size_t len);
BASTIONX_API int BastionX_ConstantTimeCompare(const uint8_t* a, const uint8_t* b, size_t len);

// Block cipher (32-byte key, 32-byte block)
BASTIONX_API int BastionX_BlockEncrypt(const uint8_t* key, size_t keyLen,
                                       const uint8_t* plaintext, size_t ptLen,
                                       uint8_t* ciphertext, size_t outCap);

BASTIONX_API int BastionX_BlockDecrypt(const uint8_t* key, size_t keyLen,
                                       const uint8_t* ciphertext, size_t ctLen,
                                       uint8_t* plaintext, size_t outCap);

// CTR mode (24-byte nonce, explicit outCap, 64-bit overflow check)
BASTIONX_API int BastionX_CTRCrypt(const uint8_t* key, size_t keyLen,
                                   const uint8_t* nonce, size_t nonceLen,
                                   const uint8_t* in, size_t inLen,
                                   uint8_t* out, size_t outCap);

// CBC mode (32-byte IV, constant-time PKCS#7, explicit outCap, zero on error)
BASTIONX_API int BastionX_CBCEncrypt(const uint8_t* key, size_t keyLen,
                                     const uint8_t* iv, size_t ivLen,
                                     const uint8_t* plaintext, size_t ptLen,
                                     uint8_t* out, size_t outCap, size_t* outLen);

BASTIONX_API int BastionX_CBCDecrypt(const uint8_t* key, size_t keyLen,
                                     const uint8_t* iv, size_t ivLen,
                                     const uint8_t* ciphertext, size_t ctLen,
                                     uint8_t* out, size_t outCap, size_t* outLen);

// Authenticated CBC-HMAC (Encrypt-then-MAC, 32-byte tag)
BASTIONX_API int BastionX_CBCHMACEncrypt(const uint8_t* key, size_t keyLen,
                                         const uint8_t* iv, size_t ivLen,
                                         const uint8_t* plaintext, size_t ptLen,
                                         uint8_t* out, size_t outCap, size_t* outLen);

BASTIONX_API int BastionX_CBCHMACDecrypt(const uint8_t* key, size_t keyLen,
                                         const uint8_t* iv, size_t ivLen,
                                         const uint8_t* ctWithTag, size_t ctWithTagLen,
                                         uint8_t* out, size_t outCap, size_t* outLen);

// XTS mode (two distinct 32-byte keys, >= 32 bytes data, CTS supported)
BASTIONX_API int BastionX_XTSEncrypt(const uint8_t* key1, size_t key1Len,
                                     const uint8_t* key2, size_t key2Len,
                                     uint64_t sectorNum,
                                     const uint8_t* plaintext, size_t ptLen,
                                     uint8_t* out, size_t outCap);

BASTIONX_API int BastionX_XTSDecrypt(const uint8_t* key1, size_t key1Len,
                                     const uint8_t* key2, size_t key2Len,
                                     uint64_t sectorNum,
                                     const uint8_t* ciphertext, size_t ctLen,
                                     uint8_t* out, size_t outCap);

// Hash-256, XOF, RFC 2104 HMAC
BASTIONX_API int BastionX_Hash(const uint8_t* data, size_t dataLen,
                               uint8_t out[BastionX::BLOCK_SIZE]);

BASTIONX_API int BastionX_XOF(const uint8_t* data, size_t dataLen,
                              uint8_t* out, size_t outLen);

BASTIONX_API int BastionX_HMAC(const uint8_t* key, size_t keyLen,
                               const uint8_t* data, size_t dataLen,
                               uint8_t out[BastionX::BLOCK_SIZE]);

// KDFs: HKDF, PBKDF2, DeriveKey
BASTIONX_API int BastionX_HKDF(const uint8_t* ikm, size_t ikmLen,
                               const uint8_t* salt, size_t saltLen,
                               const uint8_t* info, size_t infoLen,
                               uint8_t* out, size_t outLen);

BASTIONX_API int BastionX_PBKDF2(const uint8_t* password, size_t pwLen,
                                 const uint8_t* salt, size_t saltLen,
                                 uint32_t iterations,
                                 uint8_t* out, size_t outLen);

BASTIONX_API int BastionX_DeriveKey(const uint8_t* context, size_t ctxLen,
                                    const uint8_t* keyMaterial, size_t kmLen,
                                    uint8_t* out, size_t outLen);

// AEAD (Key-Committing Encrypt-then-MAC, 32-byte tag)
BASTIONX_API int BastionX_AEADSeal(const uint8_t* key, size_t keyLen,
                                   const uint8_t* nonce, size_t nonceLen,
                                   const uint8_t* ad, size_t adLen,
                                   const uint8_t* plaintext, size_t ptLen,
                                   uint8_t* out, size_t outCap, size_t* outLen);

BASTIONX_API int BastionX_AEADOpen(const uint8_t* key, size_t keyLen,
                                   const uint8_t* nonce, size_t nonceLen,
                                   const uint8_t* ad, size_t adLen,
                                   const uint8_t* ctWithTag, size_t ctWithTagLen,
                                   uint8_t* out, size_t outCap, size_t* outLen);

// AEAD-SIV (Nonce-Misuse-Resistant AEAD, 32-byte tag)
BASTIONX_API int BastionX_AEADSIVSeal(const uint8_t* key, size_t keyLen,
                                      const uint8_t* nonce, size_t nonceLen,
                                      const uint8_t* ad, size_t adLen,
                                      const uint8_t* plaintext, size_t ptLen,
                                      uint8_t* out, size_t outCap, size_t* outLen);

BASTIONX_API int BastionX_AEADSIVOpen(const uint8_t* key, size_t keyLen,
                                      const uint8_t* nonce, size_t nonceLen,
                                      const uint8_t* ad, size_t adLen,
                                      const uint8_t* ctWithTag, size_t ctWithTagLen,
                                      uint8_t* out, size_t outCap, size_t* outLen);

#ifdef __cplusplus
}
#endif
