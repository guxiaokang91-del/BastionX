/*
 * BastionX Loader — PHP 8.x C++ Extension for BastionX v2.0 Encrypted PHP Files
 *
 * Hooks zend_compile_file to transparently decrypt and authenticate BXPHP2
 * encrypted .php files in memory (never writing plaintext to disk), then wipes
 * all plaintext buffers immediately after Zend Engine compiles the op_array.
 */

extern "C" {
#ifdef HAVE_CONFIG_H
#include "config.h"
#endif
#include "php.h"
#include "php_ini.h"
#include "ext/standard/info.h"
#include "zend_compile.h"
}

#include "../cpp/BastionX.h"

#include <cstring>
#include <ctime>
#include <fstream>
#include <string>
#include <vector>

#ifndef BXPHP_EMBEDDED_KEY_HEX
/* Replace this at compile time with -DBXPHP_EMBEDDED_KEY_HEX="\"<64-hex-chars>\"" for production */
#define BXPHP_EMBEDDED_KEY_HEX ""
#endif

static constexpr char STUB_PREFIX[] = "<?php /*BXPHP2*/";
static constexpr char MAGIC_MARKER[8] = {'B', 'X', 'P', 'H', 'P', '2', '\0', '\0'};
static constexpr size_t HEADER_SIZE = 8 + 4 + 8 + 24 + 8; // 52 bytes

static zend_op_array* (*orig_compile_file)(zend_file_handle* file_handle, int type) = nullptr;

ZEND_BEGIN_MODULE_GLOBALS(bastionx_loader)
    char* key_hex;
ZEND_END_MODULE_GLOBALS(bastionx_loader)

ZEND_DECLARE_MODULE_GLOBALS(bastionx_loader)

#ifdef ZTS
#define BX_LOADER_G(v) ZEND_MODULE_GLOBALS_ACCESSOR(bastionx_loader, v)
#else
#define BX_LOADER_G(v) (bastionx_loader_globals.v)
#endif

PHP_INI_BEGIN()
    STD_PHP_INI_ENTRY("bastionx_loader.key", "", PHP_INI_SYSTEM, OnUpdateString, key_hex, zend_bastionx_loader_globals, bastionx_loader_globals)
PHP_INI_END()

static bool decode_hex_key(const char* hex, uint8_t out[BastionX::KEY_SIZE]) {
    if (!hex || std::strlen(hex) != 64) return false;
    auto hexVal = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (size_t i = 0; i < BastionX::KEY_SIZE; ++i) {
        int hi = hexVal(hex[i * 2]);
        int lo = hexVal(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0) return false;
        out[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    return true;
}

static uint32_t read_le32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

static uint64_t read_le64(const uint8_t* p) {
    return static_cast<uint64_t>(read_le32(p)) |
           (static_cast<uint64_t>(read_le32(p + 4)) << 32);
}

static bool resolve_loader_key(uint8_t keyOut[BastionX::KEY_SIZE]) {
    // 1. Prefer compile-time embedded key (most secure for production builds)
    if (std::strlen(BXPHP_EMBEDDED_KEY_HEX) == 64 && decode_hex_key(BXPHP_EMBEDDED_KEY_HEX, keyOut)) {
        return true;
    }
    // 2. Fallback to php.ini setting bastionx_loader.key (PHP_INI_SYSTEM)
    const char* iniKey = BX_LOADER_G(key_hex);
    if (iniKey && decode_hex_key(iniKey, keyOut)) {
        return true;
    }
    return false;
}

static zend_op_array* bx_compile_file(zend_file_handle* file_handle, int type) {
    if (!file_handle || !file_handle->filename) {
        return orig_compile_file(file_handle, type);
    }

    const char* fname = ZSTR_VAL(file_handle->filename);
    if (!fname || fname[0] == '\0') {
        return orig_compile_file(file_handle, type);
    }

    // Quick peek to avoid overhead on normal unencrypted PHP files
    std::ifstream ifs(fname, std::ios::binary);
    if (!ifs) {
        return orig_compile_file(file_handle, type);
    }

    char prefix[sizeof(STUB_PREFIX) - 1];
    ifs.read(prefix, sizeof(prefix));
    if (static_cast<size_t>(ifs.gcount()) < sizeof(prefix) ||
        std::memcmp(prefix, STUB_PREFIX, sizeof(prefix)) != 0) {
        return orig_compile_file(file_handle, type);
    }

    // Read full encrypted file
    ifs.seekg(0, std::ios::end);
    std::streamoff fileSize = ifs.tellg();
    if (fileSize <= 0 || fileSize > 64 * 1024 * 1024) {
        zend_error(E_ERROR, "BastionX Loader: invalid encrypted file size");
        return nullptr;
    }
    ifs.seekg(0, std::ios::beg);
    std::vector<uint8_t> raw(static_cast<size_t>(fileSize));
    ifs.read(reinterpret_cast<char*>(raw.data()), fileSize);
    ifs.close();

    // Locate MAGIC_MARKER after __halt_compiler();
    size_t markerPos = std::string::npos;
    for (size_t i = sizeof(prefix); i + sizeof(MAGIC_MARKER) <= raw.size(); ++i) {
        if (std::memcmp(raw.data() + i, MAGIC_MARKER, sizeof(MAGIC_MARKER)) == 0) {
            markerPos = i;
            break;
        }
    }
    if (markerPos == std::string::npos || raw.size() - markerPos < HEADER_SIZE + BastionX::TAG_SIZE) {
        zend_error(E_ERROR, "BastionX Loader: corrupted encrypted PHP header");
        return nullptr;
    }

    const uint8_t* hdr = raw.data() + markerPos;
    // Header layout: magic[8] | flags[4] | expire_ts[8] | nonce[24] | orig_len[8]
    uint64_t expireTs = read_le64(hdr + 12);
    const uint8_t* nonce = hdr + 20;
    uint64_t origLen = read_le64(hdr + 44);
    const uint8_t* ctAndTag = hdr + HEADER_SIZE;
    size_t ctAndTagLen = raw.size() - (markerPos + HEADER_SIZE);

    if (ctAndTagLen != origLen + BastionX::TAG_SIZE) {
        zend_error(E_ERROR, "BastionX Loader: payload length mismatch");
        return nullptr;
    }

    if (expireTs != 0 && static_cast<uint64_t>(std::time(nullptr)) > expireTs) {
        zend_error(E_ERROR, "BastionX Loader: encrypted PHP file has expired");
        return nullptr;
    }

    uint8_t key[BastionX::KEY_SIZE];
    if (!resolve_loader_key(key)) {
        zend_error(E_ERROR, "BastionX Loader: missing valid 64-hex-char decryption key");
        return nullptr;
    }

    // Build AD = magic[8] || flags[4] || expire_ts[8] || orig_len[8] (28 bytes)
    uint8_t ad[28];
    std::memcpy(ad, hdr, 20);
    std::memcpy(ad + 20, hdr + 44, 8);

    std::vector<uint8_t> plain(static_cast<size_t>(origLen));
    size_t outLen = 0;
    int rc = BastionX_AEADSIVOpen(
        key, BastionX::KEY_SIZE,
        nonce, BastionX::NONCE_SIZE,
        ad, sizeof(ad),
        ctAndTag, ctAndTagLen,
        plain.data(), plain.size(), &outLen
    );
    BastionX_SecureZero(key, sizeof(key));

    if (rc != BastionX::OK || outLen != origLen) {
        if (!plain.empty()) BastionX_SecureZero(plain.data(), plain.size());
        zend_error(E_ERROR, "BastionX Loader: authentication/decryption failed");
        return nullptr;
    }

    // Compile decrypted PHP source directly from memory
#if PHP_VERSION_ID >= 80200
    zend_string* zcode = zend_string_init(reinterpret_cast<const char*>(plain.data()), outLen, 0);
    if (!plain.empty()) BastionX_SecureZero(plain.data(), plain.size());
    zend_op_array* op_array = zend_compile_string(zcode, fname, ZEND_COMPILE_POSITION_AT_SHEBANG);
#else
    size_t offset = 0;
    if (outLen >= 3 && plain[0] == 0xEF && plain[1] == 0xBB && plain[2] == 0xBF) {
        offset = 3;
    }
    std::string code;
    if (outLen - offset >= 5 && std::memcmp(plain.data() + offset, "<?php", 5) == 0 &&
        (outLen - offset == 5 || plain[offset + 5] == ' ' || plain[offset + 5] == '\t' ||
         plain[offset + 5] == '\r' || plain[offset + 5] == '\n')) {
        offset += 5;
        code.assign(reinterpret_cast<const char*>(plain.data() + offset), outLen - offset);
    } else {
        code.reserve(2 + (outLen - offset));
        code.append("?>");
        code.append(reinterpret_cast<const char*>(plain.data() + offset), outLen - offset);
    }
    if (!plain.empty()) BastionX_SecureZero(plain.data(), plain.size());
    zend_string* zcode = zend_string_init(code.data(), code.size(), 0);
    if (!code.empty()) BastionX_SecureZero(&code[0], code.size());
    zend_op_array* op_array = zend_compile_string(zcode, fname);
#endif

    // Wipe zend_string buffer before releasing
    BastionX_SecureZero(ZSTR_VAL(zcode), ZSTR_LEN(zcode));
    zend_string_release(zcode);

    if (op_array && !file_handle->opened_path) {
        file_handle->opened_path = zend_string_copy(file_handle->filename);
    }

    return op_array;
}

static PHP_GINIT_FUNCTION(bastionx_loader) {
    bastionx_loader_globals->key_hex = nullptr;
}

static PHP_MINIT_FUNCTION(bastionx_loader) {
    REGISTER_INI_ENTRIES();
    orig_compile_file = zend_compile_file;
    zend_compile_file = bx_compile_file;
    return SUCCESS;
}

static PHP_MSHUTDOWN_FUNCTION(bastionx_loader) {
    if (orig_compile_file) {
        zend_compile_file = orig_compile_file;
        orig_compile_file = nullptr;
    }
    UNREGISTER_INI_ENTRIES();
    return SUCCESS;
}

static PHP_MINFO_FUNCTION(bastionx_loader) {
    php_info_print_table_start();
    php_info_print_table_header(2, "BastionX Loader", "enabled");
    php_info_print_table_row(2, "Version", "2.0.0");
    php_info_print_table_row(2, "Cipher", "BastionX v2.0 AEAD-SIV (24-round, 256-bit key & tag)");
    php_info_print_table_end();
}

zend_module_entry bastionx_loader_module_entry = {
    STANDARD_MODULE_HEADER,
    "bastionx_loader",
    nullptr,
    PHP_MINIT(bastionx_loader),
    PHP_MSHUTDOWN(bastionx_loader),
    nullptr,
    nullptr,
    PHP_MINFO(bastionx_loader),
    "2.0.0",
    PHP_MODULE_GLOBALS(bastionx_loader),
    PHP_GINIT(bastionx_loader),
    nullptr,
    nullptr,
    STANDARD_MODULE_PROPERTIES_EX
};

#ifdef COMPILE_DL_BASTIONX_LOADER
extern "C" {
ZEND_GET_MODULE(bastionx_loader)
}
#endif
