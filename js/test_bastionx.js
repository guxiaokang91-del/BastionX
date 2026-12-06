'use strict';

const fs = require('fs');
const path = require('path');
const assert = require('assert');
const BastionX = require('./BastionX.js');

function hexToBytes(hex) {
    const out = new Uint8Array(hex.length / 2);
    for (let i = 0; i < out.length; i++) {
        out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    }
    return out;
}

function bytesToHex(bytes) {
    return Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('');
}

function detBytes(len, seed) {
    const out = new Uint8Array(len);
    let x = seed >>> 0;
    for (let i = 0; i < len; i++) {
        x = (Math.imul(x, 1664525) + 1013904223) >>> 0;
        out[i] = (x >>> 24) & 0xff;
    }
    return out;
}

// 1. Block Cipher
const key1 = detBytes(32, 0x11111111);
const key2 = detBytes(32, 0x22222222);
const blockPlain = detBytes(32, 0x33333333);
const blockCipher = BastionX.blockEncrypt(key1, blockPlain);
const blockDec = BastionX.blockDecrypt(key1, blockCipher);
assert.strictEqual(bytesToHex(blockDec), bytesToHex(blockPlain), 'Block roundtrip failed');
assert.notStrictEqual(bytesToHex(blockCipher), bytesToHex(blockPlain), 'Block cipher identity');

// 2. CTR
const nonce1 = detBytes(24, 0x44444444);
const msg73 = detBytes(73, 0x55555555);
const ctrCipher = BastionX.ctrCrypt(key1, nonce1, msg73);
const ctrDec = BastionX.ctrCrypt(key1, nonce1, ctrCipher);
assert.strictEqual(bytesToHex(ctrDec), bytesToHex(msg73), 'CTR roundtrip failed');

// 3. CBC + Padding Tamper Rejection
const iv1 = detBytes(32, 0x66666666);
const cbcCipher = BastionX.cbcEncrypt(key1, iv1, msg73);
const cbcDec = BastionX.cbcDecrypt(key1, iv1, cbcCipher);
assert.strictEqual(bytesToHex(cbcDec), bytesToHex(msg73), 'CBC roundtrip failed');
const cbcEmpty = BastionX.cbcEncrypt(key1, iv1, new Uint8Array(0));
assert.strictEqual(cbcEmpty.length, 32, 'CBC empty must pad to 32 bytes');
assert.strictEqual(BastionX.cbcDecrypt(key1, iv1, cbcEmpty).length, 0, 'CBC empty roundtrip failed');
const cbcTampered = new Uint8Array(cbcCipher);
cbcTampered[cbcTampered.length - 1] ^= 0x01;
assert.throws(() => BastionX.cbcDecrypt(key1, iv1, cbcTampered), 'CBC tamper should throw');

// 4. CBC-HMAC
const cbcHmacCipher = BastionX.cbcHmacEncrypt(key1, iv1, msg73);
const cbcHmacDec = BastionX.cbcHmacDecrypt(key1, iv1, cbcHmacCipher);
assert.strictEqual(bytesToHex(cbcHmacDec), bytesToHex(msg73), 'CBC-HMAC roundtrip failed');
const cbcHmacBad = new Uint8Array(cbcHmacCipher);
cbcHmacBad[0] ^= 0x80;
assert.throws(() => BastionX.cbcHmacDecrypt(key1, iv1, cbcHmacBad), 'CBC-HMAC tamper should throw');

// 5. XTS (exact blocks & ciphertext stealing + reject key1==key2)
const xts64 = detBytes(64, 0x77777777);
const xts64C = BastionX.xtsEncrypt(key1, key2, 42, xts64);
const xts64D = BastionX.xtsDecrypt(key1, key2, 42, xts64C);
assert.strictEqual(bytesToHex(xts64D), bytesToHex(xts64), 'XTS 64B roundtrip failed');

const xts73C = BastionX.xtsEncrypt(key1, key2, 1337, msg73);
const xts73D = BastionX.xtsDecrypt(key1, key2, 1337, xts73C);
assert.strictEqual(bytesToHex(xts73D), bytesToHex(msg73), 'XTS CTS roundtrip failed');
assert.throws(() => BastionX.xtsEncrypt(key1, key1, 0, xts64), 'XTS identical keys must throw');

// 6. Hash & XOF & HMAC
const hashEmpty = BastionX.hash(new Uint8Array(0));
const hashMsg = BastionX.hash('Hello, BastionX v2.0!');
const hashLong = BastionX.hash(detBytes(100, 0x88888888));
const xofOut = BastionX.xof('Hello, BastionX v2.0!', 64);
const hmacOut = BastionX.hmac(key1, 'Hello, BastionX v2.0!');
const hmacLongKey = BastionX.hmac(detBytes(80, 0x99999999), 'Long key HMAC test');

// 7. HKDF, PBKDF2, DeriveKey
const salt1 = detBytes(16, 0xAAAAAAAA);
const hkdfOut = BastionX.hkdf(key1, salt1, 'bastionx-info', 48);
const pbkdf2Out = BastionX.pbkdf2('user-password', 'random-salt', 100, 32);
const deriveKeyOut = BastionX.deriveKey('my-app-context', key1, 48);

// 8. AEAD (256-bit Key-Committing) + Tamper Rejection
const ad1 = new TextEncoder().encode('associated-header-data');
const aeadOut = BastionX.aeadEncrypt(key1, nonce1, msg73, ad1);
assert.strictEqual(aeadOut.length, msg73.length + 32, 'AEAD tag must be 32 bytes');
const aeadDec = BastionX.aeadDecrypt(key1, nonce1, aeadOut, ad1);
assert.strictEqual(bytesToHex(aeadDec), bytesToHex(msg73), 'AEAD roundtrip failed');
assert.throws(() => BastionX.aeadDecrypt(key1, nonce1, aeadOut, 'wrong-ad'), 'AEAD wrong AD must fail');
const aeadBad = new Uint8Array(aeadOut);
aeadBad[aeadBad.length - 1] ^= 0x01;
assert.throws(() => BastionX.aeadDecrypt(key1, nonce1, aeadBad, ad1), 'AEAD bad tag must fail');

// 9. AEAD-SIV (Nonce-Misuse-Resistant) + Tamper Rejection + Nonce-Reuse Safety Check
const sivOut1 = BastionX.aeadSivEncrypt(key1, nonce1, msg73, ad1);
const sivDec1 = BastionX.aeadSivDecrypt(key1, nonce1, sivOut1, ad1);
assert.strictEqual(bytesToHex(sivDec1), bytesToHex(msg73), 'AEAD-SIV roundtrip failed');
const msg73Alt = new Uint8Array(msg73);
msg73Alt[0] ^= 0x01;
const sivOut2 = BastionX.aeadSivEncrypt(key1, nonce1, msg73Alt, ad1);
// Even with the SAME nonce and 1-bit plaintext diff, SIV ciphertexts must be completely different
let diffBytes = 0;
for (let i = 0; i < msg73.length; i++) if (sivOut1[i] !== sivOut2[i]) diffBytes++;
assert(diffBytes > 60, 'AEAD-SIV must completely randomize ciphertext on nonce reuse with different plaintext');
const sivBad = new Uint8Array(sivOut1);
sivBad[0] ^= 0x01;
assert.throws(() => BastionX.aeadSivDecrypt(key1, nonce1, sivBad, ad1), 'AEAD-SIV tamper must fail');

// Write authoritative cross-platform test vectors
const vectors = {
    version: '2.0',
    block: {
        key: bytesToHex(key1),
        plaintext: bytesToHex(blockPlain),
        ciphertext: bytesToHex(blockCipher),
    },
    ctr: {
        key: bytesToHex(key1),
        nonce: bytesToHex(nonce1),
        plaintext: bytesToHex(msg73),
        ciphertext: bytesToHex(ctrCipher),
    },
    cbc: {
        key: bytesToHex(key1),
        iv: bytesToHex(iv1),
        plaintext: bytesToHex(msg73),
        ciphertext: bytesToHex(cbcCipher),
    },
    cbc_hmac: {
        key: bytesToHex(key1),
        iv: bytesToHex(iv1),
        plaintext: bytesToHex(msg73),
        ciphertext_with_tag: bytesToHex(cbcHmacCipher),
    },
    xts_exact: {
        key1: bytesToHex(key1),
        key2: bytesToHex(key2),
        sector: 42,
        plaintext: bytesToHex(xts64),
        ciphertext: bytesToHex(xts64C),
    },
    xts_cts: {
        key1: bytesToHex(key1),
        key2: bytesToHex(key2),
        sector: 1337,
        plaintext: bytesToHex(msg73),
        ciphertext: bytesToHex(xts73C),
    },
    hash: {
        empty: bytesToHex(hashEmpty),
        hello: bytesToHex(hashMsg),
        long100_input: bytesToHex(detBytes(100, 0x88888888)),
        long100: bytesToHex(hashLong),
    },
    xof: {
        input_utf8: 'Hello, BastionX v2.0!',
        length: 64,
        output: bytesToHex(xofOut),
    },
    hmac: {
        key: bytesToHex(key1),
        message_utf8: 'Hello, BastionX v2.0!',
        output: bytesToHex(hmacOut),
        long_key: bytesToHex(detBytes(80, 0x99999999)),
        long_message_utf8: 'Long key HMAC test',
        long_output: bytesToHex(hmacLongKey),
    },
    hkdf: {
        ikm: bytesToHex(key1),
        salt: bytesToHex(salt1),
        info_utf8: 'bastionx-info',
        length: 48,
        output: bytesToHex(hkdfOut),
    },
    pbkdf2: {
        password_utf8: 'user-password',
        salt_utf8: 'random-salt',
        iterations: 100,
        length: 32,
        output: bytesToHex(pbkdf2Out),
    },
    derive_key: {
        context_utf8: 'my-app-context',
        key_material: bytesToHex(key1),
        length: 48,
        output: bytesToHex(deriveKeyOut),
    },
    aead: {
        key: bytesToHex(key1),
        nonce: bytesToHex(nonce1),
        ad_utf8: 'associated-header-data',
        plaintext: bytesToHex(msg73),
        ciphertext_with_tag: bytesToHex(aeadOut),
    },
    aead_siv: {
        key: bytesToHex(key1),
        nonce: bytesToHex(nonce1),
        ad_utf8: 'associated-header-data',
        plaintext: bytesToHex(msg73),
        ciphertext_with_tag: bytesToHex(sivOut1),
    },
};

const vecDir = path.join(__dirname, '..', 'vectors');
fs.mkdirSync(vecDir, { recursive: true });
const vecPath = path.join(vecDir, 'test_vectors.json');
fs.writeFileSync(vecPath, JSON.stringify(vectors, null, 2) + '\n', 'utf8');

console.log('[JS] All BastionX v2.0 tests PASSED and wrote vectors/test_vectors.json');
