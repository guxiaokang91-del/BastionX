// BastionX v2.0 — 加强加密跨平台对称密码算法库 (JavaScript UMD: Browser + Node.js)
(function (root, factory) {
    if (typeof module === 'object' && module.exports) {
        module.exports = factory();
    } else {
        root.BastionX = factory();
    }
}(typeof self !== 'undefined' ? self : this, function () {
    'use strict';

    const BLOCK_SIZE = 32;
    const KEY_SIZE = 32;
    const NONCE_SIZE = 24;
    const TAG_SIZE = 32; // 256-bit authentication tag
    const ROUNDS = 24;
    const ROUND_KEY_WORDS = (ROUNDS + 2) * 8; // 208 uint32 words
    const HMAC_BLOCK_SIZE = 64;
    const RECOMMENDED_PBKDF2_ITERATIONS = 100000;

    // Rotation constants
    const GM_R1 = 13, GM_R2 = 19, GM_R3 = 23, GM_R4 = 29;
    const GM_R5 = 7,  GM_R6 = 11, GM_R7 = 5,  GM_R8 = 15, GM_R9 = 17;
    const HM_R1 = 9,  HM_R2 = 17, HM_R3 = 21, HM_R4 = 27;
    const HM_R5 = 3,  HM_R6 = 11, HM_R7 = 7,  HM_R8 = 13, HM_R9 = 25;

    const ARX_INIT_STATE = new Uint32Array([
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ]);

    const XOF_NONCE = new TextEncoder().encode('BastionX-v2-XOF-Nonce000'); // 24 bytes
    const DK_PREFIX = new TextEncoder().encode('BastionX-v2-DeriveKey\0');
    const DK_EXPAND_INFO = new TextEncoder().encode('BastionX-v2-DK-Expand');
    const AEAD_ENC_INFO = new TextEncoder().encode('BastionX-v2-AEAD-Enc');
    const AEAD_MAC_INFO = new TextEncoder().encode('BastionX-v2-AEAD-Mac');
    const AEAD_COMMIT_INFO = new TextEncoder().encode('BastionX-v2-AEAD-Commit');
    const SIV_MAC_INFO = new TextEncoder().encode('BastionX-v2-SIV-Mac');
    const SIV_ENC_INFO = new TextEncoder().encode('BastionX-v2-SIV-Enc');
    const SIV_COMMIT_INFO = new TextEncoder().encode('BastionX-v2-SIV-Commit');
    const CBCHMAC_ENC_INFO = new TextEncoder().encode('BastionX-v2-CBCHMAC-Enc');
    const CBCHMAC_MAC_INFO = new TextEncoder().encode('BastionX-v2-CBCHMAC-Mac');

    // Exact pi hex digits for RC[0..23][0..7] + FINAL_CONST[0..7]
    const PI_HEX =
        '243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89' +
        '452821E638D01377BE5466CF34E90C6CC0AC29B7C97C50DD3F84D5B5B5470917' +
        '9216D5D98979FB1BD1310BA698DFB5AC2FFD72DBD01ADFB7B8E1AFED6A267E96' +
        'BA7C9045F12C7F9924A19947B3916CF70801F2E2858EFC16636920D871574E69' +
        'A458FEA3F4933D7E0D95748F728EB658718BCD5882154AEE7B54A41DC25A59B5' +
        '9C30D5392AF26013C5D1B023286085F0CA417918B8DB38EF8E79DCB0603A180E' +
        '6C9E0E8BB01E8A3ED71577C1BD314B2778AF2FDA55605C60E65525F3AA55AB94' +
        '5748986263E8144055CA396A2AAB10B6B4CC5C341141E8CEA15486AF7C72E993' +
        'B3EE1411636FBC2A2BA9C55D741831F6CE5C3E169B87931EAFD6BA336C24CF5C' +
        '7A325381289586773B8F48986B4BB9AFC4BFE81B6628219361D809CCFB21A991' +
        '487CAC605DEC8032EF845D5DE98575B1DC262302EB651B8823893E81D396ACC5' +
        '0F6D6FF383F442392E0B4482A484200469C8F04A9E1F9B5E21C66842F6E96C9A' +
        '670C9C61ABD388F06A51A0D2D8542F68960FA728AB5133A36EEF0B6C137A3BE4' +
        'BA3BF0507EFB2A98A1F1651D39AF017666CA593E82430E888CEE8619456F9FB4' +
        '7D84A5C33B8B5EBEE06F75D885C12073401A449F56C16AA64ED3AA62363F7706' +
        '1BFEDF72429B023D37D0D724D00A1248DB0FEAD349F1C09B075372C980991B7B' +
        '25D479D8F6E8DEF7E3FE501AB6794C3B976CE0BD04C006BAC1A94FB6409F60C4' +
        '5E5C9EC2196A246368FB6FAF3E6C53B51339B2EB3B52EC6F6DFC511F9B30952C' +
        'CC814544AF5EBD09BEE3D004DE334AFD660F2807192E4BB3C0CBA85745C8740F' +
        'D20B5F39B9D3FBDB5579C0BD1A60320AD6A100C6402C7279679F25FEFB1FA3CC' +
        '8EA5E9F8DB3222F83C7516DFFD616B152F501EC8AD0552AB323DB5FAFD238760' +
        '53317B483E00DF829E5C57BBCA6F8CA01A87562EDF1769DBD542A8F6287EFFC3' +
        'AC6732C68C4F5573695B27B0BBCA58C8E1FFA35DB8F011A010FA3D98FD2183B8' +
        '4AFCB56C2DD1D35B9A53E479B6F84565D28E49BC4BFB9790E1DDF2DAA4CB7E33' +
        '62FB1341CEE4C6E8EF20CADA36774C01D07E9EFE2BF11FB495DBDA4DAE909198';

    const RC = [];
    for (let r = 0; r < ROUNDS; r++) {
        const row = new Uint32Array(8);
        for (let j = 0; j < 8; j++) {
            const off = (r * 8 + j) * 8;
            row[j] = parseInt(PI_HEX.slice(off, off + 8), 16) >>> 0;
        }
        RC.push(row);
    }
    const FINAL_CONST = new Uint32Array(8);
    for (let j = 0; j < 8; j++) {
        const off = (ROUNDS * 8 + j) * 8;
        FINAL_CONST[j] = parseInt(PI_HEX.slice(off, off + 8), 16) >>> 0;
    }

    // Utility functions
    function toBytesStrict(x, name) {
        if (typeof x === 'string') return new TextEncoder().encode(x);
        if (x instanceof Uint8Array) return x;
        throw new TypeError(`${name} must be a Uint8Array or string`);
    }

    function requireSafeInt(value, name, min, max) {
        if (!Number.isSafeInteger(value) || value < min || (max !== undefined && value > max)) {
            throw new RangeError(`${name} out of valid range`);
        }
        return value;
    }

    function wipe(...arrs) {
        for (const a of arrs) {
            if (a && typeof a.fill === 'function') a.fill(0);
        }
    }

    function rotr32(x, r) { return ((x >>> r) | (x << (32 - r))) >>> 0; }
    function rotl32(x, r) { return ((x << r) | (x >>> (32 - r))) >>> 0; }

    function readU32LE(buf, off) {
        return (buf[off] | (buf[off + 1] << 8) | (buf[off + 2] << 16) | (buf[off + 3] << 24)) >>> 0;
    }

    function writeU32LE(buf, off, v) {
        buf[off] = v & 0xff;
        buf[off + 1] = (v >>> 8) & 0xff;
        buf[off + 2] = (v >>> 16) & 0xff;
        buf[off + 3] = (v >>> 24) & 0xff;
    }

    function writeU64LE(buf, off, v) {
        const bn = BigInt(v);
        writeU32LE(buf, off, Number(bn & 0xffffffffn));
        writeU32LE(buf, off + 4, Number((bn >> 32n) & 0xffffffffn));
    }

    function constantTimeCompare(a, b) {
        const n = Math.max(a.length, b.length);
        let diff = a.length ^ b.length;
        for (let i = 0; i < n; i++) {
            const x = i < a.length ? a[i] : 0;
            const y = i < b.length ? b[i] : 0;
            diff |= x ^ y;
        }
        return diff === 0;
    }

    function concatBytes(...parts) {
        let total = 0;
        for (const p of parts) total += p.length;
        const out = new Uint8Array(total);
        let pos = 0;
        for (const p of parts) {
            out.set(p, pos);
            pos += p.length;
        }
        return out;
    }

    // 4 independent GF(2^8) S-boxes for bijective key schedule
    function gf8Mul(a, b, poly) {
        let res = 0;
        for (let i = 0; i < 8; i++) {
            const mask = -(b & 1);
            res ^= (a & mask);
            const carry = -((a >>> 7) & 1);
            a = ((a << 1) & 0xff) ^ (poly & carry);
            b >>>= 1;
        }
        return res & 0xff;
    }

    function gf8Inv(a, poly) {
        if (a === 0) return 0;
        let res = 1;
        let base = a;
        for (let exp = 254; exp > 0; exp >>>= 1) {
            if (exp & 1) res = gf8Mul(res, base, poly);
            base = gf8Mul(base, base, poly);
        }
        return res;
    }

    function parity8(v) {
        v ^= v >>> 4;
        v ^= v >>> 2;
        v ^= v >>> 1;
        return v & 1;
    }

    function buildSbox(poly, rows, c) {
        const sb = new Uint8Array(256);
        for (let x = 0; x < 256; x++) {
            const inv = gf8Inv(x, poly);
            let out = 0;
            for (let bit = 0; bit < 8; bit++) {
                out |= (parity8(inv & rows[bit]) << bit);
            }
            sb[x] = (out ^ c) & 0xff;
        }
        return sb;
    }

    const SBOX0 = buildSbox(0x2D, [0xBA, 0xDC, 0x6E, 0x37, 0x9B, 0xCD, 0x67, 0xB1], 0xAD);
    const SBOX1 = buildSbox(0x1B, [0xF1, 0xE3, 0xC7, 0x8F, 0x1F, 0x3E, 0x7C, 0xF8], 0x63);
    const SBOX2 = buildSbox(0x1D, [0xD5, 0xAB, 0x57, 0xAE, 0x5D, 0xBA, 0x75, 0xEA], 0x9B);
    const SBOX3 = buildSbox(0x2B, [0xE5, 0xCB, 0x97, 0x2F, 0x5E, 0xBC, 0x79, 0xF2], 0x53);

    function sboxWordApply32(x) {
        return (
            SBOX0[x & 0xff] |
            (SBOX1[(x >>> 8) & 0xff] << 8) |
            (SBOX2[(x >>> 16) & 0xff] << 16) |
            (SBOX3[(x >>> 24) & 0xff] << 24)
        ) >>> 0;
    }

    // Core ARX Mixing functions
    function mixChannel(s, i0, i2, i4, i6, r1, r2, r3, r4, r5, r6, r7, r8, r9) {
        let a = s[i0], b = s[i2], c = s[i4], d = s[i6];
        a = (a + rotr32(b, r5)) >>> 0;
        d = rotr32((d ^ a) >>> 0, r1);
        c = (c + rotr32(d, r6)) >>> 0;
        b = rotr32((b ^ c) >>> 0, r2);
        a = (a ^ rotr32(c, r9)) >>> 0;
        a = (a + rotr32(b, r7)) >>> 0;
        d = rotr32((d ^ a) >>> 0, r3);
        c = (c + rotr32(d, r8)) >>> 0;
        b = rotr32((b ^ c) >>> 0, r4);
        s[i0] = a; s[i2] = b; s[i4] = c; s[i6] = d;
    }

    function invMixChannel(s, i0, i2, i4, i6, r1, r2, r3, r4, r5, r6, r7, r8, r9) {
        let a = s[i0], b = s[i2], c = s[i4], d = s[i6];
        b = (rotl32(b, r4) ^ c) >>> 0;
        c = (c - rotr32(d, r8)) >>> 0;
        d = (rotl32(d, r3) ^ a) >>> 0;
        a = (a - rotr32(b, r7)) >>> 0;
        a = (a ^ rotr32(c, r9)) >>> 0;
        b = (rotl32(b, r2) ^ c) >>> 0;
        c = (c - rotr32(d, r6)) >>> 0;
        d = (rotl32(d, r1) ^ a) >>> 0;
        a = (a - rotr32(b, r5)) >>> 0;
        s[i0] = a; s[i2] = b; s[i4] = c; s[i6] = d;
    }

    function gMix(s) {
        mixChannel(s, 0, 2, 4, 6, GM_R1, GM_R2, GM_R3, GM_R4, GM_R5, GM_R6, GM_R7, GM_R8, GM_R9);
        mixChannel(s, 1, 3, 5, 7, GM_R1, GM_R2, GM_R3, GM_R4, GM_R5, GM_R6, GM_R7, GM_R8, GM_R9);
    }

    function invGMix(s) {
        invMixChannel(s, 0, 2, 4, 6, GM_R1, GM_R2, GM_R3, GM_R4, GM_R5, GM_R6, GM_R7, GM_R8, GM_R9);
        invMixChannel(s, 1, 3, 5, 7, GM_R1, GM_R2, GM_R3, GM_R4, GM_R5, GM_R6, GM_R7, GM_R8, GM_R9);
    }

    function hMix(s) {
        mixChannel(s, 0, 2, 4, 6, HM_R1, HM_R2, HM_R3, HM_R4, HM_R5, HM_R6, HM_R7, HM_R8, HM_R9);
        mixChannel(s, 1, 3, 5, 7, HM_R1, HM_R2, HM_R3, HM_R4, HM_R5, HM_R6, HM_R7, HM_R8, HM_R9);
    }

    function invHMix(s) {
        invMixChannel(s, 0, 2, 4, 6, HM_R1, HM_R2, HM_R3, HM_R4, HM_R5, HM_R6, HM_R7, HM_R8, HM_R9);
        invMixChannel(s, 1, 3, 5, 7, HM_R1, HM_R2, HM_R3, HM_R4, HM_R5, HM_R6, HM_R7, HM_R8, HM_R9);
    }

    function crossMix(s) {
        s[0] = (s[0] ^ rotr32(s[1], 7)) >>> 0;
        s[2] = (s[2] ^ rotr32(s[3], 11)) >>> 0;
        s[4] = (s[4] ^ rotr32(s[5], 19)) >>> 0;
        s[6] = (s[6] ^ rotr32(s[7], 23)) >>> 0;
        s[1] = (s[1] + rotr32(s[2], 5)) >>> 0;
        s[3] = (s[3] + rotr32(s[4], 13)) >>> 0;
        s[5] = (s[5] + rotr32(s[6], 17)) >>> 0;
        s[7] = (s[7] + rotr32(s[0], 29)) >>> 0;
    }

    function invCrossMix(s) {
        s[7] = (s[7] - rotr32(s[0], 29)) >>> 0;
        s[5] = (s[5] - rotr32(s[6], 17)) >>> 0;
        s[3] = (s[3] - rotr32(s[4], 13)) >>> 0;
        s[1] = (s[1] - rotr32(s[2], 5)) >>> 0;
        s[6] = (s[6] ^ rotr32(s[7], 23)) >>> 0;
        s[4] = (s[4] ^ rotr32(s[5], 19)) >>> 0;
        s[2] = (s[2] ^ rotr32(s[3], 11)) >>> 0;
        s[0] = (s[0] ^ rotr32(s[1], 7)) >>> 0;
    }

    function shiftRows(s) {
        const t = s[0];
        s[0] = s[2]; s[2] = s[7]; s[7] = s[1]; s[1] = s[5];
        s[5] = s[4]; s[4] = s[3]; s[3] = s[6]; s[6] = t;
    }

    function invShiftRows(s) {
        const t = s[0];
        s[0] = s[6]; s[6] = s[3]; s[3] = s[4]; s[4] = s[5];
        s[5] = s[1]; s[1] = s[7]; s[7] = s[2]; s[2] = t;
    }

    // Bijective Key Schedule
    function expandKey(keyBytes) {
        if (keyBytes.length !== KEY_SIZE) {
            throw new RangeError('Key must be exactly 32 bytes');
        }
        const w = new Uint32Array(ROUND_KEY_WORDS);
        const ks = new Uint32Array(8);
        for (let j = 0; j < 8; j++) {
            ks[j] = readU32LE(keyBytes, j * 4);
            w[j] = ks[j];
        }
        for (let step = 1; step <= ROUNDS + 1; step++) {
            const rcRow = RC[(step - 1) % ROUNDS];
            const stepMul = Math.imul(step, 0x9E3779B9) >>> 0;
            for (let j = 0; j < 8; j++) {
                ks[j] = (ks[j] ^ ((rcRow[j] + stepMul) >>> 0)) >>> 0;
            }
            for (let j = 0; j < 8; j++) {
                ks[j] = sboxWordApply32(ks[j]);
            }
            gMix(ks); crossMix(ks); shiftRows(ks);
            hMix(ks); crossMix(ks); shiftRows(ks);
            const base = step * 8;
            for (let j = 0; j < 8; j++) {
                w[base + j] = ks[j];
            }
        }
        wipe(ks);
        return w;
    }

    function encryptBlockRaw(w, input, inOff, output, outOff) {
        const s = new Uint32Array(8);
        for (let i = 0; i < 8; i++) {
            s[i] = (readU32LE(input, inOff + i * 4) ^ w[i]) >>> 0;
        }
        for (let r = 0; r < ROUNDS; r++) {
            if ((r & 1) === 0) gMix(s); else hMix(s);
            crossMix(s);
            shiftRows(s);
            const base = 8 + r * 8;
            if ((r & 1) === 0) {
                for (let i = 0; i < 8; i++) s[i] = (s[i] ^ w[base + i]) >>> 0;
            } else {
                for (let i = 0; i < 8; i++) s[i] = (s[i] + w[base + i]) >>> 0;
            }
        }
        const outBase = (ROUNDS + 1) * 8;
        for (let i = 0; i < 8; i++) {
            writeU32LE(output, outOff + i * 4, (s[i] ^ w[outBase + i]) >>> 0);
        }
        wipe(s);
    }

    function decryptBlockRaw(w, input, inOff, output, outOff) {
        const s = new Uint32Array(8);
        const outBase = (ROUNDS + 1) * 8;
        for (let i = 0; i < 8; i++) {
            s[i] = (readU32LE(input, inOff + i * 4) ^ w[outBase + i]) >>> 0;
        }
        for (let r = ROUNDS - 1; r >= 0; r--) {
            const base = 8 + r * 8;
            if ((r & 1) === 0) {
                for (let i = 0; i < 8; i++) s[i] = (s[i] ^ w[base + i]) >>> 0;
            } else {
                for (let i = 0; i < 8; i++) s[i] = (s[i] - w[base + i]) >>> 0;
            }
            invShiftRows(s);
            invCrossMix(s);
            if ((r & 1) === 0) invGMix(s); else invHMix(s);
        }
        for (let i = 0; i < 8; i++) {
            writeU32LE(output, outOff + i * 4, (s[i] ^ w[i]) >>> 0);
        }
        wipe(s);
    }

    // 1. Block Cipher API
    function blockEncrypt(key, plaintext) {
        const k = toBytesStrict(key, 'key');
        const p = toBytesStrict(plaintext, 'plaintext');
        if (p.length !== BLOCK_SIZE) throw new RangeError('Plaintext block must be 32 bytes');
        const w = expandKey(k);
        const out = new Uint8Array(BLOCK_SIZE);
        try {
            encryptBlockRaw(w, p, 0, out, 0);
            return out;
        } finally {
            wipe(w);
        }
    }

    function blockDecrypt(key, ciphertext) {
        const k = toBytesStrict(key, 'key');
        const c = toBytesStrict(ciphertext, 'ciphertext');
        if (c.length !== BLOCK_SIZE) throw new RangeError('Ciphertext block must be 32 bytes');
        const w = expandKey(k);
        const out = new Uint8Array(BLOCK_SIZE);
        try {
            decryptBlockRaw(w, c, 0, out, 0);
            return out;
        } finally {
            wipe(w);
        }
    }

    // 2. CTR Mode (with 64-bit counter overflow check)
    function ctrCryptWithExpandedKey(w, nonce, data) {
        if (nonce.length !== NONCE_SIZE) throw new RangeError('Nonce must be 24 bytes');
        const out = new Uint8Array(data.length);
        const counterBlock = new Uint8Array(BLOCK_SIZE);
        const keystream = new Uint8Array(BLOCK_SIZE);
        counterBlock.set(nonce, 0);
        let counter = 0n;
        const MAX_U64 = 0xffffffffffffffffn;
        try {
            let offset = 0;
            while (offset < data.length) {
                writeU64LE(counterBlock, 24, counter);
                encryptBlockRaw(w, counterBlock, 0, keystream, 0);
                const chunk = Math.min(BLOCK_SIZE, data.length - offset);
                for (let i = 0; i < chunk; i++) {
                    out[offset + i] = data[offset + i] ^ keystream[i];
                }
                offset += chunk;
                if (offset < data.length) {
                    if (counter === MAX_U64) {
                        wipe(out);
                        throw new RangeError('CTR 64-bit counter overflow');
                    }
                    counter += 1n;
                }
            }
            return out;
        } finally {
            wipe(counterBlock, keystream);
        }
    }

    function ctrCrypt(key, nonce, data) {
        const k = toBytesStrict(key, 'key');
        const n = toBytesStrict(nonce, 'nonce');
        const d = toBytesStrict(data, 'data');
        const w = expandKey(k);
        try {
            return ctrCryptWithExpandedKey(w, n, d);
        } finally {
            wipe(w);
        }
    }

    // 3. CBC Mode (Constant-time PKCS#7 unpadding + zero on error)
    function cbcEncrypt(key, iv, plaintext) {
        const k = toBytesStrict(key, 'key');
        const ivb = toBytesStrict(iv, 'iv');
        const p = toBytesStrict(plaintext, 'plaintext');
        if (ivb.length !== BLOCK_SIZE) throw new RangeError('IV must be 32 bytes');
        const padLen = BLOCK_SIZE - (p.length % BLOCK_SIZE);
        const totalLen = p.length + padLen;
        const out = new Uint8Array(totalLen);
        const w = expandKey(k);
        const prev = new Uint8Array(ivb);
        const block = new Uint8Array(BLOCK_SIZE);
        try {
            for (let off = 0; off < totalLen; off += BLOCK_SIZE) {
                for (let i = 0; i < BLOCK_SIZE; i++) {
                    const idx = off + i;
                    const pb = idx < p.length ? p[idx] : padLen;
                    block[i] = pb ^ prev[i];
                }
                encryptBlockRaw(w, block, 0, out, off);
                prev.set(out.subarray(off, off + BLOCK_SIZE));
            }
            return out;
        } finally {
            wipe(w, prev, block);
        }
    }

    function cbcDecrypt(key, iv, ciphertext) {
        const k = toBytesStrict(key, 'key');
        const ivb = toBytesStrict(iv, 'iv');
        const c = toBytesStrict(ciphertext, 'ciphertext');
        if (ivb.length !== BLOCK_SIZE) throw new RangeError('IV must be 32 bytes');
        if (c.length === 0 || (c.length % BLOCK_SIZE) !== 0) {
            throw new Error('BastionX authentication/decryption failed');
        }
        const w = expandKey(k);
        const out = new Uint8Array(c.length);
        const prev = new Uint8Array(ivb);
        const dec = new Uint8Array(BLOCK_SIZE);
        try {
            for (let off = 0; off < c.length; off += BLOCK_SIZE) {
                decryptBlockRaw(w, c, off, dec, 0);
                for (let i = 0; i < BLOCK_SIZE; i++) {
                    out[off + i] = dec[i] ^ prev[i];
                }
                prev.set(c.subarray(off, off + BLOCK_SIZE));
            }
            // Constant-time PKCS#7 validation over the entire last block
            const lastOff = out.length - BLOCK_SIZE;
            const padLen = out[out.length - 1];
            // valid if 1 <= padLen <= BLOCK_SIZE
            let bad = ((padLen - 1) >>> 31) | ((BLOCK_SIZE - padLen) >>> 31);
            for (let i = 0; i < BLOCK_SIZE; i++) {
                const distFromEnd = BLOCK_SIZE - i; // 32 down to 1
                // inPad = 1 if distFromEnd <= padLen else 0
                const inPad = ((distFromEnd - padLen - 1) >>> 31) & 1;
                bad |= (out[lastOff + i] ^ padLen) & (-inPad);
            }
            if (bad !== 0) {
                wipe(out);
                throw new Error('BastionX authentication/decryption failed');
            }
            const res = out.slice(0, out.length - padLen);
            wipe(out);
            return res;
        } finally {
            wipe(w, prev, dec);
        }
    }

    // 4. XTS Mode (branchless GF(2^256) mul2 + key1 != key2 check)
    function gfMul2_256(tweak) {
        const carry = (tweak[0] >>> 7) & 1;
        for (let i = 0; i < 31; i++) {
            tweak[i] = ((tweak[i] << 1) | (tweak[i + 1] >>> 7)) & 0xff;
        }
        tweak[31] = (tweak[31] << 1) & 0xff;
        const mask = (-carry) & 0xff;
        tweak[30] ^= 0x04 & mask;
        tweak[31] ^= 0x25 & mask;
    }

    function generateXTSTweak(w2, sectorNum) {
        const tweakIn = new Uint8Array(BLOCK_SIZE);
        writeU64LE(tweakIn, 24, BigInt(sectorNum));
        const tweak = new Uint8Array(BLOCK_SIZE);
        encryptBlockRaw(w2, tweakIn, 0, tweak, 0);
        wipe(tweakIn);
        return tweak;
    }

    function xtsEncrypt(key1, key2, sectorNum, plaintext) {
        const k1 = toBytesStrict(key1, 'key1');
        const k2 = toBytesStrict(key2, 'key2');
        const p = toBytesStrict(plaintext, 'plaintext');
        if (k1.length !== KEY_SIZE || k2.length !== KEY_SIZE) {
            throw new RangeError('XTS keys must each be 32 bytes');
        }
        if (constantTimeCompare(k1, k2)) {
            throw new Error('XTS key1 and key2 must not be identical');
        }
        if (p.length < BLOCK_SIZE) {
            throw new RangeError('XTS data must be at least 32 bytes');
        }
        const w1 = expandKey(k1);
        const w2 = expandKey(k2);
        const tweak = generateXTSTweak(w2, sectorNum);
        const out = new Uint8Array(p.length);
        const tmp = new Uint8Array(BLOCK_SIZE);
        const enc = new Uint8Array(BLOCK_SIZE);
        try {
            const fullBlocks = Math.floor(p.length / BLOCK_SIZE);
            const rem = p.length % BLOCK_SIZE;
            if (rem === 0) {
                for (let b = 0; b < fullBlocks; b++) {
                    const off = b * BLOCK_SIZE;
                    for (let i = 0; i < BLOCK_SIZE; i++) tmp[i] = p[off + i] ^ tweak[i];
                    encryptBlockRaw(w1, tmp, 0, enc, 0);
                    for (let i = 0; i < BLOCK_SIZE; i++) out[off + i] = enc[i] ^ tweak[i];
                    gfMul2_256(tweak);
                }
            } else {
                for (let b = 0; b < fullBlocks - 1; b++) {
                    const off = b * BLOCK_SIZE;
                    for (let i = 0; i < BLOCK_SIZE; i++) tmp[i] = p[off + i] ^ tweak[i];
                    encryptBlockRaw(w1, tmp, 0, enc, 0);
                    for (let i = 0; i < BLOCK_SIZE; i++) out[off + i] = enc[i] ^ tweak[i];
                    gfMul2_256(tweak);
                }
                // Ciphertext stealing on last full block + partial block
                const lastFullOff = (fullBlocks - 1) * BLOCK_SIZE;
                for (let i = 0; i < BLOCK_SIZE; i++) tmp[i] = p[lastFullOff + i] ^ tweak[i];
                encryptBlockRaw(w1, tmp, 0, enc, 0);
                const cPrev = new Uint8Array(BLOCK_SIZE);
                for (let i = 0; i < BLOCK_SIZE; i++) cPrev[i] = enc[i] ^ tweak[i];
                // Tail gets first `rem` bytes of cPrev
                out.set(cPrev.subarray(0, rem), fullBlocks * BLOCK_SIZE);
                // Combined block = partial plaintext || cPrev[rem..31]
                const combined = new Uint8Array(BLOCK_SIZE);
                combined.set(p.subarray(fullBlocks * BLOCK_SIZE), 0);
                combined.set(cPrev.subarray(rem), rem);
                gfMul2_256(tweak);
                for (let i = 0; i < BLOCK_SIZE; i++) tmp[i] = combined[i] ^ tweak[i];
                encryptBlockRaw(w1, tmp, 0, enc, 0);
                for (let i = 0; i < BLOCK_SIZE; i++) out[lastFullOff + i] = enc[i] ^ tweak[i];
                wipe(cPrev, combined);
            }
            return out;
        } finally {
            wipe(w1, w2, tweak, tmp, enc);
        }
    }

    function xtsDecrypt(key1, key2, sectorNum, ciphertext) {
        const k1 = toBytesStrict(key1, 'key1');
        const k2 = toBytesStrict(key2, 'key2');
        const c = toBytesStrict(ciphertext, 'ciphertext');
        if (k1.length !== KEY_SIZE || k2.length !== KEY_SIZE) {
            throw new RangeError('XTS keys must each be 32 bytes');
        }
        if (constantTimeCompare(k1, k2)) {
            throw new Error('XTS key1 and key2 must not be identical');
        }
        if (c.length < BLOCK_SIZE) {
            throw new RangeError('XTS data must be at least 32 bytes');
        }
        const w1 = expandKey(k1);
        const w2 = expandKey(k2);
        const tweak = generateXTSTweak(w2, sectorNum);
        const out = new Uint8Array(c.length);
        const tmp = new Uint8Array(BLOCK_SIZE);
        const dec = new Uint8Array(BLOCK_SIZE);
        try {
            const fullBlocks = Math.floor(c.length / BLOCK_SIZE);
            const rem = c.length % BLOCK_SIZE;
            if (rem === 0) {
                for (let b = 0; b < fullBlocks; b++) {
                    const off = b * BLOCK_SIZE;
                    for (let i = 0; i < BLOCK_SIZE; i++) tmp[i] = c[off + i] ^ tweak[i];
                    decryptBlockRaw(w1, tmp, 0, dec, 0);
                    for (let i = 0; i < BLOCK_SIZE; i++) out[off + i] = dec[i] ^ tweak[i];
                    gfMul2_256(tweak);
                }
            } else {
                for (let b = 0; b < fullBlocks - 1; b++) {
                    const off = b * BLOCK_SIZE;
                    for (let i = 0; i < BLOCK_SIZE; i++) tmp[i] = c[off + i] ^ tweak[i];
                    decryptBlockRaw(w1, tmp, 0, dec, 0);
                    for (let i = 0; i < BLOCK_SIZE; i++) out[off + i] = dec[i] ^ tweak[i];
                    gfMul2_256(tweak);
                }
                const tweakPrev = new Uint8Array(tweak);
                gfMul2_256(tweak); // tweak for combined block
                const lastFullOff = (fullBlocks - 1) * BLOCK_SIZE;
                for (let i = 0; i < BLOCK_SIZE; i++) tmp[i] = c[lastFullOff + i] ^ tweak[i];
                decryptBlockRaw(w1, tmp, 0, dec, 0);
                const combined = new Uint8Array(BLOCK_SIZE);
                for (let i = 0; i < BLOCK_SIZE; i++) combined[i] = dec[i] ^ tweak[i];
                // Partial plaintext is combined[0..rem-1]
                out.set(combined.subarray(0, rem), fullBlocks * BLOCK_SIZE);
                // Reconstruct cPrev = cTail[0..rem-1] || combined[rem..31]
                const cPrev = new Uint8Array(BLOCK_SIZE);
                cPrev.set(c.subarray(fullBlocks * BLOCK_SIZE), 0);
                cPrev.set(combined.subarray(rem), rem);
                for (let i = 0; i < BLOCK_SIZE; i++) tmp[i] = cPrev[i] ^ tweakPrev[i];
                decryptBlockRaw(w1, tmp, 0, dec, 0);
                for (let i = 0; i < BLOCK_SIZE; i++) out[lastFullOff + i] = dec[i] ^ tweakPrev[i];
                wipe(tweakPrev, combined, cPrev);
            }
            return out;
        } finally {
            wipe(w1, w2, tweak, tmp, dec);
        }
    }

    // 5. BastionX-Hash-256 (24-round ARX + CrossMix + Davies-Meyer + Finalization)
    function compressBlock(state, block, off, isLast) {
        const m = new Uint32Array(8);
        const orig = new Uint32Array(state);
        const s = new Uint32Array(8);
        for (let i = 0; i < 8; i++) {
            m[i] = readU32LE(block, off + i * 4);
            let v = (orig[i] + m[i]) >>> 0;
            if (isLast) v = (v + FINAL_CONST[i]) >>> 0;
            s[i] = v;
        }
        for (let r = 0; r < ROUNDS; r++) {
            if ((r & 1) === 0) gMix(s); else hMix(s);
            crossMix(s);
            shiftRows(s);
            const rcRow = RC[r];
            for (let i = 0; i < 8; i++) s[i] = (s[i] ^ rcRow[i]) >>> 0;
        }
        for (let i = 0; i < 8; i++) {
            state[i] = (((s[i] ^ orig[i]) >>> 0) + m[i]) >>> 0;
        }
        wipe(m, orig, s);
    }

    function hash(data) {
        const d = toBytesStrict(data, 'data');
        const state = new Uint32Array(ARX_INIT_STATE);
        const fullBlocks = Math.floor(d.length / BLOCK_SIZE);
        for (let b = 0; b < fullBlocks; b++) {
            compressBlock(state, d, b * BLOCK_SIZE, false);
        }
        const rem = d.length % BLOCK_SIZE;
        const bitLen = BigInt(d.length) * 8n;
        // Minimum padding is 9 bytes (0x80 + 8-byte LE64 bitLen)
        const needTwo = rem > (BLOCK_SIZE - 9);
        const padBuf = new Uint8Array(needTwo ? BLOCK_SIZE * 2 : BLOCK_SIZE);
        padBuf.set(d.subarray(fullBlocks * BLOCK_SIZE), 0);
        padBuf[rem] = 0x80;
        writeU64LE(padBuf, padBuf.length - 8, bitLen);
        if (needTwo) {
            compressBlock(state, padBuf, 0, false);
            compressBlock(state, padBuf, BLOCK_SIZE, true);
        } else {
            compressBlock(state, padBuf, 0, true);
        }
        const out = new Uint8Array(BLOCK_SIZE);
        for (let i = 0; i < 8; i++) writeU32LE(out, i * 4, state[i]);
        wipe(state, padBuf);
        return out;
    }

    // 6. XOF (Domain-separated)
    function xof(data, length) {
        const d = toBytesStrict(data, 'data');
        requireSafeInt(length, 'length', 0);
        if (length === 0) return new Uint8Array(0);
        const domainIn = new Uint8Array(1 + d.length);
        domainIn[0] = 0x01;
        domainIn.set(d, 1);
        const seed = hash(domainIn);
        const zeros = new Uint8Array(length);
        try {
            return ctrCrypt(seed, XOF_NONCE, zeros);
        } finally {
            wipe(domainIn, seed);
        }
    }

    // 7. Standard RFC 2104 HMAC (64-byte block)
    function hmac(key, data) {
        const k = toBytesStrict(key, 'key');
        const d = toBytesStrict(data, 'data');
        const kBlock = new Uint8Array(HMAC_BLOCK_SIZE);
        if (k.length > HMAC_BLOCK_SIZE) {
            const kh = hash(k);
            kBlock.set(kh, 0);
            wipe(kh);
        } else {
            kBlock.set(k, 0);
        }
        const ipad = new Uint8Array(HMAC_BLOCK_SIZE);
        const opad = new Uint8Array(HMAC_BLOCK_SIZE);
        for (let i = 0; i < HMAC_BLOCK_SIZE; i++) {
            ipad[i] = kBlock[i] ^ 0x36;
            opad[i] = kBlock[i] ^ 0x5c;
        }
        const innerIn = concatBytes(ipad, d);
        const innerHash = hash(innerIn);
        const outerIn = concatBytes(opad, innerHash);
        const out = hash(outerIn);
        wipe(kBlock, ipad, opad, innerIn, innerHash, outerIn);
        return out;
    }

    // 8. HKDF (RFC 5869)
    function hkdfExtract(salt, ikm) {
        const s = salt && salt.length > 0 ? toBytesStrict(salt, 'salt') : new Uint8Array(BLOCK_SIZE);
        const m = toBytesStrict(ikm, 'ikm');
        return hmac(s, m);
    }

    function hkdfExpand(prk, info, length) {
        const p = toBytesStrict(prk, 'prk');
        const inf = info ? toBytesStrict(info, 'info') : new Uint8Array(0);
        requireSafeInt(length, 'length', 0, 255 * BLOCK_SIZE);
        if (length === 0) return new Uint8Array(0);
        const n = Math.ceil(length / BLOCK_SIZE);
        const okm = new Uint8Array(n * BLOCK_SIZE);
        let prev = new Uint8Array(0);
        for (let i = 1; i <= n; i++) {
            const ctr = new Uint8Array([i]);
            const inp = concatBytes(prev, inf, ctr);
            prev = hmac(p, inp);
            okm.set(prev, (i - 1) * BLOCK_SIZE);
            wipe(inp);
        }
        const res = okm.slice(0, length);
        wipe(okm, prev);
        return res;
    }

    function hkdf(ikm, salt, info, length) {
        const prk = hkdfExtract(salt, ikm);
        try {
            return hkdfExpand(prk, info, length);
        } finally {
            wipe(prk);
        }
    }

    // 9. PBKDF2 (RFC 2898)
    function pbkdf2(password, salt, iterations, keyLen) {
        const pw = toBytesStrict(password, 'password');
        const s = toBytesStrict(salt, 'salt');
        requireSafeInt(iterations, 'iterations', 1);
        requireSafeInt(keyLen, 'keyLen', 1);
        const blocks = Math.ceil(keyLen / BLOCK_SIZE);
        const dk = new Uint8Array(blocks * BLOCK_SIZE);
        const saltBlock = new Uint8Array(s.length + 4);
        saltBlock.set(s, 0);
        for (let i = 1; i <= blocks; i++) {
            saltBlock[s.length]     = (i >>> 24) & 0xff;
            saltBlock[s.length + 1] = (i >>> 16) & 0xff;
            saltBlock[s.length + 2] = (i >>> 8) & 0xff;
            saltBlock[s.length + 3] = i & 0xff;
            let u = hmac(pw, saltBlock);
            const f = new Uint8Array(u);
            for (let j = 2; j <= iterations; j++) {
                const nextU = hmac(pw, u);
                wipe(u);
                u = nextU;
                for (let k = 0; k < BLOCK_SIZE; k++) f[k] ^= u[k];
            }
            dk.set(f, (i - 1) * BLOCK_SIZE);
            wipe(u, f);
        }
        const res = dk.slice(0, keyLen);
        wipe(dk, saltBlock);
        return res;
    }

    // 10. DeriveKey (Domain-separated + length-prefixed context)
    function deriveKey(context, keyMaterial, length) {
        const ctx = toBytesStrict(context, 'context');
        const km = toBytesStrict(keyMaterial, 'keyMaterial');
        requireSafeInt(length, 'length', 1, 255 * BLOCK_SIZE);
        const ctxLenBuf = new Uint8Array(8);
        writeU64LE(ctxLenBuf, 0, ctx.length);
        const zeroKey = new Uint8Array(BLOCK_SIZE);
        const msg = concatBytes(DK_PREFIX, ctxLenBuf, ctx, km);
        const baseKey = hmac(zeroKey, msg);
        try {
            return hkdfExpand(baseKey, DK_EXPAND_INFO, length);
        } finally {
            wipe(msg, baseKey);
        }
    }

    // 11. Authenticated CBC (CBC-HMAC Encrypt-then-MAC)
    function cbcHmacEncrypt(key, iv, plaintext) {
        const k = toBytesStrict(key, 'key');
        const ivb = toBytesStrict(iv, 'iv');
        const p = toBytesStrict(plaintext, 'plaintext');
        if (k.length !== KEY_SIZE) throw new RangeError('Key must be 32 bytes');
        if (ivb.length !== BLOCK_SIZE) throw new RangeError('IV must be 32 bytes');
        const prk = hkdfExtract(ivb, k);
        const encKey = hkdfExpand(prk, CBCHMAC_ENC_INFO, KEY_SIZE);
        const macKey = hkdfExpand(prk, CBCHMAC_MAC_INFO, KEY_SIZE);
        try {
            const ct = cbcEncrypt(encKey, ivb, p);
            const lenBuf = new Uint8Array(8);
            writeU64LE(lenBuf, 0, ct.length);
            const macIn = concatBytes(ivb, ct, lenBuf);
            const tag = hmac(macKey, macIn);
            wipe(macIn);
            return concatBytes(ct, tag);
        } finally {
            wipe(prk, encKey, macKey);
        }
    }

    function cbcHmacDecrypt(key, iv, ciphertextWithTag) {
        const k = toBytesStrict(key, 'key');
        const ivb = toBytesStrict(iv, 'iv');
        const ctTag = toBytesStrict(ciphertextWithTag, 'ciphertextWithTag');
        if (k.length !== KEY_SIZE) throw new RangeError('Key must be 32 bytes');
        if (ivb.length !== BLOCK_SIZE) throw new RangeError('IV must be 32 bytes');
        if (ctTag.length < BLOCK_SIZE + TAG_SIZE) {
            throw new Error('BastionX authentication/decryption failed');
        }
        const ct = ctTag.subarray(0, ctTag.length - TAG_SIZE);
        const tag = ctTag.subarray(ctTag.length - TAG_SIZE);
        const prk = hkdfExtract(ivb, k);
        const encKey = hkdfExpand(prk, CBCHMAC_ENC_INFO, KEY_SIZE);
        const macKey = hkdfExpand(prk, CBCHMAC_MAC_INFO, KEY_SIZE);
        try {
            const lenBuf = new Uint8Array(8);
            writeU64LE(lenBuf, 0, ct.length);
            const macIn = concatBytes(ivb, ct, lenBuf);
            const expectedTag = hmac(macKey, macIn);
            const ok = constantTimeCompare(tag, expectedTag);
            wipe(macIn, expectedTag);
            if (!ok) {
                throw new Error('BastionX authentication/decryption failed');
            }
            return cbcDecrypt(encKey, ivb, ct);
        } finally {
            wipe(prk, encKey, macKey);
        }
    }

    // 12. AEAD (Key-Committing Encrypt-then-MAC with 256-bit Tag)
    function aeadEncrypt(key, nonce, plaintext, ad) {
        const k = toBytesStrict(key, 'key');
        const n = toBytesStrict(nonce, 'nonce');
        const p = toBytesStrict(plaintext, 'plaintext');
        const a = ad ? toBytesStrict(ad, 'ad') : new Uint8Array(0);
        if (k.length !== KEY_SIZE) throw new RangeError('Key must be 32 bytes');
        if (n.length !== NONCE_SIZE) throw new RangeError('Nonce must be 24 bytes');
        const prk = hkdfExtract(n, k);
        const encKey = hkdfExpand(prk, AEAD_ENC_INFO, KEY_SIZE);
        const macKey = hkdfExpand(prk, AEAD_MAC_INFO, KEY_SIZE);
        const commitKey = hkdfExpand(prk, AEAD_COMMIT_INFO, KEY_SIZE);
        try {
            const ct = ctrCrypt(encKey, n, p);
            const lens = new Uint8Array(16);
            writeU64LE(lens, 0, a.length);
            writeU64LE(lens, 8, ct.length);
            const macIn = concatBytes(commitKey, n, a, ct, lens);
            const tag = hmac(macKey, macIn);
            wipe(macIn);
            return concatBytes(ct, tag);
        } finally {
            wipe(prk, encKey, macKey, commitKey);
        }
    }

    function aeadDecrypt(key, nonce, ciphertextWithTag, ad) {
        const k = toBytesStrict(key, 'key');
        const n = toBytesStrict(nonce, 'nonce');
        const ctTag = toBytesStrict(ciphertextWithTag, 'ciphertextWithTag');
        const a = ad ? toBytesStrict(ad, 'ad') : new Uint8Array(0);
        if (k.length !== KEY_SIZE) throw new RangeError('Key must be 32 bytes');
        if (n.length !== NONCE_SIZE) throw new RangeError('Nonce must be 24 bytes');
        if (ctTag.length < TAG_SIZE) {
            throw new Error('BastionX authentication/decryption failed');
        }
        const ct = ctTag.subarray(0, ctTag.length - TAG_SIZE);
        const tag = ctTag.subarray(ctTag.length - TAG_SIZE);
        const prk = hkdfExtract(n, k);
        const encKey = hkdfExpand(prk, AEAD_ENC_INFO, KEY_SIZE);
        const macKey = hkdfExpand(prk, AEAD_MAC_INFO, KEY_SIZE);
        const commitKey = hkdfExpand(prk, AEAD_COMMIT_INFO, KEY_SIZE);
        try {
            const lens = new Uint8Array(16);
            writeU64LE(lens, 0, a.length);
            writeU64LE(lens, 8, ct.length);
            const macIn = concatBytes(commitKey, n, a, ct, lens);
            const expectedTag = hmac(macKey, macIn);
            const ok = constantTimeCompare(tag, expectedTag);
            wipe(macIn, expectedTag);
            if (!ok) {
                throw new Error('BastionX authentication/decryption failed');
            }
            return ctrCrypt(encKey, n, ct);
        } finally {
            wipe(prk, encKey, macKey, commitKey);
        }
    }

    // 13. AEAD-SIV (Nonce-Misuse-Resistant AEAD with 256-bit Synthetic IV Tag)
    function aeadSivEncrypt(key, nonce, plaintext, ad) {
        const k = toBytesStrict(key, 'key');
        const n = toBytesStrict(nonce, 'nonce');
        const p = toBytesStrict(plaintext, 'plaintext');
        const a = ad ? toBytesStrict(ad, 'ad') : new Uint8Array(0);
        if (k.length !== KEY_SIZE) throw new RangeError('Key must be 32 bytes');
        if (n.length !== NONCE_SIZE) throw new RangeError('Nonce must be 24 bytes');
        const prk = hkdfExtract(n, k);
        const sivKey = hkdfExpand(prk, SIV_MAC_INFO, KEY_SIZE);
        const encKey = hkdfExpand(prk, SIV_ENC_INFO, KEY_SIZE);
        const commitKey = hkdfExpand(prk, SIV_COMMIT_INFO, KEY_SIZE);
        try {
            const lens = new Uint8Array(16);
            writeU64LE(lens, 0, a.length);
            writeU64LE(lens, 8, p.length);
            const macIn = concatBytes(commitKey, n, a, p, lens);
            const tag = hmac(sivKey, macIn);
            wipe(macIn);
            const ct = ctrCrypt(encKey, tag.subarray(0, NONCE_SIZE), p);
            return concatBytes(ct, tag);
        } finally {
            wipe(prk, sivKey, encKey, commitKey);
        }
    }

    function aeadSivDecrypt(key, nonce, ciphertextWithTag, ad) {
        const k = toBytesStrict(key, 'key');
        const n = toBytesStrict(nonce, 'nonce');
        const ctTag = toBytesStrict(ciphertextWithTag, 'ciphertextWithTag');
        const a = ad ? toBytesStrict(ad, 'ad') : new Uint8Array(0);
        if (k.length !== KEY_SIZE) throw new RangeError('Key must be 32 bytes');
        if (n.length !== NONCE_SIZE) throw new RangeError('Nonce must be 24 bytes');
        if (ctTag.length < TAG_SIZE) {
            throw new Error('BastionX authentication/decryption failed');
        }
        const ct = ctTag.subarray(0, ctTag.length - TAG_SIZE);
        const tag = ctTag.subarray(ctTag.length - TAG_SIZE);
        const prk = hkdfExtract(n, k);
        const sivKey = hkdfExpand(prk, SIV_MAC_INFO, KEY_SIZE);
        const encKey = hkdfExpand(prk, SIV_ENC_INFO, KEY_SIZE);
        const commitKey = hkdfExpand(prk, SIV_COMMIT_INFO, KEY_SIZE);
        let pt = null;
        try {
            pt = ctrCrypt(encKey, tag.subarray(0, NONCE_SIZE), ct);
            const lens = new Uint8Array(16);
            writeU64LE(lens, 0, a.length);
            writeU64LE(lens, 8, pt.length);
            const macIn = concatBytes(commitKey, n, a, pt, lens);
            const expectedTag = hmac(sivKey, macIn);
            const ok = constantTimeCompare(tag, expectedTag);
            wipe(macIn, expectedTag);
            if (!ok) {
                wipe(pt);
                throw new Error('BastionX authentication/decryption failed');
            }
            return pt;
        } finally {
            wipe(prk, sivKey, encKey, commitKey);
        }
    }

    return {
        BLOCK_SIZE,
        KEY_SIZE,
        NONCE_SIZE,
        TAG_SIZE,
        ROUNDS,
        HMAC_BLOCK_SIZE,
        RECOMMENDED_PBKDF2_ITERATIONS,
        constantTimeCompare,
        blockEncrypt,
        blockDecrypt,
        ctrCrypt,
        cbcEncrypt,
        cbcDecrypt,
        cbcHmacEncrypt,
        cbcHmacDecrypt,
        xtsEncrypt,
        xtsDecrypt,
        hash,
        xof,
        hmac,
        hkdfExtract,
        hkdfExpand,
        hkdf,
        pbkdf2,
        deriveKey,
        aeadEncrypt,
        aeadDecrypt,
        aeadSivEncrypt,
        aeadSivDecrypt,
    };
}));
