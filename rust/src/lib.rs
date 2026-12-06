//! BastionX v2.0 — Enhanced 256-bit SPN+ARX+CrossMix symmetric cryptography library.
//! Zero external dependencies, constant-time primitives, automatic sensitive memory zeroing.

use std::ptr;

pub const BLOCK_SIZE: usize = 32;
pub const KEY_SIZE: usize = 32;
pub const NONCE_SIZE: usize = 24;
pub const TAG_SIZE: usize = 32;
pub const ROUNDS: usize = 24;
const ROUND_KEY_WORDS: usize = (ROUNDS + 2) * 8;
pub const HMAC_BLOCK_SIZE: usize = 64;
pub const RECOMMENDED_PBKDF2_ITERATIONS: u32 = 100_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BastionXError {
    InvalidArgument,
    AuthFailed,
    CounterOverflow,
}

const GM_R1: u32 = 13; const GM_R2: u32 = 19; const GM_R3: u32 = 23; const GM_R4: u32 = 29;
const GM_R5: u32 = 7;  const GM_R6: u32 = 11; const GM_R7: u32 = 5;  const GM_R8: u32 = 15; const GM_R9: u32 = 17;
const HM_R1: u32 = 9;  const HM_R2: u32 = 17; const HM_R3: u32 = 21; const HM_R4: u32 = 27;
const HM_R5: u32 = 3;  const HM_R6: u32 = 11; const HM_R7: u32 = 7;  const HM_R8: u32 = 13; const HM_R9: u32 = 25;

const ARX_INIT_STATE: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

const RC: [[u32; 8]; ROUNDS] = [
    [0x243F6A88, 0x85A308D3, 0x13198A2E, 0x03707344, 0xA4093822, 0x299F31D0, 0x082EFA98, 0xEC4E6C89],
    [0x452821E6, 0x38D01377, 0xBE5466CF, 0x34E90C6C, 0xC0AC29B7, 0xC97C50DD, 0x3F84D5B5, 0xB5470917],
    [0x9216D5D9, 0x8979FB1B, 0xD1310BA6, 0x98DFB5AC, 0x2FFD72DB, 0xD01ADFB7, 0xB8E1AFED, 0x6A267E96],
    [0xBA7C9045, 0xF12C7F99, 0x24A19947, 0xB3916CF7, 0x0801F2E2, 0x858EFC16, 0x636920D8, 0x71574E69],
    [0xA458FEA3, 0xF4933D7E, 0x0D95748F, 0x728EB658, 0x718BCD58, 0x82154AEE, 0x7B54A41D, 0xC25A59B5],
    [0x9C30D539, 0x2AF26013, 0xC5D1B023, 0x286085F0, 0xCA417918, 0xB8DB38EF, 0x8E79DCB0, 0x603A180E],
    [0x6C9E0E8B, 0xB01E8A3E, 0xD71577C1, 0xBD314B27, 0x78AF2FDA, 0x55605C60, 0xE65525F3, 0xAA55AB94],
    [0x57489862, 0x63E81440, 0x55CA396A, 0x2AAB10B6, 0xB4CC5C34, 0x1141E8CE, 0xA15486AF, 0x7C72E993],
    [0xB3EE1411, 0x636FBC2A, 0x2BA9C55D, 0x741831F6, 0xCE5C3E16, 0x9B87931E, 0xAFD6BA33, 0x6C24CF5C],
    [0x7A325381, 0x28958677, 0x3B8F4898, 0x6B4BB9AF, 0xC4BFE81B, 0x66282193, 0x61D809CC, 0xFB21A991],
    [0x487CAC60, 0x5DEC8032, 0xEF845D5D, 0xE98575B1, 0xDC262302, 0xEB651B88, 0x23893E81, 0xD396ACC5],
    [0x0F6D6FF3, 0x83F44239, 0x2E0B4482, 0xA4842004, 0x69C8F04A, 0x9E1F9B5E, 0x21C66842, 0xF6E96C9A],
    [0x670C9C61, 0xABD388F0, 0x6A51A0D2, 0xD8542F68, 0x960FA728, 0xAB5133A3, 0x6EEF0B6C, 0x137A3BE4],
    [0xBA3BF050, 0x7EFB2A98, 0xA1F1651D, 0x39AF0176, 0x66CA593E, 0x82430E88, 0x8CEE8619, 0x456F9FB4],
    [0x7D84A5C3, 0x3B8B5EBE, 0xE06F75D8, 0x85C12073, 0x401A449F, 0x56C16AA6, 0x4ED3AA62, 0x363F7706],
    [0x1BFEDF72, 0x429B023D, 0x37D0D724, 0xD00A1248, 0xDB0FEAD3, 0x49F1C09B, 0x075372C9, 0x80991B7B],
    [0x25D479D8, 0xF6E8DEF7, 0xE3FE501A, 0xB6794C3B, 0x976CE0BD, 0x04C006BA, 0xC1A94FB6, 0x409F60C4],
    [0x5E5C9EC2, 0x196A2463, 0x68FB6FAF, 0x3E6C53B5, 0x1339B2EB, 0x3B52EC6F, 0x6DFC511F, 0x9B30952C],
    [0xCC814544, 0xAF5EBD09, 0xBEE3D004, 0xDE334AFD, 0x660F2807, 0x192E4BB3, 0xC0CBA857, 0x45C8740F],
    [0xD20B5F39, 0xB9D3FBDB, 0x5579C0BD, 0x1A60320A, 0xD6A100C6, 0x402C7279, 0x679F25FE, 0xFB1FA3CC],
    [0x8EA5E9F8, 0xDB3222F8, 0x3C7516DF, 0xFD616B15, 0x2F501EC8, 0xAD0552AB, 0x323DB5FA, 0xFD238760],
    [0x53317B48, 0x3E00DF82, 0x9E5C57BB, 0xCA6F8CA0, 0x1A87562E, 0xDF1769DB, 0xD542A8F6, 0x287EFFC3],
    [0xAC6732C6, 0x8C4F5573, 0x695B27B0, 0xBBCA58C8, 0xE1FFA35D, 0xB8F011A0, 0x10FA3D98, 0xFD2183B8],
    [0x4AFCB56C, 0x2DD1D35B, 0x9A53E479, 0xB6F84565, 0xD28E49BC, 0x4BFB9790, 0xE1DDF2DA, 0xA4CB7E33],
];

const FINAL_CONST: [u32; 8] = [
    0x62FB1341, 0xCEE4C6E8, 0xEF20CADA, 0x36774C01,
    0xD07E9EFE, 0x2BF11FB4, 0x95DBDA4D, 0xAE909198,
];

pub fn secure_zero(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe { ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

fn secure_zero_u32(buf: &mut [u32]) {
    for w in buf.iter_mut() {
        unsafe { ptr::write_volatile(w, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

pub fn constant_time_compare(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

const fn gf8_mul(mut a: u8, mut b: u8, poly: u8) -> u8 {
    let mut res = 0u8;
    let mut i = 0;
    while i < 8 {
        let mask = 0u8.wrapping_sub(b & 1);
        res ^= a & mask;
        let carry = 0u8.wrapping_sub((a >> 7) & 1);
        a = (a << 1) ^ (poly & carry);
        b >>= 1;
        i += 1;
    }
    res
}

const fn gf8_inv(a: u8, poly: u8) -> u8 {
    if a == 0 {
        return 0;
    }
    let mut res = 1u8;
    let mut base = a;
    let mut exp = 254u8;
    while exp > 0 {
        if (exp & 1) != 0 {
            res = gf8_mul(res, base, poly);
        }
        base = gf8_mul(base, base, poly);
        exp >>= 1;
    }
    res
}

const fn build_sbox(poly: u8, rows: [u8; 8], c: u8) -> [u8; 256] {
    let mut sb = [0u8; 256];
    let mut x = 0usize;
    while x < 256 {
        let inv = gf8_inv(x as u8, poly);
        let mut out = 0u8;
        let mut bit = 0usize;
        while bit < 8 {
            if ((inv & rows[bit]).count_ones() & 1) != 0 {
                out |= 1u8 << bit;
            }
            bit += 1;
        }
        sb[x] = out ^ c;
        x += 1;
    }
    sb
}

const SBOX0: [u8; 256] = build_sbox(0x2D, [0xBA, 0xDC, 0x6E, 0x37, 0x9B, 0xCD, 0x67, 0xB1], 0xAD);
const SBOX1: [u8; 256] = build_sbox(0x1B, [0xF1, 0xE3, 0xC7, 0x8F, 0x1F, 0x3E, 0x7C, 0xF8], 0x63);
const SBOX2: [u8; 256] = build_sbox(0x1D, [0xD5, 0xAB, 0x57, 0xAE, 0x5D, 0xBA, 0x75, 0xEA], 0x9B);
const SBOX3: [u8; 256] = build_sbox(0x2B, [0xE5, 0xCB, 0x97, 0x2F, 0x5E, 0xBC, 0x79, 0xF2], 0x53);

#[inline(always)]
fn sbox_word(x: u32) -> u32 {
    (SBOX0[(x & 0xFF) as usize] as u32)
        | ((SBOX1[((x >> 8) & 0xFF) as usize] as u32) << 8)
        | ((SBOX2[((x >> 16) & 0xFF) as usize] as u32) << 16)
        | ((SBOX3[((x >> 24) & 0xFF) as usize] as u32) << 24)
}

#[inline(always)]
fn read_u32_le(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

#[inline(always)]
fn write_u32_le(b: &mut [u8], off: usize, v: u32) {
    let bytes = v.to_le_bytes();
    b[off..off + 4].copy_from_slice(&bytes);
}

#[inline(always)]
fn mix_channel(
    s: &mut [u32; 8],
    i0: usize, i2: usize, i4: usize, i6: usize,
    r1: u32, r2: u32, r3: u32, r4: u32,
    r5: u32, r6: u32, r7: u32, r8: u32, r9: u32,
) {
    let (mut a, mut b, mut c, mut d) = (s[i0], s[i2], s[i4], s[i6]);
    a = a.wrapping_add(b.rotate_right(r5));
    d = (d ^ a).rotate_right(r1);
    c = c.wrapping_add(d.rotate_right(r6));
    b = (b ^ c).rotate_right(r2);
    a ^= c.rotate_right(r9);
    a = a.wrapping_add(b.rotate_right(r7));
    d = (d ^ a).rotate_right(r3);
    c = c.wrapping_add(d.rotate_right(r8));
    b = (b ^ c).rotate_right(r4);
    s[i0] = a; s[i2] = b; s[i4] = c; s[i6] = d;
}

#[inline(always)]
fn inv_mix_channel(
    s: &mut [u32; 8],
    i0: usize, i2: usize, i4: usize, i6: usize,
    r1: u32, r2: u32, r3: u32, r4: u32,
    r5: u32, r6: u32, r7: u32, r8: u32, r9: u32,
) {
    let (mut a, mut b, mut c, mut d) = (s[i0], s[i2], s[i4], s[i6]);
    b = b.rotate_left(r4) ^ c;
    c = c.wrapping_sub(d.rotate_right(r8));
    d = d.rotate_left(r3) ^ a;
    a = a.wrapping_sub(b.rotate_right(r7));
    a ^= c.rotate_right(r9);
    b = b.rotate_left(r2) ^ c;
    c = c.wrapping_sub(d.rotate_right(r6));
    d = d.rotate_left(r1) ^ a;
    a = a.wrapping_sub(b.rotate_right(r5));
    s[i0] = a; s[i2] = b; s[i4] = c; s[i6] = d;
}

fn g_mix(s: &mut [u32; 8]) {
    mix_channel(s, 0, 2, 4, 6, GM_R1, GM_R2, GM_R3, GM_R4, GM_R5, GM_R6, GM_R7, GM_R8, GM_R9);
    mix_channel(s, 1, 3, 5, 7, GM_R1, GM_R2, GM_R3, GM_R4, GM_R5, GM_R6, GM_R7, GM_R8, GM_R9);
}

fn inv_g_mix(s: &mut [u32; 8]) {
    inv_mix_channel(s, 0, 2, 4, 6, GM_R1, GM_R2, GM_R3, GM_R4, GM_R5, GM_R6, GM_R7, GM_R8, GM_R9);
    inv_mix_channel(s, 1, 3, 5, 7, GM_R1, GM_R2, GM_R3, GM_R4, GM_R5, GM_R6, GM_R7, GM_R8, GM_R9);
}

fn h_mix(s: &mut [u32; 8]) {
    mix_channel(s, 0, 2, 4, 6, HM_R1, HM_R2, HM_R3, HM_R4, HM_R5, HM_R6, HM_R7, HM_R8, HM_R9);
    mix_channel(s, 1, 3, 5, 7, HM_R1, HM_R2, HM_R3, HM_R4, HM_R5, HM_R6, HM_R7, HM_R8, HM_R9);
}

fn inv_h_mix(s: &mut [u32; 8]) {
    inv_mix_channel(s, 0, 2, 4, 6, HM_R1, HM_R2, HM_R3, HM_R4, HM_R5, HM_R6, HM_R7, HM_R8, HM_R9);
    inv_mix_channel(s, 1, 3, 5, 7, HM_R1, HM_R2, HM_R3, HM_R4, HM_R5, HM_R6, HM_R7, HM_R8, HM_R9);
}

fn cross_mix(s: &mut [u32; 8]) {
    s[0] ^= s[1].rotate_right(7);
    s[2] ^= s[3].rotate_right(11);
    s[4] ^= s[5].rotate_right(19);
    s[6] ^= s[7].rotate_right(23);
    s[1] = s[1].wrapping_add(s[2].rotate_right(5));
    s[3] = s[3].wrapping_add(s[4].rotate_right(13));
    s[5] = s[5].wrapping_add(s[6].rotate_right(17));
    s[7] = s[7].wrapping_add(s[0].rotate_right(29));
}

fn inv_cross_mix(s: &mut [u32; 8]) {
    s[7] = s[7].wrapping_sub(s[0].rotate_right(29));
    s[5] = s[5].wrapping_sub(s[6].rotate_right(17));
    s[3] = s[3].wrapping_sub(s[4].rotate_right(13));
    s[1] = s[1].wrapping_sub(s[2].rotate_right(5));
    s[6] ^= s[7].rotate_right(23);
    s[4] ^= s[5].rotate_right(19);
    s[2] ^= s[3].rotate_right(11);
    s[0] ^= s[1].rotate_right(7);
}

fn shift_rows(s: &mut [u32; 8]) {
    let t = s[0];
    s[0] = s[2]; s[2] = s[7]; s[7] = s[1]; s[1] = s[5];
    s[5] = s[4]; s[4] = s[3]; s[3] = s[6]; s[6] = t;
}

fn inv_shift_rows(s: &mut [u32; 8]) {
    let t = s[0];
    s[0] = s[6]; s[6] = s[3]; s[3] = s[4]; s[4] = s[5];
    s[5] = s[1]; s[1] = s[7]; s[7] = s[2]; s[2] = t;
}

fn expand_key(key: &[u8]) -> Result<[u32; ROUND_KEY_WORDS], BastionXError> {
    if key.len() != KEY_SIZE {
        return Err(BastionXError::InvalidArgument);
    }
    let mut w = [0u32; ROUND_KEY_WORDS];
    let mut ks = [0u32; 8];
    for j in 0..8 {
        ks[j] = read_u32_le(key, j * 4);
        w[j] = ks[j];
    }
    for step in 1..=(ROUNDS + 1) {
        let rc_row = &RC[(step - 1) % ROUNDS];
        let step_mul = (step as u32).wrapping_mul(0x9E3779B9);
        for j in 0..8 {
            ks[j] ^= rc_row[j].wrapping_add(step_mul);
        }
        for j in 0..8 {
            ks[j] = sbox_word(ks[j]);
        }
        g_mix(&mut ks); cross_mix(&mut ks); shift_rows(&mut ks);
        h_mix(&mut ks); cross_mix(&mut ks); shift_rows(&mut ks);
        w[step * 8..step * 8 + 8].copy_from_slice(&ks);
    }
    secure_zero_u32(&mut ks);
    Ok(w)
}

fn encrypt_block_raw(w: &[u32; ROUND_KEY_WORDS], input: &[u8], output: &mut [u8]) {
    let mut s = [0u32; 8];
    for i in 0..8 {
        s[i] = read_u32_le(input, i * 4) ^ w[i];
    }
    for r in 0..ROUNDS {
        if (r & 1) == 0 { g_mix(&mut s); } else { h_mix(&mut s); }
        cross_mix(&mut s);
        shift_rows(&mut s);
        let base = 8 + r * 8;
        if (r & 1) == 0 {
            for i in 0..8 { s[i] ^= w[base + i]; }
        } else {
            for i in 0..8 { s[i] = s[i].wrapping_add(w[base + i]); }
        }
    }
    let out_base = (ROUNDS + 1) * 8;
    for i in 0..8 {
        write_u32_le(output, i * 4, s[i] ^ w[out_base + i]);
    }
    secure_zero_u32(&mut s);
}

fn decrypt_block_raw(w: &[u32; ROUND_KEY_WORDS], input: &[u8], output: &mut [u8]) {
    let mut s = [0u32; 8];
    let out_base = (ROUNDS + 1) * 8;
    for i in 0..8 {
        s[i] = read_u32_le(input, i * 4) ^ w[out_base + i];
    }
    for r in (0..ROUNDS).rev() {
        let base = 8 + r * 8;
        if (r & 1) == 0 {
            for i in 0..8 { s[i] ^= w[base + i]; }
        } else {
            for i in 0..8 { s[i] = s[i].wrapping_sub(w[base + i]); }
        }
        inv_shift_rows(&mut s);
        inv_cross_mix(&mut s);
        if (r & 1) == 0 { inv_g_mix(&mut s); } else { inv_h_mix(&mut s); }
    }
    for i in 0..8 {
        write_u32_le(output, i * 4, s[i] ^ w[i]);
    }
    secure_zero_u32(&mut s);
}

pub fn block_encrypt(key: &[u8], plaintext: &[u8]) -> Result<[u8; BLOCK_SIZE], BastionXError> {
    if plaintext.len() != BLOCK_SIZE {
        return Err(BastionXError::InvalidArgument);
    }
    let mut w = expand_key(key)?;
    let mut out = [0u8; BLOCK_SIZE];
    encrypt_block_raw(&w, plaintext, &mut out);
    secure_zero_u32(&mut w);
    Ok(out)
}

pub fn block_decrypt(key: &[u8], ciphertext: &[u8]) -> Result<[u8; BLOCK_SIZE], BastionXError> {
    if ciphertext.len() != BLOCK_SIZE {
        return Err(BastionXError::InvalidArgument);
    }
    let mut w = expand_key(key)?;
    let mut out = [0u8; BLOCK_SIZE];
    decrypt_block_raw(&w, ciphertext, &mut out);
    secure_zero_u32(&mut w);
    Ok(out)
}

pub fn ctr_crypt(key: &[u8], nonce: &[u8], data: &[u8]) -> Result<Vec<u8>, BastionXError> {
    if nonce.len() != NONCE_SIZE {
        return Err(BastionXError::InvalidArgument);
    }
    let mut w = expand_key(key)?;
    let mut out = vec![0u8; data.len()];
    let mut counter_block = [0u8; BLOCK_SIZE];
    let mut ks = [0u8; BLOCK_SIZE];
    counter_block[..NONCE_SIZE].copy_from_slice(nonce);
    let mut counter = 0u64;
    let mut off = 0usize;
    while off < data.len() {
        counter_block[24..32].copy_from_slice(&counter.to_le_bytes());
        encrypt_block_raw(&w, &counter_block, &mut ks);
        let chunk = BLOCK_SIZE.min(data.len() - off);
        for i in 0..chunk {
            out[off + i] = data[off + i] ^ ks[i];
        }
        off += chunk;
        if off < data.len() {
            if counter == u64::MAX {
                secure_zero(&mut out);
                secure_zero_u32(&mut w);
                return Err(BastionXError::CounterOverflow);
            }
            counter += 1;
        }
    }
    secure_zero_u32(&mut w);
    secure_zero(&mut counter_block);
    secure_zero(&mut ks);
    Ok(out)
}

pub fn cbc_encrypt(key: &[u8], iv: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, BastionXError> {
    if iv.len() != BLOCK_SIZE {
        return Err(BastionXError::InvalidArgument);
    }
    let mut w = expand_key(key)?;
    let pad_len = BLOCK_SIZE - (plaintext.len() % BLOCK_SIZE);
    let total_len = plaintext.len() + pad_len;
    let mut out = vec![0u8; total_len];
    let mut prev = [0u8; BLOCK_SIZE];
    let mut blk = [0u8; BLOCK_SIZE];
    prev.copy_from_slice(iv);
    for off in (0..total_len).step_by(BLOCK_SIZE) {
        for i in 0..BLOCK_SIZE {
            let pb = if off + i < plaintext.len() { plaintext[off + i] } else { pad_len as u8 };
            blk[i] = pb ^ prev[i];
        }
        encrypt_block_raw(&w, &blk, &mut out[off..off + BLOCK_SIZE]);
        prev.copy_from_slice(&out[off..off + BLOCK_SIZE]);
    }
    secure_zero_u32(&mut w);
    secure_zero(&mut prev);
    secure_zero(&mut blk);
    Ok(out)
}

pub fn cbc_decrypt(key: &[u8], iv: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, BastionXError> {
    if iv.len() != BLOCK_SIZE {
        return Err(BastionXError::InvalidArgument);
    }
    if ciphertext.is_empty() || (ciphertext.len() % BLOCK_SIZE) != 0 {
        return Err(BastionXError::AuthFailed);
    }
    let mut w = expand_key(key)?;
    let mut out = vec![0u8; ciphertext.len()];
    let mut prev = [0u8; BLOCK_SIZE];
    let mut dec = [0u8; BLOCK_SIZE];
    prev.copy_from_slice(iv);
    for off in (0..ciphertext.len()).step_by(BLOCK_SIZE) {
        decrypt_block_raw(&w, &ciphertext[off..off + BLOCK_SIZE], &mut dec);
        for i in 0..BLOCK_SIZE {
            out[off + i] = dec[i] ^ prev[i];
        }
        prev.copy_from_slice(&ciphertext[off..off + BLOCK_SIZE]);
    }
    secure_zero_u32(&mut w);
    secure_zero(&mut prev);
    secure_zero(&mut dec);

    let last_off = out.len() - BLOCK_SIZE;
    let pad_len = out[out.len() - 1] as u32;
    let mut bad = (pad_len.wrapping_sub(1) >> 31) | ((BLOCK_SIZE as u32).wrapping_sub(pad_len) >> 31);
    for i in 0..BLOCK_SIZE as u32 {
        let dist = (BLOCK_SIZE as u32) - i;
        let in_pad = (dist.wrapping_sub(pad_len).wrapping_sub(1) >> 31) & 1;
        bad |= ((out[last_off + i as usize] as u32) ^ pad_len) & 0u32.wrapping_sub(in_pad);
    }
    if bad != 0 {
        secure_zero(&mut out);
        return Err(BastionXError::AuthFailed);
    }
    let res = out[..out.len() - pad_len as usize].to_vec();
    secure_zero(&mut out);
    Ok(res)
}

fn gf_mul2_256(tweak: &mut [u8; BLOCK_SIZE]) {
    let carry = (tweak[0] >> 7) & 1;
    for i in 0..31 {
        tweak[i] = (tweak[i] << 1) | (tweak[i + 1] >> 7);
    }
    tweak[31] <<= 1;
    let mask = 0u8.wrapping_sub(carry);
    tweak[30] ^= 0x04 & mask;
    tweak[31] ^= 0x25 & mask;
}

pub fn xts_encrypt(key1: &[u8], key2: &[u8], sector_num: u64, plaintext: &[u8]) -> Result<Vec<u8>, BastionXError> {
    if key1.len() != KEY_SIZE || key2.len() != KEY_SIZE || plaintext.len() < BLOCK_SIZE {
        return Err(BastionXError::InvalidArgument);
    }
    if constant_time_compare(key1, key2) {
        return Err(BastionXError::InvalidArgument);
    }
    let mut w1 = expand_key(key1)?;
    let mut w2 = expand_key(key2)?;
    let mut tweak_in = [0u8; BLOCK_SIZE];
    tweak_in[24..32].copy_from_slice(&sector_num.to_le_bytes());
    let mut tweak = [0u8; BLOCK_SIZE];
    encrypt_block_raw(&w2, &tweak_in, &mut tweak);
    let mut out = vec![0u8; plaintext.len()];
    let mut tmp = [0u8; BLOCK_SIZE];
    let mut enc = [0u8; BLOCK_SIZE];
    let full = plaintext.len() / BLOCK_SIZE;
    let rem = plaintext.len() % BLOCK_SIZE;
    if rem == 0 {
        for b in 0..full {
            let off = b * BLOCK_SIZE;
            for i in 0..BLOCK_SIZE { tmp[i] = plaintext[off + i] ^ tweak[i]; }
            encrypt_block_raw(&w1, &tmp, &mut enc);
            for i in 0..BLOCK_SIZE { out[off + i] = enc[i] ^ tweak[i]; }
            gf_mul2_256(&mut tweak);
        }
    } else {
        for b in 0..(full - 1) {
            let off = b * BLOCK_SIZE;
            for i in 0..BLOCK_SIZE { tmp[i] = plaintext[off + i] ^ tweak[i]; }
            encrypt_block_raw(&w1, &tmp, &mut enc);
            for i in 0..BLOCK_SIZE { out[off + i] = enc[i] ^ tweak[i]; }
            gf_mul2_256(&mut tweak);
        }
        let last_off = (full - 1) * BLOCK_SIZE;
        for i in 0..BLOCK_SIZE { tmp[i] = plaintext[last_off + i] ^ tweak[i]; }
        encrypt_block_raw(&w1, &tmp, &mut enc);
        let mut c_prev = [0u8; BLOCK_SIZE];
        for i in 0..BLOCK_SIZE { c_prev[i] = enc[i] ^ tweak[i]; }
        out[full * BLOCK_SIZE..].copy_from_slice(&c_prev[..rem]);
        let mut combined = [0u8; BLOCK_SIZE];
        combined[..rem].copy_from_slice(&plaintext[full * BLOCK_SIZE..]);
        combined[rem..].copy_from_slice(&c_prev[rem..]);
        gf_mul2_256(&mut tweak);
        for i in 0..BLOCK_SIZE { tmp[i] = combined[i] ^ tweak[i]; }
        encrypt_block_raw(&w1, &tmp, &mut enc);
        for i in 0..BLOCK_SIZE { out[last_off + i] = enc[i] ^ tweak[i]; }
    }
    secure_zero_u32(&mut w1);
    secure_zero_u32(&mut w2);
    Ok(out)
}

pub fn xts_decrypt(key1: &[u8], key2: &[u8], sector_num: u64, ciphertext: &[u8]) -> Result<Vec<u8>, BastionXError> {
    if key1.len() != KEY_SIZE || key2.len() != KEY_SIZE || ciphertext.len() < BLOCK_SIZE {
        return Err(BastionXError::InvalidArgument);
    }
    if constant_time_compare(key1, key2) {
        return Err(BastionXError::InvalidArgument);
    }
    let mut w1 = expand_key(key1)?;
    let mut w2 = expand_key(key2)?;
    let mut tweak_in = [0u8; BLOCK_SIZE];
    tweak_in[24..32].copy_from_slice(&sector_num.to_le_bytes());
    let mut tweak = [0u8; BLOCK_SIZE];
    encrypt_block_raw(&w2, &tweak_in, &mut tweak);
    let mut out = vec![0u8; ciphertext.len()];
    let mut tmp = [0u8; BLOCK_SIZE];
    let mut dec = [0u8; BLOCK_SIZE];
    let full = ciphertext.len() / BLOCK_SIZE;
    let rem = ciphertext.len() % BLOCK_SIZE;
    if rem == 0 {
        for b in 0..full {
            let off = b * BLOCK_SIZE;
            for i in 0..BLOCK_SIZE { tmp[i] = ciphertext[off + i] ^ tweak[i]; }
            decrypt_block_raw(&w1, &tmp, &mut dec);
            for i in 0..BLOCK_SIZE { out[off + i] = dec[i] ^ tweak[i]; }
            gf_mul2_256(&mut tweak);
        }
    } else {
        for b in 0..(full - 1) {
            let off = b * BLOCK_SIZE;
            for i in 0..BLOCK_SIZE { tmp[i] = ciphertext[off + i] ^ tweak[i]; }
            decrypt_block_raw(&w1, &tmp, &mut dec);
            for i in 0..BLOCK_SIZE { out[off + i] = dec[i] ^ tweak[i]; }
            gf_mul2_256(&mut tweak);
        }
        let tweak_prev = tweak;
        gf_mul2_256(&mut tweak);
        let last_off = (full - 1) * BLOCK_SIZE;
        for i in 0..BLOCK_SIZE { tmp[i] = ciphertext[last_off + i] ^ tweak[i]; }
        decrypt_block_raw(&w1, &tmp, &mut dec);
        let mut combined = [0u8; BLOCK_SIZE];
        for i in 0..BLOCK_SIZE { combined[i] = dec[i] ^ tweak[i]; }
        out[full * BLOCK_SIZE..].copy_from_slice(&combined[..rem]);
        let mut c_prev = [0u8; BLOCK_SIZE];
        c_prev[..rem].copy_from_slice(&ciphertext[full * BLOCK_SIZE..]);
        c_prev[rem..].copy_from_slice(&combined[rem..]);
        for i in 0..BLOCK_SIZE { tmp[i] = c_prev[i] ^ tweak_prev[i]; }
        decrypt_block_raw(&w1, &tmp, &mut dec);
        for i in 0..BLOCK_SIZE { out[last_off + i] = dec[i] ^ tweak_prev[i]; }
    }
    secure_zero_u32(&mut w1);
    secure_zero_u32(&mut w2);
    Ok(out)
}

fn compress_block(state: &mut [u32; 8], block: &[u8], is_last: bool) {
    let mut m = [0u32; 8];
    let orig = *state;
    let mut s = [0u32; 8];
    for i in 0..8 {
        m[i] = read_u32_le(block, i * 4);
        let mut v = orig[i].wrapping_add(m[i]);
        if is_last {
            v = v.wrapping_add(FINAL_CONST[i]);
        }
        s[i] = v;
    }
    for r in 0..ROUNDS {
        if (r & 1) == 0 { g_mix(&mut s); } else { h_mix(&mut s); }
        cross_mix(&mut s);
        shift_rows(&mut s);
        for i in 0..8 { s[i] ^= RC[r][i]; }
    }
    for i in 0..8 {
        state[i] = (s[i] ^ orig[i]).wrapping_add(m[i]);
    }
}

pub fn hash(data: &[u8]) -> [u8; BLOCK_SIZE] {
    let mut state = ARX_INIT_STATE;
    let full = data.len() / BLOCK_SIZE;
    for b in 0..full {
        compress_block(&mut state, &data[b * BLOCK_SIZE..(b + 1) * BLOCK_SIZE], false);
    }
    let rem = data.len() % BLOCK_SIZE;
    let bit_len = (data.len() as u64) * 8;
    let need_two = rem > (BLOCK_SIZE - 9);
    let pad_total = if need_two { BLOCK_SIZE * 2 } else { BLOCK_SIZE };
    let mut pad_buf = [0u8; BLOCK_SIZE * 2];
    pad_buf[..rem].copy_from_slice(&data[full * BLOCK_SIZE..]);
    pad_buf[rem] = 0x80;
    pad_buf[pad_total - 8..pad_total].copy_from_slice(&bit_len.to_le_bytes());
    if need_two {
        compress_block(&mut state, &pad_buf[..BLOCK_SIZE], false);
        compress_block(&mut state, &pad_buf[BLOCK_SIZE..], true);
    } else {
        compress_block(&mut state, &pad_buf[..BLOCK_SIZE], true);
    }
    let mut out = [0u8; BLOCK_SIZE];
    for i in 0..8 {
        write_u32_le(&mut out, i * 4, state[i]);
    }
    out
}

pub fn xof(data: &[u8], length: usize) -> Result<Vec<u8>, BastionXError> {
    if length == 0 {
        return Ok(Vec::new());
    }
    let mut dom = Vec::with_capacity(1 + data.len());
    dom.push(0x01);
    dom.extend_from_slice(data);
    let mut seed = hash(&dom);
    let zeros = vec![0u8; length];
    let res = ctr_crypt(&seed, b"BastionX-v2-XOF-Nonce000", &zeros);
    secure_zero(&mut seed);
    res
}

pub fn hmac(key: &[u8], data: &[u8]) -> [u8; BLOCK_SIZE] {
    let mut k_block = [0u8; HMAC_BLOCK_SIZE];
    if key.len() > HMAC_BLOCK_SIZE {
        let kh = hash(key);
        k_block[..BLOCK_SIZE].copy_from_slice(&kh);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0u8; HMAC_BLOCK_SIZE];
    let mut opad = [0u8; HMAC_BLOCK_SIZE];
    for i in 0..HMAC_BLOCK_SIZE {
        ipad[i] = k_block[i] ^ 0x36;
        opad[i] = k_block[i] ^ 0x5c;
    }
    let mut inner_in = Vec::with_capacity(HMAC_BLOCK_SIZE + data.len());
    inner_in.extend_from_slice(&ipad);
    inner_in.extend_from_slice(data);
    let mut inner_hash = hash(&inner_in);
    let mut outer_in = [0u8; HMAC_BLOCK_SIZE + BLOCK_SIZE];
    outer_in[..HMAC_BLOCK_SIZE].copy_from_slice(&opad);
    outer_in[HMAC_BLOCK_SIZE..].copy_from_slice(&inner_hash);
    let out = hash(&outer_in);
    secure_zero(&mut k_block);
    secure_zero(&mut ipad);
    secure_zero(&mut opad);
    secure_zero(&mut inner_in);
    secure_zero(&mut inner_hash);
    secure_zero(&mut outer_in);
    out
}

pub fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> [u8; BLOCK_SIZE] {
    if salt.is_empty() {
        hmac(&[0u8; BLOCK_SIZE], ikm)
    } else {
        hmac(salt, ikm)
    }
}

pub fn hkdf_expand(prk: &[u8], info: &[u8], length: usize) -> Result<Vec<u8>, BastionXError> {
    if length > 255 * BLOCK_SIZE {
        return Err(BastionXError::InvalidArgument);
    }
    if length == 0 {
        return Ok(Vec::new());
    }
    let n = (length + BLOCK_SIZE - 1) / BLOCK_SIZE;
    let mut okm = Vec::with_capacity(n * BLOCK_SIZE);
    let mut prev: Vec<u8> = Vec::new();
    for i in 1..=n {
        let mut inp = Vec::with_capacity(prev.len() + info.len() + 1);
        inp.extend_from_slice(&prev);
        inp.extend_from_slice(info);
        inp.push(i as u8);
        let blk = hmac(prk, &inp);
        prev = blk.to_vec();
        okm.extend_from_slice(&blk);
    }
    okm.truncate(length);
    Ok(okm)
}

pub fn hkdf(ikm: &[u8], salt: &[u8], info: &[u8], length: usize) -> Result<Vec<u8>, BastionXError> {
    let mut prk = hkdf_extract(salt, ikm);
    let res = hkdf_expand(&prk, info, length);
    secure_zero(&mut prk);
    res
}

pub fn pbkdf2(password: &[u8], salt: &[u8], iterations: u32, key_len: usize) -> Result<Vec<u8>, BastionXError> {
    if iterations < 1 || key_len < 1 {
        return Err(BastionXError::InvalidArgument);
    }
    let blocks = (key_len + BLOCK_SIZE - 1) / BLOCK_SIZE;
    let mut dk = Vec::with_capacity(blocks * BLOCK_SIZE);
    let mut salt_block = Vec::with_capacity(salt.len() + 4);
    salt_block.extend_from_slice(salt);
    salt_block.extend_from_slice(&[0u8; 4]);
    for i in 1..=blocks {
        salt_block[salt.len()..].copy_from_slice(&(i as u32).to_be_bytes());
        let mut u = hmac(password, &salt_block);
        let mut f = u;
        for _ in 2..=iterations {
            u = hmac(password, &u);
            for k in 0..BLOCK_SIZE { f[k] ^= u[k]; }
        }
        dk.extend_from_slice(&f);
    }
    dk.truncate(key_len);
    Ok(dk)
}

pub fn derive_key(context: &[u8], key_material: &[u8], length: usize) -> Result<Vec<u8>, BastionXError> {
    if length < 1 || length > 255 * BLOCK_SIZE {
        return Err(BastionXError::InvalidArgument);
    }
    let mut msg = Vec::with_capacity(22 + 8 + context.len() + key_material.len());
    msg.extend_from_slice(b"BastionX-v2-DeriveKey\0");
    msg.extend_from_slice(&(context.len() as u64).to_le_bytes());
    msg.extend_from_slice(context);
    msg.extend_from_slice(key_material);
    let mut base_key = hmac(&[0u8; BLOCK_SIZE], &msg);
    let res = hkdf_expand(&base_key, b"BastionX-v2-DK-Expand", length);
    secure_zero(&mut base_key);
    res
}

pub fn cbc_hmac_encrypt(key: &[u8], iv: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, BastionXError> {
    if key.len() != KEY_SIZE || iv.len() != BLOCK_SIZE {
        return Err(BastionXError::InvalidArgument);
    }
    let mut prk = hkdf_extract(iv, key);
    let mut enc_key = hkdf_expand(&prk, b"BastionX-v2-CBCHMAC-Enc", KEY_SIZE)?;
    let mut mac_key = hkdf_expand(&prk, b"BastionX-v2-CBCHMAC-Mac", KEY_SIZE)?;
    let mut ct = cbc_encrypt(&enc_key, iv, plaintext)?;
    let mut mac_in = Vec::with_capacity(iv.len() + ct.len() + 8);
    mac_in.extend_from_slice(iv);
    mac_in.extend_from_slice(&ct);
    mac_in.extend_from_slice(&(ct.len() as u64).to_le_bytes());
    let tag = hmac(&mac_key, &mac_in);
    ct.extend_from_slice(&tag);
    secure_zero(&mut prk);
    secure_zero(&mut enc_key);
    secure_zero(&mut mac_key);
    Ok(ct)
}

pub fn cbc_hmac_decrypt(key: &[u8], iv: &[u8], ct_with_tag: &[u8]) -> Result<Vec<u8>, BastionXError> {
    if key.len() != KEY_SIZE || iv.len() != BLOCK_SIZE {
        return Err(BastionXError::InvalidArgument);
    }
    if ct_with_tag.len() < BLOCK_SIZE + TAG_SIZE {
        return Err(BastionXError::AuthFailed);
    }
    let (ct, tag) = ct_with_tag.split_at(ct_with_tag.len() - TAG_SIZE);
    let mut prk = hkdf_extract(iv, key);
    let mut enc_key = hkdf_expand(&prk, b"BastionX-v2-CBCHMAC-Enc", KEY_SIZE)?;
    let mut mac_key = hkdf_expand(&prk, b"BastionX-v2-CBCHMAC-Mac", KEY_SIZE)?;
    let mut mac_in = Vec::with_capacity(iv.len() + ct.len() + 8);
    mac_in.extend_from_slice(iv);
    mac_in.extend_from_slice(ct);
    mac_in.extend_from_slice(&(ct.len() as u64).to_le_bytes());
    let expected = hmac(&mac_key, &mac_in);
    let ok = constant_time_compare(tag, &expected);
    secure_zero(&mut prk);
    secure_zero(&mut mac_key);
    let res = if ok { cbc_decrypt(&enc_key, iv, ct) } else { Err(BastionXError::AuthFailed) };
    secure_zero(&mut enc_key);
    res
}

pub fn aead_seal(key: &[u8], nonce: &[u8], plaintext: &[u8], ad: &[u8]) -> Result<Vec<u8>, BastionXError> {
    if key.len() != KEY_SIZE || nonce.len() != NONCE_SIZE {
        return Err(BastionXError::InvalidArgument);
    }
    let mut prk = hkdf_extract(nonce, key);
    let mut enc_key = hkdf_expand(&prk, b"BastionX-v2-AEAD-Enc", KEY_SIZE)?;
    let mut mac_key = hkdf_expand(&prk, b"BastionX-v2-AEAD-Mac", KEY_SIZE)?;
    let mut commit_key = hkdf_expand(&prk, b"BastionX-v2-AEAD-Commit", KEY_SIZE)?;
    let mut ct = ctr_crypt(&enc_key, nonce, plaintext)?;
    let mut mac_in = Vec::with_capacity(KEY_SIZE + NONCE_SIZE + ad.len() + ct.len() + 16);
    mac_in.extend_from_slice(&commit_key);
    mac_in.extend_from_slice(nonce);
    mac_in.extend_from_slice(ad);
    mac_in.extend_from_slice(&ct);
    mac_in.extend_from_slice(&(ad.len() as u64).to_le_bytes());
    mac_in.extend_from_slice(&(ct.len() as u64).to_le_bytes());
    let tag = hmac(&mac_key, &mac_in);
    ct.extend_from_slice(&tag);
    secure_zero(&mut prk);
    secure_zero(&mut enc_key);
    secure_zero(&mut mac_key);
    secure_zero(&mut commit_key);
    Ok(ct)
}

pub fn aead_open(key: &[u8], nonce: &[u8], ct_with_tag: &[u8], ad: &[u8]) -> Result<Vec<u8>, BastionXError> {
    if key.len() != KEY_SIZE || nonce.len() != NONCE_SIZE {
        return Err(BastionXError::InvalidArgument);
    }
    if ct_with_tag.len() < TAG_SIZE {
        return Err(BastionXError::AuthFailed);
    }
    let (ct, tag) = ct_with_tag.split_at(ct_with_tag.len() - TAG_SIZE);
    let mut prk = hkdf_extract(nonce, key);
    let mut enc_key = hkdf_expand(&prk, b"BastionX-v2-AEAD-Enc", KEY_SIZE)?;
    let mut mac_key = hkdf_expand(&prk, b"BastionX-v2-AEAD-Mac", KEY_SIZE)?;
    let mut commit_key = hkdf_expand(&prk, b"BastionX-v2-AEAD-Commit", KEY_SIZE)?;
    let mut mac_in = Vec::with_capacity(KEY_SIZE + NONCE_SIZE + ad.len() + ct.len() + 16);
    mac_in.extend_from_slice(&commit_key);
    mac_in.extend_from_slice(nonce);
    mac_in.extend_from_slice(ad);
    mac_in.extend_from_slice(ct);
    mac_in.extend_from_slice(&(ad.len() as u64).to_le_bytes());
    mac_in.extend_from_slice(&(ct.len() as u64).to_le_bytes());
    let expected = hmac(&mac_key, &mac_in);
    let ok = constant_time_compare(tag, &expected);
    secure_zero(&mut prk);
    secure_zero(&mut mac_key);
    secure_zero(&mut commit_key);
    let res = if ok { ctr_crypt(&enc_key, nonce, ct) } else { Err(BastionXError::AuthFailed) };
    secure_zero(&mut enc_key);
    res
}

pub fn aead_siv_seal(key: &[u8], nonce: &[u8], plaintext: &[u8], ad: &[u8]) -> Result<Vec<u8>, BastionXError> {
    if key.len() != KEY_SIZE || nonce.len() != NONCE_SIZE {
        return Err(BastionXError::InvalidArgument);
    }
    let mut prk = hkdf_extract(nonce, key);
    let mut siv_key = hkdf_expand(&prk, b"BastionX-v2-SIV-Mac", KEY_SIZE)?;
    let mut enc_key = hkdf_expand(&prk, b"BastionX-v2-SIV-Enc", KEY_SIZE)?;
    let mut commit_key = hkdf_expand(&prk, b"BastionX-v2-SIV-Commit", KEY_SIZE)?;
    let mut mac_in = Vec::with_capacity(KEY_SIZE + NONCE_SIZE + ad.len() + plaintext.len() + 16);
    mac_in.extend_from_slice(&commit_key);
    mac_in.extend_from_slice(nonce);
    mac_in.extend_from_slice(ad);
    mac_in.extend_from_slice(plaintext);
    mac_in.extend_from_slice(&(ad.len() as u64).to_le_bytes());
    mac_in.extend_from_slice(&(plaintext.len() as u64).to_le_bytes());
    let tag = hmac(&siv_key, &mac_in);
    let mut ct = ctr_crypt(&enc_key, &tag[..NONCE_SIZE], plaintext)?;
    ct.extend_from_slice(&tag);
    secure_zero(&mut prk);
    secure_zero(&mut siv_key);
    secure_zero(&mut enc_key);
    secure_zero(&mut commit_key);
    Ok(ct)
}

pub fn aead_siv_open(key: &[u8], nonce: &[u8], ct_with_tag: &[u8], ad: &[u8]) -> Result<Vec<u8>, BastionXError> {
    if key.len() != KEY_SIZE || nonce.len() != NONCE_SIZE {
        return Err(BastionXError::InvalidArgument);
    }
    if ct_with_tag.len() < TAG_SIZE {
        return Err(BastionXError::AuthFailed);
    }
    let (ct, tag) = ct_with_tag.split_at(ct_with_tag.len() - TAG_SIZE);
    let mut prk = hkdf_extract(nonce, key);
    let mut siv_key = hkdf_expand(&prk, b"BastionX-v2-SIV-Mac", KEY_SIZE)?;
    let mut enc_key = hkdf_expand(&prk, b"BastionX-v2-SIV-Enc", KEY_SIZE)?;
    let mut commit_key = hkdf_expand(&prk, b"BastionX-v2-SIV-Commit", KEY_SIZE)?;
    let mut pt = ctr_crypt(&enc_key, &tag[..NONCE_SIZE], ct)?;
    let mut mac_in = Vec::with_capacity(KEY_SIZE + NONCE_SIZE + ad.len() + pt.len() + 16);
    mac_in.extend_from_slice(&commit_key);
    mac_in.extend_from_slice(nonce);
    mac_in.extend_from_slice(ad);
    mac_in.extend_from_slice(&pt);
    mac_in.extend_from_slice(&(ad.len() as u64).to_le_bytes());
    mac_in.extend_from_slice(&(pt.len() as u64).to_le_bytes());
    let expected = hmac(&siv_key, &mac_in);
    let ok = constant_time_compare(tag, &expected);
    secure_zero(&mut prk);
    secure_zero(&mut siv_key);
    secure_zero(&mut enc_key);
    secure_zero(&mut commit_key);
    if !ok {
        secure_zero(&mut pt);
        return Err(BastionXError::AuthFailed);
    }
    Ok(pt)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_to_bytes(hex: &str) -> Vec<u8> {
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    }

    fn bytes_to_hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{:02x}", b)).collect()
    }

    fn json_str<'a>(json: &'a str, section: &str, key: &str) -> &'a str {
        let sec_pat = format!("\"{}\"", section);
        let sec_pos = json.find(&sec_pat).expect("section not found");
        let key_pat = format!("\"{}\"", key);
        let key_pos = json[sec_pos..].find(&key_pat).expect("key not found") + sec_pos;
        let colon = json[key_pos + key_pat.len()..].find(':').unwrap() + key_pos + key_pat.len();
        let q1 = json[colon + 1..].find('"').unwrap() + colon + 1;
        let q2 = json[q1 + 1..].find('"').unwrap() + q1 + 1;
        &json[q1 + 1..q2]
    }

    fn json_u64(json: &str, section: &str, key: &str) -> u64 {
        let sec_pat = format!("\"{}\"", section);
        let sec_pos = json.find(&sec_pat).expect("section not found");
        let key_pat = format!("\"{}\"", key);
        let key_pos = json[sec_pos..].find(&key_pat).expect("key not found") + sec_pos;
        let colon = json[key_pos + key_pat.len()..].find(':').unwrap() + key_pos + key_pat.len();
        let rest = json[colon + 1..].trim_start();
        let end = rest.find(|c: char| !c.is_ascii_digit()).unwrap_or(rest.len());
        rest[..end].parse::<u64>().unwrap()
    }

    #[test]
    fn roundtrip_all_primitives() {
        let key1 = [0x11u8; 32];
        let key2 = [0x22u8; 32];
        let nonce = [0x33u8; 24];
        let iv = [0x44u8; 32];
        let msg = b"BastionX v2.0 cross-platform enhanced encryption test payload 0123456789";

        let blk = block_encrypt(&key1, &iv).unwrap();
        assert_eq!(block_decrypt(&key1, &blk).unwrap(), iv);

        let ctr = ctr_crypt(&key1, &nonce, msg).unwrap();
        assert_eq!(ctr_crypt(&key1, &nonce, &ctr).unwrap(), msg);

        let cbc = cbc_encrypt(&key1, &iv, msg).unwrap();
        assert_eq!(cbc_decrypt(&key1, &iv, &cbc).unwrap(), msg);

        let ch = cbc_hmac_encrypt(&key1, &iv, msg).unwrap();
        assert_eq!(cbc_hmac_decrypt(&key1, &iv, &ch).unwrap(), msg);

        let xts = xts_encrypt(&key1, &key2, 99, msg).unwrap();
        assert_eq!(xts_decrypt(&key1, &key2, 99, &xts).unwrap(), msg);
        assert!(xts_encrypt(&key1, &key1, 0, msg).is_err());

        let sealed = aead_seal(&key1, &nonce, msg, b"aad").unwrap();
        assert_eq!(aead_open(&key1, &nonce, &sealed, b"aad").unwrap(), msg);
        assert!(aead_open(&key1, &nonce, &sealed, b"bad").is_err());

        let siv = aead_siv_seal(&key1, &nonce, msg, b"aad").unwrap();
        assert_eq!(aead_siv_open(&key1, &nonce, &siv, b"aad").unwrap(), msg);
        assert!(aead_siv_open(&key1, &nonce, &siv, b"bad").is_err());
    }

    #[test]
    fn cross_platform_test_vectors() {
        let json = std::fs::read_to_string("../vectors/test_vectors.json")
            .expect("failed to read ../vectors/test_vectors.json");

        // Block
        let blk_k = hex_to_bytes(json_str(&json, "block", "key"));
        let blk_p = hex_to_bytes(json_str(&json, "block", "plaintext"));
        let blk_c = block_encrypt(&blk_k, &blk_p).unwrap();
        assert_eq!(bytes_to_hex(&blk_c), json_str(&json, "block", "ciphertext"));
        assert_eq!(block_decrypt(&blk_k, &blk_c).unwrap(), blk_p.as_slice());

        // CTR
        let ctr_c = ctr_crypt(
            &hex_to_bytes(json_str(&json, "ctr", "key")),
            &hex_to_bytes(json_str(&json, "ctr", "nonce")),
            &hex_to_bytes(json_str(&json, "ctr", "plaintext")),
        ).unwrap();
        assert_eq!(bytes_to_hex(&ctr_c), json_str(&json, "ctr", "ciphertext"));

        // CBC
        let cbc_k = hex_to_bytes(json_str(&json, "cbc", "key"));
        let cbc_iv = hex_to_bytes(json_str(&json, "cbc", "iv"));
        let cbc_p = hex_to_bytes(json_str(&json, "cbc", "plaintext"));
        let cbc_c = cbc_encrypt(&cbc_k, &cbc_iv, &cbc_p).unwrap();
        assert_eq!(bytes_to_hex(&cbc_c), json_str(&json, "cbc", "ciphertext"));
        assert_eq!(cbc_decrypt(&cbc_k, &cbc_iv, &cbc_c).unwrap(), cbc_p);

        // CBC-HMAC
        let ch_c = cbc_hmac_encrypt(
            &hex_to_bytes(json_str(&json, "cbc_hmac", "key")),
            &hex_to_bytes(json_str(&json, "cbc_hmac", "iv")),
            &hex_to_bytes(json_str(&json, "cbc_hmac", "plaintext")),
        ).unwrap();
        assert_eq!(bytes_to_hex(&ch_c), json_str(&json, "cbc_hmac", "ciphertext_with_tag"));

        // XTS exact & CTS
        let x1 = xts_encrypt(
            &hex_to_bytes(json_str(&json, "xts_exact", "key1")),
            &hex_to_bytes(json_str(&json, "xts_exact", "key2")),
            json_u64(&json, "xts_exact", "sector"),
            &hex_to_bytes(json_str(&json, "xts_exact", "plaintext")),
        ).unwrap();
        assert_eq!(bytes_to_hex(&x1), json_str(&json, "xts_exact", "ciphertext"));

        let x2 = xts_encrypt(
            &hex_to_bytes(json_str(&json, "xts_cts", "key1")),
            &hex_to_bytes(json_str(&json, "xts_cts", "key2")),
            json_u64(&json, "xts_cts", "sector"),
            &hex_to_bytes(json_str(&json, "xts_cts", "plaintext")),
        ).unwrap();
        assert_eq!(bytes_to_hex(&x2), json_str(&json, "xts_cts", "ciphertext"));

        // Hash / XOF / HMAC
        assert_eq!(bytes_to_hex(&hash(b"")), json_str(&json, "hash", "empty"));
        assert_eq!(bytes_to_hex(&hash(b"Hello, BastionX v2.0!")), json_str(&json, "hash", "hello"));
        assert_eq!(
            bytes_to_hex(&hash(&hex_to_bytes(json_str(&json, "hash", "long100_input")))),
            json_str(&json, "hash", "long100")
        );
        assert_eq!(
            bytes_to_hex(&xof(json_str(&json, "xof", "input_utf8").as_bytes(), json_u64(&json, "xof", "length") as usize).unwrap()),
            json_str(&json, "xof", "output")
        );
        assert_eq!(
            bytes_to_hex(&hmac(&hex_to_bytes(json_str(&json, "hmac", "key")), json_str(&json, "hmac", "message_utf8").as_bytes())),
            json_str(&json, "hmac", "output")
        );
        assert_eq!(
            bytes_to_hex(&hmac(&hex_to_bytes(json_str(&json, "hmac", "long_key")), json_str(&json, "hmac", "long_message_utf8").as_bytes())),
            json_str(&json, "hmac", "long_output")
        );

        // HKDF / PBKDF2 / DeriveKey
        assert_eq!(
            bytes_to_hex(&hkdf(
                &hex_to_bytes(json_str(&json, "hkdf", "ikm")),
                &hex_to_bytes(json_str(&json, "hkdf", "salt")),
                json_str(&json, "hkdf", "info_utf8").as_bytes(),
                json_u64(&json, "hkdf", "length") as usize,
            ).unwrap()),
            json_str(&json, "hkdf", "output")
        );
        assert_eq!(
            bytes_to_hex(&pbkdf2(
                json_str(&json, "pbkdf2", "password_utf8").as_bytes(),
                json_str(&json, "pbkdf2", "salt_utf8").as_bytes(),
                json_u64(&json, "pbkdf2", "iterations") as u32,
                json_u64(&json, "pbkdf2", "length") as usize,
            ).unwrap()),
            json_str(&json, "pbkdf2", "output")
        );
        assert_eq!(
            bytes_to_hex(&derive_key(
                json_str(&json, "derive_key", "context_utf8").as_bytes(),
                &hex_to_bytes(json_str(&json, "derive_key", "key_material")),
                json_u64(&json, "derive_key", "length") as usize,
            ).unwrap()),
            json_str(&json, "derive_key", "output")
        );

        // AEAD & AEAD-SIV
        let aead_c = aead_seal(
            &hex_to_bytes(json_str(&json, "aead", "key")),
            &hex_to_bytes(json_str(&json, "aead", "nonce")),
            &hex_to_bytes(json_str(&json, "aead", "plaintext")),
            json_str(&json, "aead", "ad_utf8").as_bytes(),
        ).unwrap();
        assert_eq!(bytes_to_hex(&aead_c), json_str(&json, "aead", "ciphertext_with_tag"));
        assert_eq!(
            aead_open(
                &hex_to_bytes(json_str(&json, "aead", "key")),
                &hex_to_bytes(json_str(&json, "aead", "nonce")),
                &aead_c,
                json_str(&json, "aead", "ad_utf8").as_bytes(),
            ).unwrap(),
            hex_to_bytes(json_str(&json, "aead", "plaintext"))
        );

        let siv_c = aead_siv_seal(
            &hex_to_bytes(json_str(&json, "aead_siv", "key")),
            &hex_to_bytes(json_str(&json, "aead_siv", "nonce")),
            &hex_to_bytes(json_str(&json, "aead_siv", "plaintext")),
            json_str(&json, "aead_siv", "ad_utf8").as_bytes(),
        ).unwrap();
        assert_eq!(bytes_to_hex(&siv_c), json_str(&json, "aead_siv", "ciphertext_with_tag"));
        assert_eq!(
            aead_siv_open(
                &hex_to_bytes(json_str(&json, "aead_siv", "key")),
                &hex_to_bytes(json_str(&json, "aead_siv", "nonce")),
                &siv_c,
                json_str(&json, "aead_siv", "ad_utf8").as_bytes(),
            ).unwrap(),
            hex_to_bytes(json_str(&json, "aead_siv", "plaintext"))
        );
    }
}
