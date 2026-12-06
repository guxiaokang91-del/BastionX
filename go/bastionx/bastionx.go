// Package bastionx implements BastionX v2.0 — an enhanced 256-bit SPN+ARX+CrossMix
// symmetric cryptography library with 24 rounds, bijective key schedule, RFC 2104 HMAC,
// 256-bit key-committing AEAD, and nonce-misuse-resistant AEAD-SIV.
package bastionx

import (
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"math"
	"math/bits"
)

const (
	BlockSize                  = 32
	KeySize                    = 32
	NonceSize                  = 24
	TagSize                    = 32
	Rounds                     = 24
	roundKeyWords              = (Rounds + 2) * 8
	HMACBlockSize              = 64
	RecommendedPBKDF2Iters     = 100000
)

var (
	ErrInvalidArg      = errors.New("bastionx: invalid argument")
	ErrAuthFailed      = errors.New("bastionx: authentication/decryption failed")
	ErrCounterOverflow = errors.New("bastionx: CTR 64-bit counter overflow")
)

const (
	gmR1, gmR2, gmR3, gmR4       = 13, 19, 23, 29
	gmR5, gmR6, gmR7, gmR8, gmR9 = 7, 11, 5, 15, 17
	hmR1, hmR2, hmR3, hmR4       = 9, 17, 21, 27
	hmR5, hmR6, hmR7, hmR8, hmR9 = 3, 11, 7, 13, 25
)

var arxInitState = [8]uint32{
	0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
	0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
}

var rc = [Rounds][8]uint32{
	{0x243F6A88, 0x85A308D3, 0x13198A2E, 0x03707344, 0xA4093822, 0x299F31D0, 0x082EFA98, 0xEC4E6C89},
	{0x452821E6, 0x38D01377, 0xBE5466CF, 0x34E90C6C, 0xC0AC29B7, 0xC97C50DD, 0x3F84D5B5, 0xB5470917},
	{0x9216D5D9, 0x8979FB1B, 0xD1310BA6, 0x98DFB5AC, 0x2FFD72DB, 0xD01ADFB7, 0xB8E1AFED, 0x6A267E96},
	{0xBA7C9045, 0xF12C7F99, 0x24A19947, 0xB3916CF7, 0x0801F2E2, 0x858EFC16, 0x636920D8, 0x71574E69},
	{0xA458FEA3, 0xF4933D7E, 0x0D95748F, 0x728EB658, 0x718BCD58, 0x82154AEE, 0x7B54A41D, 0xC25A59B5},
	{0x9C30D539, 0x2AF26013, 0xC5D1B023, 0x286085F0, 0xCA417918, 0xB8DB38EF, 0x8E79DCB0, 0x603A180E},
	{0x6C9E0E8B, 0xB01E8A3E, 0xD71577C1, 0xBD314B27, 0x78AF2FDA, 0x55605C60, 0xE65525F3, 0xAA55AB94},
	{0x57489862, 0x63E81440, 0x55CA396A, 0x2AAB10B6, 0xB4CC5C34, 0x1141E8CE, 0xA15486AF, 0x7C72E993},
	{0xB3EE1411, 0x636FBC2A, 0x2BA9C55D, 0x741831F6, 0xCE5C3E16, 0x9B87931E, 0xAFD6BA33, 0x6C24CF5C},
	{0x7A325381, 0x28958677, 0x3B8F4898, 0x6B4BB9AF, 0xC4BFE81B, 0x66282193, 0x61D809CC, 0xFB21A991},
	{0x487CAC60, 0x5DEC8032, 0xEF845D5D, 0xE98575B1, 0xDC262302, 0xEB651B88, 0x23893E81, 0xD396ACC5},
	{0x0F6D6FF3, 0x83F44239, 0x2E0B4482, 0xA4842004, 0x69C8F04A, 0x9E1F9B5E, 0x21C66842, 0xF6E96C9A},
	{0x670C9C61, 0xABD388F0, 0x6A51A0D2, 0xD8542F68, 0x960FA728, 0xAB5133A3, 0x6EEF0B6C, 0x137A3BE4},
	{0xBA3BF050, 0x7EFB2A98, 0xA1F1651D, 0x39AF0176, 0x66CA593E, 0x82430E88, 0x8CEE8619, 0x456F9FB4},
	{0x7D84A5C3, 0x3B8B5EBE, 0xE06F75D8, 0x85C12073, 0x401A449F, 0x56C16AA6, 0x4ED3AA62, 0x363F7706},
	{0x1BFEDF72, 0x429B023D, 0x37D0D724, 0xD00A1248, 0xDB0FEAD3, 0x49F1C09B, 0x075372C9, 0x80991B7B},
	{0x25D479D8, 0xF6E8DEF7, 0xE3FE501A, 0xB6794C3B, 0x976CE0BD, 0x04C006BA, 0xC1A94FB6, 0x409F60C4},
	{0x5E5C9EC2, 0x196A2463, 0x68FB6FAF, 0x3E6C53B5, 0x1339B2EB, 0x3B52EC6F, 0x6DFC511F, 0x9B30952C},
	{0xCC814544, 0xAF5EBD09, 0xBEE3D004, 0xDE334AFD, 0x660F2807, 0x192E4BB3, 0xC0CBA857, 0x45C8740F},
	{0xD20B5F39, 0xB9D3FBDB, 0x5579C0BD, 0x1A60320A, 0xD6A100C6, 0x402C7279, 0x679F25FE, 0xFB1FA3CC},
	{0x8EA5E9F8, 0xDB3222F8, 0x3C7516DF, 0xFD616B15, 0x2F501EC8, 0xAD0552AB, 0x323DB5FA, 0xFD238760},
	{0x53317B48, 0x3E00DF82, 0x9E5C57BB, 0xCA6F8CA0, 0x1A87562E, 0xDF1769DB, 0xD542A8F6, 0x287EFFC3},
	{0xAC6732C6, 0x8C4F5573, 0x695B27B0, 0xBBCA58C8, 0xE1FFA35D, 0xB8F011A0, 0x10FA3D98, 0xFD2183B8},
	{0x4AFCB56C, 0x2DD1D35B, 0x9A53E479, 0xB6F84565, 0xD28E49BC, 0x4BFB9790, 0xE1DDF2DA, 0xA4CB7E33},
}

var finalConst = [8]uint32{
	0x62FB1341, 0xCEE4C6E8, 0xEF20CADA, 0x36774C01,
	0xD07E9EFE, 0x2BF11FB4, 0x95DBDA4D, 0xAE909198,
}

var sbox0, sbox1, sbox2, sbox3 [256]byte

func init() {
	buildSbox(&sbox0, 0x2D, [8]byte{0xBA, 0xDC, 0x6E, 0x37, 0x9B, 0xCD, 0x67, 0xB1}, 0xAD)
	buildSbox(&sbox1, 0x1B, [8]byte{0xF1, 0xE3, 0xC7, 0x8F, 0x1F, 0x3E, 0x7C, 0xF8}, 0x63)
	buildSbox(&sbox2, 0x1D, [8]byte{0xD5, 0xAB, 0x57, 0xAE, 0x5D, 0xBA, 0x75, 0xEA}, 0x9B)
	buildSbox(&sbox3, 0x2B, [8]byte{0xE5, 0xCB, 0x97, 0x2F, 0x5E, 0xBC, 0x79, 0xF2}, 0x53)
}

func gf8Mul(a, b, poly byte) byte {
	var res byte
	for i := 0; i < 8; i++ {
		mask := byte(0 - (b & 1))
		res ^= a & mask
		carry := byte(0 - ((a >> 7) & 1))
		a = (a << 1) ^ (poly & carry)
		b >>= 1
	}
	return res
}

func gf8Inv(a, poly byte) byte {
	if a == 0 {
		return 0
	}
	res := byte(1)
	base := a
	for exp := 254; exp > 0; exp >>= 1 {
		if (exp & 1) != 0 {
			res = gf8Mul(res, base, poly)
		}
		base = gf8Mul(base, base, poly)
	}
	return res
}

func buildSbox(dst *[256]byte, poly byte, rows [8]byte, c byte) {
	for x := 0; x < 256; x++ {
		inv := gf8Inv(byte(x), poly)
		var out byte
		for bit := 0; bit < 8; bit++ {
			if bits.OnesCount8(inv&rows[bit])&1 != 0 {
				out |= 1 << bit
			}
		}
		dst[x] = out ^ c
	}
}

func sboxWord(x uint32) uint32 {
	return uint32(sbox0[x&0xFF]) |
		(uint32(sbox1[(x>>8)&0xFF]) << 8) |
		(uint32(sbox2[(x>>16)&0xFF]) << 16) |
		(uint32(sbox3[(x>>24)&0xFF]) << 24)
}

func wipeBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func wipeU32(s []uint32) {
	for i := range s {
		s[i] = 0
	}
}

func mixChannel(s *[8]uint32, i0, i2, i4, i6 int, r1, r2, r3, r4, r5, r6, r7, r8, r9 int) {
	a, b, c, d := s[i0], s[i2], s[i4], s[i6]
	a += bits.RotateLeft32(b, -r5)
	d = bits.RotateLeft32(d^a, -r1)
	c += bits.RotateLeft32(d, -r6)
	b = bits.RotateLeft32(b^c, -r2)
	a ^= bits.RotateLeft32(c, -r9)
	a += bits.RotateLeft32(b, -r7)
	d = bits.RotateLeft32(d^a, -r3)
	c += bits.RotateLeft32(d, -r8)
	b = bits.RotateLeft32(b^c, -r4)
	s[i0], s[i2], s[i4], s[i6] = a, b, c, d
}

func invMixChannel(s *[8]uint32, i0, i2, i4, i6 int, r1, r2, r3, r4, r5, r6, r7, r8, r9 int) {
	a, b, c, d := s[i0], s[i2], s[i4], s[i6]
	b = bits.RotateLeft32(b, r4) ^ c
	c -= bits.RotateLeft32(d, -r8)
	d = bits.RotateLeft32(d, r3) ^ a
	a -= bits.RotateLeft32(b, -r7)
	a ^= bits.RotateLeft32(c, -r9)
	b = bits.RotateLeft32(b, r2) ^ c
	c -= bits.RotateLeft32(d, -r6)
	d = bits.RotateLeft32(d, r1) ^ a
	a -= bits.RotateLeft32(b, -r5)
	s[i0], s[i2], s[i4], s[i6] = a, b, c, d
}

func gMix(s *[8]uint32) {
	mixChannel(s, 0, 2, 4, 6, gmR1, gmR2, gmR3, gmR4, gmR5, gmR6, gmR7, gmR8, gmR9)
	mixChannel(s, 1, 3, 5, 7, gmR1, gmR2, gmR3, gmR4, gmR5, gmR6, gmR7, gmR8, gmR9)
}

func invGMix(s *[8]uint32) {
	invMixChannel(s, 0, 2, 4, 6, gmR1, gmR2, gmR3, gmR4, gmR5, gmR6, gmR7, gmR8, gmR9)
	invMixChannel(s, 1, 3, 5, 7, gmR1, gmR2, gmR3, gmR4, gmR5, gmR6, gmR7, gmR8, gmR9)
}

func hMix(s *[8]uint32) {
	mixChannel(s, 0, 2, 4, 6, hmR1, hmR2, hmR3, hmR4, hmR5, hmR6, hmR7, hmR8, hmR9)
	mixChannel(s, 1, 3, 5, 7, hmR1, hmR2, hmR3, hmR4, hmR5, hmR6, hmR7, hmR8, hmR9)
}

func invHMix(s *[8]uint32) {
	invMixChannel(s, 0, 2, 4, 6, hmR1, hmR2, hmR3, hmR4, hmR5, hmR6, hmR7, hmR8, hmR9)
	invMixChannel(s, 1, 3, 5, 7, hmR1, hmR2, hmR3, hmR4, hmR5, hmR6, hmR7, hmR8, hmR9)
}

func crossMix(s *[8]uint32) {
	s[0] ^= bits.RotateLeft32(s[1], -7)
	s[2] ^= bits.RotateLeft32(s[3], -11)
	s[4] ^= bits.RotateLeft32(s[5], -19)
	s[6] ^= bits.RotateLeft32(s[7], -23)
	s[1] += bits.RotateLeft32(s[2], -5)
	s[3] += bits.RotateLeft32(s[4], -13)
	s[5] += bits.RotateLeft32(s[6], -17)
	s[7] += bits.RotateLeft32(s[0], -29)
}

func invCrossMix(s *[8]uint32) {
	s[7] -= bits.RotateLeft32(s[0], -29)
	s[5] -= bits.RotateLeft32(s[6], -17)
	s[3] -= bits.RotateLeft32(s[4], -13)
	s[1] -= bits.RotateLeft32(s[2], -5)
	s[6] ^= bits.RotateLeft32(s[7], -23)
	s[4] ^= bits.RotateLeft32(s[5], -19)
	s[2] ^= bits.RotateLeft32(s[3], -11)
	s[0] ^= bits.RotateLeft32(s[1], -7)
}

func shiftRows(s *[8]uint32) {
	t := s[0]
	s[0] = s[2]; s[2] = s[7]; s[7] = s[1]; s[1] = s[5]
	s[5] = s[4]; s[4] = s[3]; s[3] = s[6]; s[6] = t
}

func invShiftRows(s *[8]uint32) {
	t := s[0]
	s[0] = s[6]; s[6] = s[3]; s[3] = s[4]; s[4] = s[5]
	s[5] = s[1]; s[1] = s[7]; s[7] = s[2]; s[2] = t
}

func expandKey(key []byte) ([roundKeyWords]uint32, error) {
	var w [roundKeyWords]uint32
	if len(key) != KeySize {
		return w, ErrInvalidArg
	}
	var ks [8]uint32
	for j := 0; j < 8; j++ {
		ks[j] = binary.LittleEndian.Uint32(key[j*4:])
		w[j] = ks[j]
	}
	for step := 1; step <= Rounds+1; step++ {
		rcRow := rc[(step-1)%Rounds]
		stepMul := uint32(step) * 0x9E3779B9
		for j := 0; j < 8; j++ {
			ks[j] ^= rcRow[j] + stepMul
		}
		for j := 0; j < 8; j++ {
			ks[j] = sboxWord(ks[j])
		}
		gMix(&ks); crossMix(&ks); shiftRows(&ks)
		hMix(&ks); crossMix(&ks); shiftRows(&ks)
		for j := 0; j < 8; j++ {
			w[step*8+j] = ks[j]
		}
	}
	wipeU32(ks[:])
	return w, nil
}

func encryptBlockRaw(w *[roundKeyWords]uint32, in, out []byte) {
	var s [8]uint32
	for i := 0; i < 8; i++ {
		s[i] = binary.LittleEndian.Uint32(in[i*4:]) ^ w[i]
	}
	for r := 0; r < Rounds; r++ {
		if r&1 == 0 {
			gMix(&s)
		} else {
			hMix(&s)
		}
		crossMix(&s)
		shiftRows(&s)
		base := 8 + r*8
		if r&1 == 0 {
			for i := 0; i < 8; i++ {
				s[i] ^= w[base+i]
			}
		} else {
			for i := 0; i < 8; i++ {
				s[i] += w[base+i]
			}
		}
	}
	outBase := (Rounds + 1) * 8
	for i := 0; i < 8; i++ {
		binary.LittleEndian.PutUint32(out[i*4:], s[i]^w[outBase+i])
	}
	wipeU32(s[:])
}

func decryptBlockRaw(w *[roundKeyWords]uint32, in, out []byte) {
	var s [8]uint32
	outBase := (Rounds + 1) * 8
	for i := 0; i < 8; i++ {
		s[i] = binary.LittleEndian.Uint32(in[i*4:]) ^ w[outBase+i]
	}
	for r := Rounds - 1; r >= 0; r-- {
		base := 8 + r*8
		if r&1 == 0 {
			for i := 0; i < 8; i++ {
				s[i] ^= w[base+i]
			}
		} else {
			for i := 0; i < 8; i++ {
				s[i] -= w[base+i]
			}
		}
		invShiftRows(&s)
		invCrossMix(&s)
		if r&1 == 0 {
			invGMix(&s)
		} else {
			invHMix(&s)
		}
	}
	for i := 0; i < 8; i++ {
		binary.LittleEndian.PutUint32(out[i*4:], s[i]^w[i])
	}
	wipeU32(s[:])
}

func BlockEncrypt(key, plaintext []byte) ([]byte, error) {
	if len(plaintext) != BlockSize {
		return nil, ErrInvalidArg
	}
	w, err := expandKey(key)
	if err != nil {
		return nil, err
	}
	defer wipeU32(w[:])
	out := make([]byte, BlockSize)
	encryptBlockRaw(&w, plaintext, out)
	return out, nil
}

func BlockDecrypt(key, ciphertext []byte) ([]byte, error) {
	if len(ciphertext) != BlockSize {
		return nil, ErrInvalidArg
	}
	w, err := expandKey(key)
	if err != nil {
		return nil, err
	}
	defer wipeU32(w[:])
	out := make([]byte, BlockSize)
	decryptBlockRaw(&w, ciphertext, out)
	return out, nil
}

func CTRCrypt(key, nonce, data []byte) ([]byte, error) {
	if len(nonce) != NonceSize {
		return nil, ErrInvalidArg
	}
	w, err := expandKey(key)
	if err != nil {
		return nil, err
	}
	defer wipeU32(w[:])
	out := make([]byte, len(data))
	var counterBlock, ks [BlockSize]byte
	copy(counterBlock[:NonceSize], nonce)
	var counter uint64
	for off := 0; off < len(data); {
		binary.LittleEndian.PutUint64(counterBlock[24:], counter)
		encryptBlockRaw(&w, counterBlock[:], ks[:])
		chunk := BlockSize
		if rem := len(data) - off; rem < chunk {
			chunk = rem
		}
		for i := 0; i < chunk; i++ {
			out[off+i] = data[off+i] ^ ks[i]
		}
		off += chunk
		if off < len(data) {
			if counter == math.MaxUint64 {
				wipeBytes(out)
				return nil, ErrCounterOverflow
			}
			counter++
		}
	}
	wipeBytes(counterBlock[:])
	wipeBytes(ks[:])
	return out, nil
}

func CBCEncrypt(key, iv, plaintext []byte) ([]byte, error) {
	if len(iv) != BlockSize {
		return nil, ErrInvalidArg
	}
	w, err := expandKey(key)
	if err != nil {
		return nil, err
	}
	defer wipeU32(w[:])
	padLen := BlockSize - (len(plaintext) % BlockSize)
	totalLen := len(plaintext) + padLen
	out := make([]byte, totalLen)
	var prev, blk [BlockSize]byte
	copy(prev[:], iv)
	for off := 0; off < totalLen; off += BlockSize {
		for i := 0; i < BlockSize; i++ {
			var pb byte
			if off+i < len(plaintext) {
				pb = plaintext[off+i]
			} else {
				pb = byte(padLen)
			}
			blk[i] = pb ^ prev[i]
		}
		encryptBlockRaw(&w, blk[:], out[off:off+BlockSize])
		copy(prev[:], out[off:off+BlockSize])
	}
	wipeBytes(prev[:])
	wipeBytes(blk[:])
	return out, nil
}

func CBCDecrypt(key, iv, ciphertext []byte) ([]byte, error) {
	if len(iv) != BlockSize {
		return nil, ErrInvalidArg
	}
	if len(ciphertext) == 0 || len(ciphertext)%BlockSize != 0 {
		return nil, ErrAuthFailed
	}
	w, err := expandKey(key)
	if err != nil {
		return nil, err
	}
	defer wipeU32(w[:])
	out := make([]byte, len(ciphertext))
	var prev, dec [BlockSize]byte
	copy(prev[:], iv)
	for off := 0; off < len(ciphertext); off += BlockSize {
		decryptBlockRaw(&w, ciphertext[off:off+BlockSize], dec[:])
		for i := 0; i < BlockSize; i++ {
			out[off+i] = dec[i] ^ prev[i]
		}
		copy(prev[:], ciphertext[off:off+BlockSize])
	}
	wipeBytes(prev[:])
	wipeBytes(dec[:])

	lastOff := len(out) - BlockSize
	padLen := uint32(out[len(out)-1])
	bad := ((padLen - 1) >> 31) | ((uint32(BlockSize) - padLen) >> 31)
	for i := uint32(0); i < BlockSize; i++ {
		dist := uint32(BlockSize) - i
		inPad := ((dist - padLen - 1) >> 31) & 1
		bad |= (uint32(out[lastOff+int(i)]) ^ padLen) & (0 - inPad)
	}
	if bad != 0 {
		wipeBytes(out)
		return nil, ErrAuthFailed
	}
	res := make([]byte, len(out)-int(padLen))
	copy(res, out[:len(res)])
	wipeBytes(out)
	return res, nil
}

func gfMul2_256(tweak *[BlockSize]byte) {
	carry := (tweak[0] >> 7) & 1
	for i := 0; i < 31; i++ {
		tweak[i] = (tweak[i] << 1) | (tweak[i+1] >> 7)
	}
	tweak[31] <<= 1
	mask := byte(0 - carry)
	tweak[30] ^= 0x04 & mask
	tweak[31] ^= 0x25 & mask
}

func XTSEncrypt(key1, key2 []byte, sectorNum uint64, plaintext []byte) ([]byte, error) {
	if len(key1) != KeySize || len(key2) != KeySize || len(plaintext) < BlockSize {
		return nil, ErrInvalidArg
	}
	if subtle.ConstantTimeCompare(key1, key2) == 1 {
		return nil, ErrInvalidArg
	}
	w1, _ := expandKey(key1)
	w2, _ := expandKey(key2)
	defer wipeU32(w1[:])
	defer wipeU32(w2[:])
	var tweakIn, tweak, tmp, enc [BlockSize]byte
	binary.LittleEndian.PutUint64(tweakIn[24:], sectorNum)
	encryptBlockRaw(&w2, tweakIn[:], tweak[:])
	out := make([]byte, len(plaintext))
	full := len(plaintext) / BlockSize
	rem := len(plaintext) % BlockSize
	if rem == 0 {
		for b := 0; b < full; b++ {
			off := b * BlockSize
			for i := 0; i < BlockSize; i++ {
				tmp[i] = plaintext[off+i] ^ tweak[i]
			}
			encryptBlockRaw(&w1, tmp[:], enc[:])
			for i := 0; i < BlockSize; i++ {
				out[off+i] = enc[i] ^ tweak[i]
			}
			gfMul2_256(&tweak)
		}
	} else {
		for b := 0; b < full-1; b++ {
			off := b * BlockSize
			for i := 0; i < BlockSize; i++ {
				tmp[i] = plaintext[off+i] ^ tweak[i]
			}
			encryptBlockRaw(&w1, tmp[:], enc[:])
			for i := 0; i < BlockSize; i++ {
				out[off+i] = enc[i] ^ tweak[i]
			}
			gfMul2_256(&tweak)
		}
		lastOff := (full - 1) * BlockSize
		var cPrev, combined [BlockSize]byte
		for i := 0; i < BlockSize; i++ {
			tmp[i] = plaintext[lastOff+i] ^ tweak[i]
		}
		encryptBlockRaw(&w1, tmp[:], enc[:])
		for i := 0; i < BlockSize; i++ {
			cPrev[i] = enc[i] ^ tweak[i]
		}
		copy(out[full*BlockSize:], cPrev[:rem])
		copy(combined[:rem], plaintext[full*BlockSize:])
		copy(combined[rem:], cPrev[rem:])
		gfMul2_256(&tweak)
		for i := 0; i < BlockSize; i++ {
			tmp[i] = combined[i] ^ tweak[i]
		}
		encryptBlockRaw(&w1, tmp[:], enc[:])
		for i := 0; i < BlockSize; i++ {
			out[lastOff+i] = enc[i] ^ tweak[i]
		}
	}
	return out, nil
}

func XTSDecrypt(key1, key2 []byte, sectorNum uint64, ciphertext []byte) ([]byte, error) {
	if len(key1) != KeySize || len(key2) != KeySize || len(ciphertext) < BlockSize {
		return nil, ErrInvalidArg
	}
	if subtle.ConstantTimeCompare(key1, key2) == 1 {
		return nil, ErrInvalidArg
	}
	w1, _ := expandKey(key1)
	w2, _ := expandKey(key2)
	defer wipeU32(w1[:])
	defer wipeU32(w2[:])
	var tweakIn, tweak, tmp, dec [BlockSize]byte
	binary.LittleEndian.PutUint64(tweakIn[24:], sectorNum)
	encryptBlockRaw(&w2, tweakIn[:], tweak[:])
	out := make([]byte, len(ciphertext))
	full := len(ciphertext) / BlockSize
	rem := len(ciphertext) % BlockSize
	if rem == 0 {
		for b := 0; b < full; b++ {
			off := b * BlockSize
			for i := 0; i < BlockSize; i++ {
				tmp[i] = ciphertext[off+i] ^ tweak[i]
			}
			decryptBlockRaw(&w1, tmp[:], dec[:])
			for i := 0; i < BlockSize; i++ {
				out[off+i] = dec[i] ^ tweak[i]
			}
			gfMul2_256(&tweak)
		}
	} else {
		for b := 0; b < full-1; b++ {
			off := b * BlockSize
			for i := 0; i < BlockSize; i++ {
				tmp[i] = ciphertext[off+i] ^ tweak[i]
			}
			decryptBlockRaw(&w1, tmp[:], dec[:])
			for i := 0; i < BlockSize; i++ {
				out[off+i] = dec[i] ^ tweak[i]
			}
			gfMul2_256(&tweak)
		}
		tweakPrev := tweak
		gfMul2_256(&tweak)
		lastOff := (full - 1) * BlockSize
		var combined, cPrev [BlockSize]byte
		for i := 0; i < BlockSize; i++ {
			tmp[i] = ciphertext[lastOff+i] ^ tweak[i]
		}
		decryptBlockRaw(&w1, tmp[:], dec[:])
		for i := 0; i < BlockSize; i++ {
			combined[i] = dec[i] ^ tweak[i]
		}
		copy(out[full*BlockSize:], combined[:rem])
		copy(cPrev[:rem], ciphertext[full*BlockSize:])
		copy(cPrev[rem:], combined[rem:])
		for i := 0; i < BlockSize; i++ {
			tmp[i] = cPrev[i] ^ tweakPrev[i]
		}
		decryptBlockRaw(&w1, tmp[:], dec[:])
		for i := 0; i < BlockSize; i++ {
			out[lastOff+i] = dec[i] ^ tweakPrev[i]
		}
	}
	return out, nil
}

func compressBlock(state *[8]uint32, block []byte, isLast bool) {
	var m, orig, s [8]uint32
	for i := 0; i < 8; i++ {
		m[i] = binary.LittleEndian.Uint32(block[i*4:])
		orig[i] = state[i]
		v := orig[i] + m[i]
		if isLast {
			v += finalConst[i]
		}
		s[i] = v
	}
	for r := 0; r < Rounds; r++ {
		if r&1 == 0 {
			gMix(&s)
		} else {
			hMix(&s)
		}
		crossMix(&s)
		shiftRows(&s)
		for i := 0; i < 8; i++ {
			s[i] ^= rc[r][i]
		}
	}
	for i := 0; i < 8; i++ {
		state[i] = (s[i] ^ orig[i]) + m[i]
	}
}

func Hash(data []byte) [BlockSize]byte {
	state := arxInitState
	full := len(data) / BlockSize
	for b := 0; b < full; b++ {
		compressBlock(&state, data[b*BlockSize:(b+1)*BlockSize], false)
	}
	rem := len(data) % BlockSize
	bitLen := uint64(len(data)) * 8
	needTwo := rem > (BlockSize - 9)
	padTotal := BlockSize
	if needTwo {
		padTotal = BlockSize * 2
	}
	var padBuf [BlockSize * 2]byte
	copy(padBuf[:rem], data[full*BlockSize:])
	padBuf[rem] = 0x80
	binary.LittleEndian.PutUint64(padBuf[padTotal-8:], bitLen)
	if needTwo {
		compressBlock(&state, padBuf[:BlockSize], false)
		compressBlock(&state, padBuf[BlockSize:], true)
	} else {
		compressBlock(&state, padBuf[:BlockSize], true)
	}
	var out [BlockSize]byte
	for i := 0; i < 8; i++ {
		binary.LittleEndian.PutUint32(out[i*4:], state[i])
	}
	return out
}

func XOF(data []byte, length int) ([]byte, error) {
	if length < 0 {
		return nil, ErrInvalidArg
	}
	if length == 0 {
		return []byte{}, nil
	}
	dom := make([]byte, 1+len(data))
	dom[0] = 0x01
	copy(dom[1:], data)
	seed := Hash(dom)
	zeros := make([]byte, length)
	return CTRCrypt(seed[:], []byte("BastionX-v2-XOF-Nonce000"), zeros)
}

func HMAC(key, data []byte) [BlockSize]byte {
	var kBlock [HMACBlockSize]byte
	if len(key) > HMACBlockSize {
		kh := Hash(key)
		copy(kBlock[:], kh[:])
	} else {
		copy(kBlock[:], key)
	}
	var ipad, opad [HMACBlockSize]byte
	for i := 0; i < HMACBlockSize; i++ {
		ipad[i] = kBlock[i] ^ 0x36
		opad[i] = kBlock[i] ^ 0x5c
	}
	innerIn := make([]byte, HMACBlockSize+len(data))
	copy(innerIn[:HMACBlockSize], ipad[:])
	copy(innerIn[HMACBlockSize:], data)
	innerHash := Hash(innerIn)
	var outerIn [HMACBlockSize + BlockSize]byte
	copy(outerIn[:HMACBlockSize], opad[:])
	copy(outerIn[HMACBlockSize:], innerHash[:])
	out := Hash(outerIn[:])
	wipeBytes(kBlock[:])
	wipeBytes(ipad[:])
	wipeBytes(opad[:])
	wipeBytes(innerIn)
	wipeBytes(innerHash[:])
	wipeBytes(outerIn[:])
	return out
}

func HKDFExtract(salt, ikm []byte) [BlockSize]byte {
	if len(salt) == 0 {
		var zero [BlockSize]byte
		return HMAC(zero[:], ikm)
	}
	return HMAC(salt, ikm)
}

func HKDFExpand(prk, info []byte, length int) ([]byte, error) {
	if length < 0 || length > 255*BlockSize {
		return nil, ErrInvalidArg
	}
	if length == 0 {
		return []byte{}, nil
	}
	n := (length + BlockSize - 1) / BlockSize
	okm := make([]byte, 0, n*BlockSize)
	var prev []byte
	for i := 1; i <= n; i++ {
		inp := make([]byte, 0, len(prev)+len(info)+1)
		inp = append(inp, prev...)
		inp = append(inp, info...)
		inp = append(inp, byte(i))
		blk := HMAC(prk, inp)
		prev = blk[:]
		okm = append(okm, prev...)
	}
	return okm[:length], nil
}

func HKDF(ikm, salt, info []byte, length int) ([]byte, error) {
	prk := HKDFExtract(salt, ikm)
	defer wipeBytes(prk[:])
	return HKDFExpand(prk[:], info, length)
}

func PBKDF2(password, salt []byte, iterations, keyLen int) ([]byte, error) {
	if iterations < 1 || keyLen < 1 {
		return nil, ErrInvalidArg
	}
	blocks := (keyLen + BlockSize - 1) / BlockSize
	dk := make([]byte, 0, blocks*BlockSize)
	saltBlock := make([]byte, len(salt)+4)
	copy(saltBlock, salt)
	for i := 1; i <= blocks; i++ {
		binary.BigEndian.PutUint32(saltBlock[len(salt):], uint32(i))
		u := HMAC(password, saltBlock)
		f := u
		for j := 2; j <= iterations; j++ {
			u = HMAC(password, u[:])
			for k := 0; k < BlockSize; k++ {
				f[k] ^= u[k]
			}
		}
		dk = append(dk, f[:]...)
	}
	return dk[:keyLen], nil
}

func DeriveKey(context, keyMaterial []byte, length int) ([]byte, error) {
	if length < 1 || length > 255*BlockSize {
		return nil, ErrInvalidArg
	}
	prefix := []byte("BastionX-v2-DeriveKey\x00")
	msg := make([]byte, 0, len(prefix)+8+len(context)+len(keyMaterial))
	msg = append(msg, prefix...)
	var lenBuf [8]byte
	binary.LittleEndian.PutUint64(lenBuf[:], uint64(len(context)))
	msg = append(msg, lenBuf[:]...)
	msg = append(msg, context...)
	msg = append(msg, keyMaterial...)
	var zeroKey [BlockSize]byte
	baseKey := HMAC(zeroKey[:], msg)
	defer wipeBytes(baseKey[:])
	return HKDFExpand(baseKey[:], []byte("BastionX-v2-DK-Expand"), length)
}

func CBCHMACEncrypt(key, iv, plaintext []byte) ([]byte, error) {
	if len(key) != KeySize || len(iv) != BlockSize {
		return nil, ErrInvalidArg
	}
	prk := HKDFExtract(iv, key)
	defer wipeBytes(prk[:])
	encKey, _ := HKDFExpand(prk[:], []byte("BastionX-v2-CBCHMAC-Enc"), KeySize)
	macKey, _ := HKDFExpand(prk[:], []byte("BastionX-v2-CBCHMAC-Mac"), KeySize)
	defer wipeBytes(encKey)
	defer wipeBytes(macKey)
	ct, err := CBCEncrypt(encKey, iv, plaintext)
	if err != nil {
		return nil, err
	}
	macIn := make([]byte, 0, len(iv)+len(ct)+8)
	macIn = append(macIn, iv...)
	macIn = append(macIn, ct...)
	var lenBuf [8]byte
	binary.LittleEndian.PutUint64(lenBuf[:], uint64(len(ct)))
	macIn = append(macIn, lenBuf[:]...)
	tag := HMAC(macKey, macIn)
	return append(ct, tag[:]...), nil
}

func CBCHMACDecrypt(key, iv, ctWithTag []byte) ([]byte, error) {
	if len(key) != KeySize || len(iv) != BlockSize {
		return nil, ErrInvalidArg
	}
	if len(ctWithTag) < BlockSize+TagSize {
		return nil, ErrAuthFailed
	}
	ct := ctWithTag[:len(ctWithTag)-TagSize]
	tag := ctWithTag[len(ctWithTag)-TagSize:]
	prk := HKDFExtract(iv, key)
	defer wipeBytes(prk[:])
	encKey, _ := HKDFExpand(prk[:], []byte("BastionX-v2-CBCHMAC-Enc"), KeySize)
	macKey, _ := HKDFExpand(prk[:], []byte("BastionX-v2-CBCHMAC-Mac"), KeySize)
	defer wipeBytes(encKey)
	defer wipeBytes(macKey)
	macIn := make([]byte, 0, len(iv)+len(ct)+8)
	macIn = append(macIn, iv...)
	macIn = append(macIn, ct...)
	var lenBuf [8]byte
	binary.LittleEndian.PutUint64(lenBuf[:], uint64(len(ct)))
	macIn = append(macIn, lenBuf[:]...)
	expected := HMAC(macKey, macIn)
	if subtle.ConstantTimeCompare(tag, expected[:]) != 1 {
		return nil, ErrAuthFailed
	}
	return CBCDecrypt(encKey, iv, ct)
}

func AEADSeal(key, nonce, plaintext, ad []byte) ([]byte, error) {
	if len(key) != KeySize || len(nonce) != NonceSize {
		return nil, ErrInvalidArg
	}
	prk := HKDFExtract(nonce, key)
	defer wipeBytes(prk[:])
	encKey, _ := HKDFExpand(prk[:], []byte("BastionX-v2-AEAD-Enc"), KeySize)
	macKey, _ := HKDFExpand(prk[:], []byte("BastionX-v2-AEAD-Mac"), KeySize)
	commitKey, _ := HKDFExpand(prk[:], []byte("BastionX-v2-AEAD-Commit"), KeySize)
	defer wipeBytes(encKey)
	defer wipeBytes(macKey)
	defer wipeBytes(commitKey)
	ct, err := CTRCrypt(encKey, nonce, plaintext)
	if err != nil {
		return nil, err
	}
	macIn := make([]byte, 0, KeySize+NonceSize+len(ad)+len(ct)+16)
	macIn = append(macIn, commitKey...)
	macIn = append(macIn, nonce...)
	macIn = append(macIn, ad...)
	macIn = append(macIn, ct...)
	var lens [16]byte
	binary.LittleEndian.PutUint64(lens[0:8], uint64(len(ad)))
	binary.LittleEndian.PutUint64(lens[8:16], uint64(len(ct)))
	macIn = append(macIn, lens[:]...)
	tag := HMAC(macKey, macIn)
	return append(ct, tag[:]...), nil
}

func AEADOpen(key, nonce, ctWithTag, ad []byte) ([]byte, error) {
	if len(key) != KeySize || len(nonce) != NonceSize {
		return nil, ErrInvalidArg
	}
	if len(ctWithTag) < TagSize {
		return nil, ErrAuthFailed
	}
	ct := ctWithTag[:len(ctWithTag)-TagSize]
	tag := ctWithTag[len(ctWithTag)-TagSize:]
	prk := HKDFExtract(nonce, key)
	defer wipeBytes(prk[:])
	encKey, _ := HKDFExpand(prk[:], []byte("BastionX-v2-AEAD-Enc"), KeySize)
	macKey, _ := HKDFExpand(prk[:], []byte("BastionX-v2-AEAD-Mac"), KeySize)
	commitKey, _ := HKDFExpand(prk[:], []byte("BastionX-v2-AEAD-Commit"), KeySize)
	defer wipeBytes(encKey)
	defer wipeBytes(macKey)
	defer wipeBytes(commitKey)
	macIn := make([]byte, 0, KeySize+NonceSize+len(ad)+len(ct)+16)
	macIn = append(macIn, commitKey...)
	macIn = append(macIn, nonce...)
	macIn = append(macIn, ad...)
	macIn = append(macIn, ct...)
	var lens [16]byte
	binary.LittleEndian.PutUint64(lens[0:8], uint64(len(ad)))
	binary.LittleEndian.PutUint64(lens[8:16], uint64(len(ct)))
	macIn = append(macIn, lens[:]...)
	expected := HMAC(macKey, macIn)
	if subtle.ConstantTimeCompare(tag, expected[:]) != 1 {
		return nil, ErrAuthFailed
	}
	return CTRCrypt(encKey, nonce, ct)
}

func AEADSIVSeal(key, nonce, plaintext, ad []byte) ([]byte, error) {
	if len(key) != KeySize || len(nonce) != NonceSize {
		return nil, ErrInvalidArg
	}
	prk := HKDFExtract(nonce, key)
	defer wipeBytes(prk[:])
	sivKey, _ := HKDFExpand(prk[:], []byte("BastionX-v2-SIV-Mac"), KeySize)
	encKey, _ := HKDFExpand(prk[:], []byte("BastionX-v2-SIV-Enc"), KeySize)
	commitKey, _ := HKDFExpand(prk[:], []byte("BastionX-v2-SIV-Commit"), KeySize)
	defer wipeBytes(sivKey)
	defer wipeBytes(encKey)
	defer wipeBytes(commitKey)
	macIn := make([]byte, 0, KeySize+NonceSize+len(ad)+len(plaintext)+16)
	macIn = append(macIn, commitKey...)
	macIn = append(macIn, nonce...)
	macIn = append(macIn, ad...)
	macIn = append(macIn, plaintext...)
	var lens [16]byte
	binary.LittleEndian.PutUint64(lens[0:8], uint64(len(ad)))
	binary.LittleEndian.PutUint64(lens[8:16], uint64(len(plaintext)))
	macIn = append(macIn, lens[:]...)
	tag := HMAC(sivKey, macIn)
	ct, err := CTRCrypt(encKey, tag[:NonceSize], plaintext)
	if err != nil {
		return nil, err
	}
	return append(ct, tag[:]...), nil
}

func AEADSIVOpen(key, nonce, ctWithTag, ad []byte) ([]byte, error) {
	if len(key) != KeySize || len(nonce) != NonceSize {
		return nil, ErrInvalidArg
	}
	if len(ctWithTag) < TagSize {
		return nil, ErrAuthFailed
	}
	ct := ctWithTag[:len(ctWithTag)-TagSize]
	tag := ctWithTag[len(ctWithTag)-TagSize:]
	prk := HKDFExtract(nonce, key)
	defer wipeBytes(prk[:])
	sivKey, _ := HKDFExpand(prk[:], []byte("BastionX-v2-SIV-Mac"), KeySize)
	encKey, _ := HKDFExpand(prk[:], []byte("BastionX-v2-SIV-Enc"), KeySize)
	commitKey, _ := HKDFExpand(prk[:], []byte("BastionX-v2-SIV-Commit"), KeySize)
	defer wipeBytes(sivKey)
	defer wipeBytes(encKey)
	defer wipeBytes(commitKey)
	pt, err := CTRCrypt(encKey, tag[:NonceSize], ct)
	if err != nil {
		return nil, err
	}
	macIn := make([]byte, 0, KeySize+NonceSize+len(ad)+len(pt)+16)
	macIn = append(macIn, commitKey...)
	macIn = append(macIn, nonce...)
	macIn = append(macIn, ad...)
	macIn = append(macIn, pt...)
	var lens [16]byte
	binary.LittleEndian.PutUint64(lens[0:8], uint64(len(ad)))
	binary.LittleEndian.PutUint64(lens[8:16], uint64(len(pt)))
	macIn = append(macIn, lens[:]...)
	expected := HMAC(sivKey, macIn)
	if subtle.ConstantTimeCompare(tag, expected[:]) != 1 {
		wipeBytes(pt)
		return nil, ErrAuthFailed
	}
	return pt, nil
}
