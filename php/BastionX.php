<?php
declare(strict_types=1);

/**
 * BastionX v2.0 — 加强加密跨平台对称密码算法库 (Pure PHP 7.4+/8.x, Zero Dependencies)
 * Bit-for-bit interoperable with BastionX C++ / JS / Python / Go / Rust implementations.
 */
final class BastionXException extends RuntimeException {}

final class BastionX
{
    public const BLOCK_SIZE = 32;
    public const KEY_SIZE = 32;
    public const NONCE_SIZE = 24;
    public const TAG_SIZE = 32;
    public const ROUNDS = 24;
    public const HMAC_BLOCK_SIZE = 64;
    public const RECOMMENDED_PBKDF2_ITERATIONS = 100000;

    private const GM_R1 = 13; private const GM_R2 = 19; private const GM_R3 = 23; private const GM_R4 = 29;
    private const GM_R5 = 7;  private const GM_R6 = 11; private const GM_R7 = 5;  private const GM_R8 = 15; private const GM_R9 = 17;
    private const HM_R1 = 9;  private const HM_R2 = 17; private const HM_R3 = 21; private const HM_R4 = 27;
    private const HM_R5 = 3;  private const HM_R6 = 11; private const HM_R7 = 7;  private const HM_R8 = 13; private const HM_R9 = 25;

    private const ARX_INIT_STATE = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];

    private const RC = [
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

    private const FINAL_CONST = [
        0x62FB1341, 0xCEE4C6E8, 0xEF20CADA, 0x36774C01,
        0xD07E9EFE, 0x2BF11FB4, 0x95DBDA4D, 0xAE909198,
    ];

    /** @var array<int,int>|null */
    private static ?array $sbox0 = null;
    /** @var array<int,int>|null */
    private static ?array $sbox1 = null;
    /** @var array<int,int>|null */
    private static ?array $sbox2 = null;
    /** @var array<int,int>|null */
    private static ?array $sbox3 = null;

    private static function initSboxes(): void
    {
        if (self::$sbox0 !== null) {
            return;
        }
        if (PHP_INT_SIZE < 8) {
            throw new BastionXException('BastionX PHP requires 64-bit PHP');
        }
        self::$sbox0 = self::buildSbox(0x2D, [0xBA, 0xDC, 0x6E, 0x37, 0x9B, 0xCD, 0x67, 0xB1], 0xAD);
        self::$sbox1 = self::buildSbox(0x1B, [0xF1, 0xE3, 0xC7, 0x8F, 0x1F, 0x3E, 0x7C, 0xF8], 0x63);
        self::$sbox2 = self::buildSbox(0x1D, [0xD5, 0xAB, 0x57, 0xAE, 0x5D, 0xBA, 0x75, 0xEA], 0x9B);
        self::$sbox3 = self::buildSbox(0x2B, [0xE5, 0xCB, 0x97, 0x2F, 0x5E, 0xBC, 0x79, 0xF2], 0x53);
    }

    private static function gf8Mul(int $a, int $b, int $poly): int
    {
        $res = 0;
        for ($i = 0; $i < 8; $i++) {
            $mask = -($b & 1);
            $res ^= ($a & $mask);
            $carry = -(($a >> 7) & 1);
            $a = (($a << 1) & 0xFF) ^ ($poly & $carry);
            $b >>= 1;
        }
        return $res & 0xFF;
    }

    private static function gf8Inv(int $a, int $poly): int
    {
        if ($a === 0) {
            return 0;
        }
        $res = 1;
        $base = $a;
        for ($exp = 254; $exp > 0; $exp >>= 1) {
            if (($exp & 1) !== 0) {
                $res = self::gf8Mul($res, $base, $poly);
            }
            $base = self::gf8Mul($base, $base, $poly);
        }
        return $res;
    }

    private static function parity8(int $v): int
    {
        $v ^= $v >> 4;
        $v ^= $v >> 2;
        $v ^= $v >> 1;
        return $v & 1;
    }

    /**
     * @param array<int,int> $rows
     * @return array<int,int>
     */
    private static function buildSbox(int $poly, array $rows, int $c): array
    {
        $sb = [];
        for ($x = 0; $x < 256; $x++) {
            $inv = self::gf8Inv($x, $poly);
            $out = 0;
            for ($bit = 0; $bit < 8; $bit++) {
                $out |= (self::parity8($inv & $rows[$bit]) << $bit);
            }
            $sb[$x] = ($out ^ $c) & 0xFF;
        }
        return $sb;
    }

    private static function sboxWord(int $x): int
    {
        return (self::$sbox0[$x & 0xFF]
            | (self::$sbox1[($x >> 8) & 0xFF] << 8)
            | (self::$sbox2[($x >> 16) & 0xFF] << 16)
            | (self::$sbox3[($x >> 24) & 0xFF] << 24)) & 0xFFFFFFFF;
    }

    private static function rotr32(int $x, int $r): int
    {
        return (($x >> $r) | (($x << (32 - $r)) & 0xFFFFFFFF)) & 0xFFFFFFFF;
    }

    private static function rotl32(int $x, int $r): int
    {
        return ((($x << $r) & 0xFFFFFFFF) | ($x >> (32 - $r))) & 0xFFFFFFFF;
    }

    /** @param array<int,int> $s */
    private static function mixChannel(
        array &$s, int $i0, int $i2, int $i4, int $i6,
        int $r1, int $r2, int $r3, int $r4,
        int $r5, int $r6, int $r7, int $r8, int $r9
    ): void {
        $a = $s[$i0]; $b = $s[$i2]; $c = $s[$i4]; $d = $s[$i6];
        $a = ($a + self::rotr32($b, $r5)) & 0xFFFFFFFF;
        $d = self::rotr32(($d ^ $a) & 0xFFFFFFFF, $r1);
        $c = ($c + self::rotr32($d, $r6)) & 0xFFFFFFFF;
        $b = self::rotr32(($b ^ $c) & 0xFFFFFFFF, $r2);
        $a = ($a ^ self::rotr32($c, $r9)) & 0xFFFFFFFF;
        $a = ($a + self::rotr32($b, $r7)) & 0xFFFFFFFF;
        $d = self::rotr32(($d ^ $a) & 0xFFFFFFFF, $r3);
        $c = ($c + self::rotr32($d, $r8)) & 0xFFFFFFFF;
        $b = self::rotr32(($b ^ $c) & 0xFFFFFFFF, $r4);
        $s[$i0] = $a; $s[$i2] = $b; $s[$i4] = $c; $s[$i6] = $d;
    }

    /** @param array<int,int> $s */
    private static function invMixChannel(
        array &$s, int $i0, int $i2, int $i4, int $i6,
        int $r1, int $r2, int $r3, int $r4,
        int $r5, int $r6, int $r7, int $r8, int $r9
    ): void {
        $a = $s[$i0]; $b = $s[$i2]; $c = $s[$i4]; $d = $s[$i6];
        $b = (self::rotl32($b, $r4) ^ $c) & 0xFFFFFFFF;
        $c = ($c - self::rotr32($d, $r8)) & 0xFFFFFFFF;
        $d = (self::rotl32($d, $r3) ^ $a) & 0xFFFFFFFF;
        $a = ($a - self::rotr32($b, $r7)) & 0xFFFFFFFF;
        $a = ($a ^ self::rotr32($c, $r9)) & 0xFFFFFFFF;
        $b = (self::rotl32($b, $r2) ^ $c) & 0xFFFFFFFF;
        $c = ($c - self::rotr32($d, $r6)) & 0xFFFFFFFF;
        $d = (self::rotl32($d, $r1) ^ $a) & 0xFFFFFFFF;
        $a = ($a - self::rotr32($b, $r5)) & 0xFFFFFFFF;
        $s[$i0] = $a; $s[$i2] = $b; $s[$i4] = $c; $s[$i6] = $d;
    }

    /** @param array<int,int> $s */
    private static function gMix(array &$s): void
    {
        self::mixChannel($s, 0, 2, 4, 6, self::GM_R1, self::GM_R2, self::GM_R3, self::GM_R4, self::GM_R5, self::GM_R6, self::GM_R7, self::GM_R8, self::GM_R9);
        self::mixChannel($s, 1, 3, 5, 7, self::GM_R1, self::GM_R2, self::GM_R3, self::GM_R4, self::GM_R5, self::GM_R6, self::GM_R7, self::GM_R8, self::GM_R9);
    }

    /** @param array<int,int> $s */
    private static function invGMix(array &$s): void
    {
        self::invMixChannel($s, 0, 2, 4, 6, self::GM_R1, self::GM_R2, self::GM_R3, self::GM_R4, self::GM_R5, self::GM_R6, self::GM_R7, self::GM_R8, self::GM_R9);
        self::invMixChannel($s, 1, 3, 5, 7, self::GM_R1, self::GM_R2, self::GM_R3, self::GM_R4, self::GM_R5, self::GM_R6, self::GM_R7, self::GM_R8, self::GM_R9);
    }

    /** @param array<int,int> $s */
    private static function hMix(array &$s): void
    {
        self::mixChannel($s, 0, 2, 4, 6, self::HM_R1, self::HM_R2, self::HM_R3, self::HM_R4, self::HM_R5, self::HM_R6, self::HM_R7, self::HM_R8, self::HM_R9);
        self::mixChannel($s, 1, 3, 5, 7, self::HM_R1, self::HM_R2, self::HM_R3, self::HM_R4, self::HM_R5, self::HM_R6, self::HM_R7, self::HM_R8, self::HM_R9);
    }

    /** @param array<int,int> $s */
    private static function invHMix(array &$s): void
    {
        self::invMixChannel($s, 0, 2, 4, 6, self::HM_R1, self::HM_R2, self::HM_R3, self::HM_R4, self::HM_R5, self::HM_R6, self::HM_R7, self::HM_R8, self::HM_R9);
        self::invMixChannel($s, 1, 3, 5, 7, self::HM_R1, self::HM_R2, self::HM_R3, self::HM_R4, self::HM_R5, self::HM_R6, self::HM_R7, self::HM_R8, self::HM_R9);
    }

    /** @param array<int,int> $s */
    private static function crossMix(array &$s): void
    {
        $s[0] = ($s[0] ^ self::rotr32($s[1], 7)) & 0xFFFFFFFF;
        $s[2] = ($s[2] ^ self::rotr32($s[3], 11)) & 0xFFFFFFFF;
        $s[4] = ($s[4] ^ self::rotr32($s[5], 19)) & 0xFFFFFFFF;
        $s[6] = ($s[6] ^ self::rotr32($s[7], 23)) & 0xFFFFFFFF;
        $s[1] = ($s[1] + self::rotr32($s[2], 5)) & 0xFFFFFFFF;
        $s[3] = ($s[3] + self::rotr32($s[4], 13)) & 0xFFFFFFFF;
        $s[5] = ($s[5] + self::rotr32($s[6], 17)) & 0xFFFFFFFF;
        $s[7] = ($s[7] + self::rotr32($s[0], 29)) & 0xFFFFFFFF;
    }

    /** @param array<int,int> $s */
    private static function invCrossMix(array &$s): void
    {
        $s[7] = ($s[7] - self::rotr32($s[0], 29)) & 0xFFFFFFFF;
        $s[5] = ($s[5] - self::rotr32($s[6], 17)) & 0xFFFFFFFF;
        $s[3] = ($s[3] - self::rotr32($s[4], 13)) & 0xFFFFFFFF;
        $s[1] = ($s[1] - self::rotr32($s[2], 5)) & 0xFFFFFFFF;
        $s[6] = ($s[6] ^ self::rotr32($s[7], 23)) & 0xFFFFFFFF;
        $s[4] = ($s[4] ^ self::rotr32($s[5], 19)) & 0xFFFFFFFF;
        $s[2] = ($s[2] ^ self::rotr32($s[3], 11)) & 0xFFFFFFFF;
        $s[0] = ($s[0] ^ self::rotr32($s[1], 7)) & 0xFFFFFFFF;
    }

    /** @param array<int,int> $s */
    private static function shiftRows(array &$s): void
    {
        $t = $s[0];
        $s[0] = $s[2]; $s[2] = $s[7]; $s[7] = $s[1]; $s[1] = $s[5];
        $s[5] = $s[4]; $s[4] = $s[3]; $s[3] = $s[6]; $s[6] = $t;
    }

    /** @param array<int,int> $s */
    private static function invShiftRows(array &$s): void
    {
        $t = $s[0];
        $s[0] = $s[6]; $s[6] = $s[3]; $s[3] = $s[4]; $s[4] = $s[5];
        $s[5] = $s[1]; $s[1] = $s[7]; $s[7] = $s[2]; $s[2] = $t;
    }

    /** @return array<int,int> */
    private static function expandKey(string $key): array
    {
        self::initSboxes();
        if (strlen($key) !== self::KEY_SIZE) {
            throw new InvalidArgumentException('Key must be 32 bytes');
        }
        $ks = array_values(unpack('V8', $key));
        $w = $ks;
        for ($step = 1; $step <= self::ROUNDS + 1; $step++) {
            $rcRow = self::RC[($step - 1) % self::ROUNDS];
            $stepMul = ($step * 0x9E3779B9) & 0xFFFFFFFF;
            for ($j = 0; $j < 8; $j++) {
                $ks[$j] = ($ks[$j] ^ (($rcRow[$j] + $stepMul) & 0xFFFFFFFF)) & 0xFFFFFFFF;
            }
            for ($j = 0; $j < 8; $j++) {
                $ks[$j] = self::sboxWord($ks[$j]);
            }
            self::gMix($ks); self::crossMix($ks); self::shiftRows($ks);
            self::hMix($ks); self::crossMix($ks); self::shiftRows($ks);
            for ($j = 0; $j < 8; $j++) {
                $w[] = $ks[$j];
            }
        }
        return $w;
    }

    /** @param array<int,int> $w */
    private static function encryptBlockRaw(array $w, string $block): string
    {
        $s = array_values(unpack('V8', $block));
        for ($i = 0; $i < 8; $i++) {
            $s[$i] = ($s[$i] ^ $w[$i]) & 0xFFFFFFFF;
        }
        for ($r = 0; $r < self::ROUNDS; $r++) {
            if (($r & 1) === 0) {
                self::gMix($s);
            } else {
                self::hMix($s);
            }
            self::crossMix($s);
            self::shiftRows($s);
            $base = 8 + $r * 8;
            if (($r & 1) === 0) {
                for ($i = 0; $i < 8; $i++) {
                    $s[$i] = ($s[$i] ^ $w[$base + $i]) & 0xFFFFFFFF;
                }
            } else {
                for ($i = 0; $i < 8; $i++) {
                    $s[$i] = ($s[$i] + $w[$base + $i]) & 0xFFFFFFFF;
                }
            }
        }
        $outBase = (self::ROUNDS + 1) * 8;
        return pack(
            'V8',
            ($s[0] ^ $w[$outBase]) & 0xFFFFFFFF,
            ($s[1] ^ $w[$outBase + 1]) & 0xFFFFFFFF,
            ($s[2] ^ $w[$outBase + 2]) & 0xFFFFFFFF,
            ($s[3] ^ $w[$outBase + 3]) & 0xFFFFFFFF,
            ($s[4] ^ $w[$outBase + 4]) & 0xFFFFFFFF,
            ($s[5] ^ $w[$outBase + 5]) & 0xFFFFFFFF,
            ($s[6] ^ $w[$outBase + 6]) & 0xFFFFFFFF,
            ($s[7] ^ $w[$outBase + 7]) & 0xFFFFFFFF
        );
    }

    /** @param array<int,int> $w */
    private static function decryptBlockRaw(array $w, string $block): string
    {
        $outBase = (self::ROUNDS + 1) * 8;
        $s = array_values(unpack('V8', $block));
        for ($i = 0; $i < 8; $i++) {
            $s[$i] = ($s[$i] ^ $w[$outBase + $i]) & 0xFFFFFFFF;
        }
        for ($r = self::ROUNDS - 1; $r >= 0; $r--) {
            $base = 8 + $r * 8;
            if (($r & 1) === 0) {
                for ($i = 0; $i < 8; $i++) {
                    $s[$i] = ($s[$i] ^ $w[$base + $i]) & 0xFFFFFFFF;
                }
            } else {
                for ($i = 0; $i < 8; $i++) {
                    $s[$i] = ($s[$i] - $w[$base + $i]) & 0xFFFFFFFF;
                }
            }
            self::invShiftRows($s);
            self::invCrossMix($s);
            if (($r & 1) === 0) {
                self::invGMix($s);
            } else {
                self::invHMix($s);
            }
        }
        return pack(
            'V8',
            ($s[0] ^ $w[0]) & 0xFFFFFFFF,
            ($s[1] ^ $w[1]) & 0xFFFFFFFF,
            ($s[2] ^ $w[2]) & 0xFFFFFFFF,
            ($s[3] ^ $w[3]) & 0xFFFFFFFF,
            ($s[4] ^ $w[4]) & 0xFFFFFFFF,
            ($s[5] ^ $w[5]) & 0xFFFFFFFF,
            ($s[6] ^ $w[6]) & 0xFFFFFFFF,
            ($s[7] ^ $w[7]) & 0xFFFFFFFF
        );
    }

    public static function blockEncrypt(string $key, string $plaintext): string
    {
        if (strlen($plaintext) !== self::BLOCK_SIZE) {
            throw new InvalidArgumentException('Plaintext block must be 32 bytes');
        }
        $w = self::expandKey($key);
        return self::encryptBlockRaw($w, $plaintext);
    }

    public static function blockDecrypt(string $key, string $ciphertext): string
    {
        if (strlen($ciphertext) !== self::BLOCK_SIZE) {
            throw new InvalidArgumentException('Ciphertext block must be 32 bytes');
        }
        $w = self::expandKey($key);
        return self::decryptBlockRaw($w, $ciphertext);
    }

    public static function ctrCrypt(string $key, string $nonce, string $data): string
    {
        if (strlen($nonce) !== self::NONCE_SIZE) {
            throw new InvalidArgumentException('Nonce must be 24 bytes');
        }
        $w = self::expandKey($key);
        $len = strlen($data);
        $out = '';
        $counter = 0;
        for ($off = 0; $off < $len; $off += self::BLOCK_SIZE) {
            $ks = self::encryptBlockRaw($w, $nonce . pack('P', $counter));
            $chunk = substr($data, $off, self::BLOCK_SIZE);
            $out .= $chunk ^ substr($ks, 0, strlen($chunk));
            if ($off + self::BLOCK_SIZE < $len) {
                if ($counter === PHP_INT_MAX) {
                    throw new BastionXException('CTR counter overflow');
                }
                $counter++;
            }
        }
        return $out;
    }

    public static function cbcEncrypt(string $key, string $iv, string $plaintext): string
    {
        if (strlen($iv) !== self::BLOCK_SIZE) {
            throw new InvalidArgumentException('IV must be 32 bytes');
        }
        $w = self::expandKey($key);
        $padLen = self::BLOCK_SIZE - (strlen($plaintext) % self::BLOCK_SIZE);
        $padded = $plaintext . str_repeat(chr($padLen), $padLen);
        $out = '';
        $prev = $iv;
        $total = strlen($padded);
        for ($off = 0; $off < $total; $off += self::BLOCK_SIZE) {
            $ct = self::encryptBlockRaw($w, substr($padded, $off, self::BLOCK_SIZE) ^ $prev);
            $out .= $ct;
            $prev = $ct;
        }
        return $out;
    }

    public static function cbcDecrypt(string $key, string $iv, string $ciphertext): string
    {
        if (strlen($iv) !== self::BLOCK_SIZE) {
            throw new InvalidArgumentException('IV must be 32 bytes');
        }
        $len = strlen($ciphertext);
        if ($len === 0 || ($len % self::BLOCK_SIZE) !== 0) {
            throw new BastionXException('BastionX authentication/decryption failed');
        }
        $w = self::expandKey($key);
        $out = '';
        $prev = $iv;
        for ($off = 0; $off < $len; $off += self::BLOCK_SIZE) {
            $ct = substr($ciphertext, $off, self::BLOCK_SIZE);
            $out .= self::decryptBlockRaw($w, $ct) ^ $prev;
            $prev = $ct;
        }
        // Constant-time PKCS#7 validation
        $lastOff = $len - self::BLOCK_SIZE;
        $padLen = ord($out[$len - 1]);
        $bad = (($padLen - 1) < 0 || (self::BLOCK_SIZE - $padLen) < 0) ? 1 : 0;
        for ($i = 0; $i < self::BLOCK_SIZE; $i++) {
            $dist = self::BLOCK_SIZE - $i;
            $inPad = ($dist <= $padLen) ? 1 : 0;
            $bad |= (ord($out[$lastOff + $i]) ^ $padLen) & (-$inPad & 0xFF);
        }
        if ($bad !== 0) {
            throw new BastionXException('BastionX authentication/decryption failed');
        }
        return substr($out, 0, $len - $padLen);
    }

    private static function gfMul2_256(string $tweak): string
    {
        $bytes = array_values(unpack('C32', $tweak));
        $carry = ($bytes[0] >> 7) & 1;
        for ($i = 0; $i < 31; $i++) {
            $bytes[$i] = (($bytes[$i] << 1) | ($bytes[$i + 1] >> 7)) & 0xFF;
        }
        $bytes[31] = ($bytes[31] << 1) & 0xFF;
        $mask = (-$carry) & 0xFF;
        $bytes[30] ^= (0x04 & $mask);
        $bytes[31] ^= (0x25 & $mask);
        return pack('C32', ...$bytes);
    }

    public static function xtsEncrypt(string $key1, string $key2, int $sectorNum, string $plaintext): string
    {
        if (strlen($key1) !== self::KEY_SIZE || strlen($key2) !== self::KEY_SIZE || strlen($plaintext) < self::BLOCK_SIZE) {
            throw new InvalidArgumentException('Invalid XTS arguments');
        }
        if (hash_equals($key1, $key2)) {
            throw new InvalidArgumentException('XTS key1 and key2 must not be identical');
        }
        $w1 = self::expandKey($key1);
        $w2 = self::expandKey($key2);
        $tweak = self::encryptBlockRaw($w2, str_repeat("\x00", 24) . pack('P', $sectorNum));
        $len = strlen($plaintext);
        $full = intdiv($len, self::BLOCK_SIZE);
        $rem = $len % self::BLOCK_SIZE;
        $out = '';
        if ($rem === 0) {
            for ($b = 0; $b < $full; $b++) {
                $blk = substr($plaintext, $b * self::BLOCK_SIZE, self::BLOCK_SIZE);
                $out .= self::encryptBlockRaw($w1, $blk ^ $tweak) ^ $tweak;
                $tweak = self::gfMul2_256($tweak);
            }
        } else {
            for ($b = 0; $b < $full - 1; $b++) {
                $blk = substr($plaintext, $b * self::BLOCK_SIZE, self::BLOCK_SIZE);
                $out .= self::encryptBlockRaw($w1, $blk ^ $tweak) ^ $tweak;
                $tweak = self::gfMul2_256($tweak);
            }
            $lastBlk = substr($plaintext, ($full - 1) * self::BLOCK_SIZE, self::BLOCK_SIZE);
            $cPrev = self::encryptBlockRaw($w1, $lastBlk ^ $tweak) ^ $tweak;
            $tail = substr($cPrev, 0, $rem);
            $combined = substr($plaintext, $full * self::BLOCK_SIZE) . substr($cPrev, $rem);
            $tweak = self::gfMul2_256($tweak);
            $cLast = self::encryptBlockRaw($w1, $combined ^ $tweak) ^ $tweak;
            $out .= $cLast . $tail;
        }
        return $out;
    }

    public static function xtsDecrypt(string $key1, string $key2, int $sectorNum, string $ciphertext): string
    {
        if (strlen($key1) !== self::KEY_SIZE || strlen($key2) !== self::KEY_SIZE || strlen($ciphertext) < self::BLOCK_SIZE) {
            throw new InvalidArgumentException('Invalid XTS arguments');
        }
        if (hash_equals($key1, $key2)) {
            throw new InvalidArgumentException('XTS key1 and key2 must not be identical');
        }
        $w1 = self::expandKey($key1);
        $w2 = self::expandKey($key2);
        $tweak = self::encryptBlockRaw($w2, str_repeat("\x00", 24) . pack('P', $sectorNum));
        $len = strlen($ciphertext);
        $full = intdiv($len, self::BLOCK_SIZE);
        $rem = $len % self::BLOCK_SIZE;
        $out = '';
        if ($rem === 0) {
            for ($b = 0; $b < $full; $b++) {
                $blk = substr($ciphertext, $b * self::BLOCK_SIZE, self::BLOCK_SIZE);
                $out .= self::decryptBlockRaw($w1, $blk ^ $tweak) ^ $tweak;
                $tweak = self::gfMul2_256($tweak);
            }
        } else {
            for ($b = 0; $b < $full - 1; $b++) {
                $blk = substr($ciphertext, $b * self::BLOCK_SIZE, self::BLOCK_SIZE);
                $out .= self::decryptBlockRaw($w1, $blk ^ $tweak) ^ $tweak;
                $tweak = self::gfMul2_256($tweak);
            }
            $tweakPrev = $tweak;
            $tweak = self::gfMul2_256($tweak);
            $lastBlk = substr($ciphertext, ($full - 1) * self::BLOCK_SIZE, self::BLOCK_SIZE);
            $combined = self::decryptBlockRaw($w1, $lastBlk ^ $tweak) ^ $tweak;
            $partialPt = substr($combined, 0, $rem);
            $cPrev = substr($ciphertext, $full * self::BLOCK_SIZE) . substr($combined, $rem);
            $lastFullPt = self::decryptBlockRaw($w1, $cPrev ^ $tweakPrev) ^ $tweakPrev;
            $out .= $lastFullPt . $partialPt;
        }
        return $out;
    }

    /** @param array<int,int> $state */
    private static function compressBlock(array &$state, string $block, bool $isLast): void
    {
        $m = array_values(unpack('V8', $block));
        $orig = $state;
        $s = [];
        for ($i = 0; $i < 8; $i++) {
            $v = ($orig[$i] + $m[$i]) & 0xFFFFFFFF;
            if ($isLast) {
                $v = ($v + self::FINAL_CONST[$i]) & 0xFFFFFFFF;
            }
            $s[$i] = $v;
        }
        for ($r = 0; $r < self::ROUNDS; $r++) {
            if (($r & 1) === 0) {
                self::gMix($s);
            } else {
                self::hMix($s);
            }
            self::crossMix($s);
            self::shiftRows($s);
            $rcRow = self::RC[$r];
            for ($i = 0; $i < 8; $i++) {
                $s[$i] = ($s[$i] ^ $rcRow[$i]) & 0xFFFFFFFF;
            }
        }
        for ($i = 0; $i < 8; $i++) {
            $state[$i] = ((($s[$i] ^ $orig[$i]) & 0xFFFFFFFF) + $m[$i]) & 0xFFFFFFFF;
        }
    }

    public static function hash(string $data): string
    {
        $state = self::ARX_INIT_STATE;
        $len = strlen($data);
        $full = intdiv($len, self::BLOCK_SIZE);
        for ($b = 0; $b < $full; $b++) {
            self::compressBlock($state, substr($data, $b * self::BLOCK_SIZE, self::BLOCK_SIZE), false);
        }
        $rem = $len % self::BLOCK_SIZE;
        $bitLen = $len * 8;
        $needTwo = $rem > (self::BLOCK_SIZE - 9);
        $padTotal = $needTwo ? self::BLOCK_SIZE * 2 : self::BLOCK_SIZE;
        $padBuf = substr($data, $full * self::BLOCK_SIZE) . "\x80";
        $padBuf .= str_repeat("\x00", $padTotal - 8 - strlen($padBuf)) . pack('P', $bitLen);
        if ($needTwo) {
            self::compressBlock($state, substr($padBuf, 0, self::BLOCK_SIZE), false);
            self::compressBlock($state, substr($padBuf, self::BLOCK_SIZE, self::BLOCK_SIZE), true);
        } else {
            self::compressBlock($state, $padBuf, true);
        }
        return pack('V8', ...$state);
    }

    public static function xof(string $data, int $length): string
    {
        if ($length < 0) {
            throw new InvalidArgumentException('length must be >= 0');
        }
        if ($length === 0) {
            return '';
        }
        $seed = self::hash("\x01" . $data);
        return self::ctrCrypt($seed, 'BastionX-v2-XOF-Nonce000', str_repeat("\x00", $length));
    }

    public static function hmac(string $key, string $data): string
    {
        if (strlen($key) > self::HMAC_BLOCK_SIZE) {
            $key = self::hash($key);
        }
        $key = str_pad($key, self::HMAC_BLOCK_SIZE, "\x00");
        $ipad = $key ^ str_repeat("\x36", self::HMAC_BLOCK_SIZE);
        $opad = $key ^ str_repeat("\x5c", self::HMAC_BLOCK_SIZE);
        return self::hash($opad . self::hash($ipad . $data));
    }

    public static function hkdfExtract(string $salt, string $ikm): string
    {
        if ($salt === '') {
            $salt = str_repeat("\x00", self::BLOCK_SIZE);
        }
        return self::hmac($salt, $ikm);
    }

    public static function hkdfExpand(string $prk, string $info, int $length): string
    {
        if ($length < 0 || $length > 255 * self::BLOCK_SIZE) {
            throw new InvalidArgumentException('Invalid HKDF length');
        }
        if ($length === 0) {
            return '';
        }
        $n = intdiv($length + self::BLOCK_SIZE - 1, self::BLOCK_SIZE);
        $okm = '';
        $prev = '';
        for ($i = 1; $i <= $n; $i++) {
            $prev = self::hmac($prk, $prev . $info . chr($i));
            $okm .= $prev;
        }
        return substr($okm, 0, $length);
    }

    public static function hkdf(string $ikm, string $salt, string $info, int $length): string
    {
        return self::hkdfExpand(self::hkdfExtract($salt, $ikm), $info, $length);
    }

    public static function pbkdf2(string $password, string $salt, int $iterations, int $keyLen): string
    {
        if ($iterations < 1 || $keyLen < 1) {
            throw new InvalidArgumentException('iterations and keyLen must be >= 1');
        }
        $blocks = intdiv($keyLen + self::BLOCK_SIZE - 1, self::BLOCK_SIZE);
        $dk = '';
        for ($i = 1; $i <= $blocks; $i++) {
            $u = self::hmac($password, $salt . pack('N', $i));
            $f = $u;
            for ($j = 2; $j <= $iterations; $j++) {
                $u = self::hmac($password, $u);
                $f ^= $u;
            }
            $dk .= $f;
        }
        return substr($dk, 0, $keyLen);
    }

    public static function deriveKey(string $context, string $keyMaterial, int $length): string
    {
        if ($length < 1 || $length > 255 * self::BLOCK_SIZE) {
            throw new InvalidArgumentException('Invalid deriveKey length');
        }
        $baseKey = self::hmac(
            str_repeat("\x00", self::BLOCK_SIZE),
            "BastionX-v2-DeriveKey\x00" . pack('P', strlen($context)) . $context . $keyMaterial
        );
        return self::hkdfExpand($baseKey, 'BastionX-v2-DK-Expand', $length);
    }

    public static function cbcHmacEncrypt(string $key, string $iv, string $plaintext): string
    {
        if (strlen($key) !== self::KEY_SIZE || strlen($iv) !== self::BLOCK_SIZE) {
            throw new InvalidArgumentException('Key and IV must be 32 bytes');
        }
        $prk = self::hkdfExtract($iv, $key);
        $encKey = self::hkdfExpand($prk, 'BastionX-v2-CBCHMAC-Enc', self::KEY_SIZE);
        $macKey = self::hkdfExpand($prk, 'BastionX-v2-CBCHMAC-Mac', self::KEY_SIZE);
        $ct = self::cbcEncrypt($encKey, $iv, $plaintext);
        $tag = self::hmac($macKey, $iv . $ct . pack('P', strlen($ct)));
        return $ct . $tag;
    }

    public static function cbcHmacDecrypt(string $key, string $iv, string $ctWithTag): string
    {
        if (strlen($key) !== self::KEY_SIZE || strlen($iv) !== self::BLOCK_SIZE) {
            throw new InvalidArgumentException('Key and IV must be 32 bytes');
        }
        if (strlen($ctWithTag) < self::BLOCK_SIZE + self::TAG_SIZE) {
            throw new BastionXException('BastionX authentication/decryption failed');
        }
        $ct = substr($ctWithTag, 0, -self::TAG_SIZE);
        $tag = substr($ctWithTag, -self::TAG_SIZE);
        $prk = self::hkdfExtract($iv, $key);
        $encKey = self::hkdfExpand($prk, 'BastionX-v2-CBCHMAC-Enc', self::KEY_SIZE);
        $macKey = self::hkdfExpand($prk, 'BastionX-v2-CBCHMAC-Mac', self::KEY_SIZE);
        $expected = self::hmac($macKey, $iv . $ct . pack('P', strlen($ct)));
        if (!hash_equals($tag, $expected)) {
            throw new BastionXException('BastionX authentication/decryption failed');
        }
        return self::cbcDecrypt($encKey, $iv, $ct);
    }

    public static function aeadEncrypt(string $key, string $nonce, string $plaintext, string $ad = ''): string
    {
        if (strlen($key) !== self::KEY_SIZE || strlen($nonce) !== self::NONCE_SIZE) {
            throw new InvalidArgumentException('Key must be 32 bytes and nonce must be 24 bytes');
        }
        $prk = self::hkdfExtract($nonce, $key);
        $encKey = self::hkdfExpand($prk, 'BastionX-v2-AEAD-Enc', self::KEY_SIZE);
        $macKey = self::hkdfExpand($prk, 'BastionX-v2-AEAD-Mac', self::KEY_SIZE);
        $commitKey = self::hkdfExpand($prk, 'BastionX-v2-AEAD-Commit', self::KEY_SIZE);
        $ct = self::ctrCrypt($encKey, $nonce, $plaintext);
        $tag = self::hmac($macKey, $commitKey . $nonce . $ad . $ct . pack('PP', strlen($ad), strlen($ct)));
        return $ct . $tag;
    }

    public static function aeadDecrypt(string $key, string $nonce, string $ctWithTag, string $ad = ''): string
    {
        if (strlen($key) !== self::KEY_SIZE || strlen($nonce) !== self::NONCE_SIZE) {
            throw new InvalidArgumentException('Key must be 32 bytes and nonce must be 24 bytes');
        }
        if (strlen($ctWithTag) < self::TAG_SIZE) {
            throw new BastionXException('BastionX authentication/decryption failed');
        }
        $ct = substr($ctWithTag, 0, -self::TAG_SIZE);
        $tag = substr($ctWithTag, -self::TAG_SIZE);
        $prk = self::hkdfExtract($nonce, $key);
        $encKey = self::hkdfExpand($prk, 'BastionX-v2-AEAD-Enc', self::KEY_SIZE);
        $macKey = self::hkdfExpand($prk, 'BastionX-v2-AEAD-Mac', self::KEY_SIZE);
        $commitKey = self::hkdfExpand($prk, 'BastionX-v2-AEAD-Commit', self::KEY_SIZE);
        $expected = self::hmac($macKey, $commitKey . $nonce . $ad . $ct . pack('PP', strlen($ad), strlen($ct)));
        if (!hash_equals($tag, $expected)) {
            throw new BastionXException('BastionX authentication/decryption failed');
        }
        return self::ctrCrypt($encKey, $nonce, $ct);
    }

    public static function aeadSivEncrypt(string $key, string $nonce, string $plaintext, string $ad = ''): string
    {
        if (strlen($key) !== self::KEY_SIZE || strlen($nonce) !== self::NONCE_SIZE) {
            throw new InvalidArgumentException('Key must be 32 bytes and nonce must be 24 bytes');
        }
        $prk = self::hkdfExtract($nonce, $key);
        $sivKey = self::hkdfExpand($prk, 'BastionX-v2-SIV-Mac', self::KEY_SIZE);
        $encKey = self::hkdfExpand($prk, 'BastionX-v2-SIV-Enc', self::KEY_SIZE);
        $commitKey = self::hkdfExpand($prk, 'BastionX-v2-SIV-Commit', self::KEY_SIZE);
        $tag = self::hmac($sivKey, $commitKey . $nonce . $ad . $plaintext . pack('PP', strlen($ad), strlen($plaintext)));
        $ct = self::ctrCrypt($encKey, substr($tag, 0, self::NONCE_SIZE), $plaintext);
        return $ct . $tag;
    }

    public static function aeadSivDecrypt(string $key, string $nonce, string $ctWithTag, string $ad = ''): string
    {
        if (strlen($key) !== self::KEY_SIZE || strlen($nonce) !== self::NONCE_SIZE) {
            throw new InvalidArgumentException('Key must be 32 bytes and nonce must be 24 bytes');
        }
        if (strlen($ctWithTag) < self::TAG_SIZE) {
            throw new BastionXException('BastionX authentication/decryption failed');
        }
        $ct = substr($ctWithTag, 0, -self::TAG_SIZE);
        $tag = substr($ctWithTag, -self::TAG_SIZE);
        $prk = self::hkdfExtract($nonce, $key);
        $sivKey = self::hkdfExpand($prk, 'BastionX-v2-SIV-Mac', self::KEY_SIZE);
        $encKey = self::hkdfExpand($prk, 'BastionX-v2-SIV-Enc', self::KEY_SIZE);
        $commitKey = self::hkdfExpand($prk, 'BastionX-v2-SIV-Commit', self::KEY_SIZE);
        $pt = self::ctrCrypt($encKey, substr($tag, 0, self::NONCE_SIZE), $ct);
        $expected = self::hmac($sivKey, $commitKey . $nonce . $ad . $pt . pack('PP', strlen($ad), strlen($pt)));
        if (!hash_equals($tag, $expected)) {
            throw new BastionXException('BastionX authentication/decryption failed');
        }
        return $pt;
    }
}
