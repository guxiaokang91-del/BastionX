<?php
declare(strict_types=1);

require_once __DIR__ . '/BastionX.php';

$vecPath = __DIR__ . '/../vectors/test_vectors.json';
$v = json_decode(file_get_contents($vecPath), true, 512, JSON_THROW_ON_ERROR);

function assertEq(string $actual, string $expected, string $msg): void
{
    if ($actual !== $expected) {
        fwrite(STDERR, "FAIL: {$msg}\n  actual:   {$actual}\n  expected: {$expected}\n");
        exit(1);
    }
}

// 1. Block
assertEq(bin2hex(BastionX::blockEncrypt(hex2bin($v['block']['key']), hex2bin($v['block']['plaintext']))), $v['block']['ciphertext'], 'blockEncrypt');
assertEq(bin2hex(BastionX::blockDecrypt(hex2bin($v['block']['key']), hex2bin($v['block']['ciphertext']))), $v['block']['plaintext'], 'blockDecrypt');

// 2. CTR
assertEq(bin2hex(BastionX::ctrCrypt(hex2bin($v['ctr']['key']), hex2bin($v['ctr']['nonce']), hex2bin($v['ctr']['plaintext']))), $v['ctr']['ciphertext'], 'ctrCrypt enc');
assertEq(bin2hex(BastionX::ctrCrypt(hex2bin($v['ctr']['key']), hex2bin($v['ctr']['nonce']), hex2bin($v['ctr']['ciphertext']))), $v['ctr']['plaintext'], 'ctrCrypt dec');

// 3. CBC
assertEq(bin2hex(BastionX::cbcEncrypt(hex2bin($v['cbc']['key']), hex2bin($v['cbc']['iv']), hex2bin($v['cbc']['plaintext']))), $v['cbc']['ciphertext'], 'cbcEncrypt');
assertEq(bin2hex(BastionX::cbcDecrypt(hex2bin($v['cbc']['key']), hex2bin($v['cbc']['iv']), hex2bin($v['cbc']['ciphertext']))), $v['cbc']['plaintext'], 'cbcDecrypt');

// 4. CBC-HMAC
assertEq(bin2hex(BastionX::cbcHmacEncrypt(hex2bin($v['cbc_hmac']['key']), hex2bin($v['cbc_hmac']['iv']), hex2bin($v['cbc_hmac']['plaintext']))), $v['cbc_hmac']['ciphertext_with_tag'], 'cbcHmacEncrypt');
assertEq(bin2hex(BastionX::cbcHmacDecrypt(hex2bin($v['cbc_hmac']['key']), hex2bin($v['cbc_hmac']['iv']), hex2bin($v['cbc_hmac']['ciphertext_with_tag']))), $v['cbc_hmac']['plaintext'], 'cbcHmacDecrypt');

// 5. XTS
assertEq(bin2hex(BastionX::xtsEncrypt(hex2bin($v['xts_exact']['key1']), hex2bin($v['xts_exact']['key2']), (int)$v['xts_exact']['sector'], hex2bin($v['xts_exact']['plaintext']))), $v['xts_exact']['ciphertext'], 'xtsEncrypt exact');
assertEq(bin2hex(BastionX::xtsDecrypt(hex2bin($v['xts_exact']['key1']), hex2bin($v['xts_exact']['key2']), (int)$v['xts_exact']['sector'], hex2bin($v['xts_exact']['ciphertext']))), $v['xts_exact']['plaintext'], 'xtsDecrypt exact');
assertEq(bin2hex(BastionX::xtsEncrypt(hex2bin($v['xts_cts']['key1']), hex2bin($v['xts_cts']['key2']), (int)$v['xts_cts']['sector'], hex2bin($v['xts_cts']['plaintext']))), $v['xts_cts']['ciphertext'], 'xtsEncrypt CTS');
assertEq(bin2hex(BastionX::xtsDecrypt(hex2bin($v['xts_cts']['key1']), hex2bin($v['xts_cts']['key2']), (int)$v['xts_cts']['sector'], hex2bin($v['xts_cts']['ciphertext']))), $v['xts_cts']['plaintext'], 'xtsDecrypt CTS');

// 6. Hash / XOF / HMAC
assertEq(bin2hex(BastionX::hash('')), $v['hash']['empty'], 'hash empty');
assertEq(bin2hex(BastionX::hash('Hello, BastionX v2.0!')), $v['hash']['hello'], 'hash hello');
assertEq(bin2hex(BastionX::hash(hex2bin($v['hash']['long100_input']))), $v['hash']['long100'], 'hash long100');
assertEq(bin2hex(BastionX::xof($v['xof']['input_utf8'], (int)$v['xof']['length'])), $v['xof']['output'], 'xof');
assertEq(bin2hex(BastionX::hmac(hex2bin($v['hmac']['key']), $v['hmac']['message_utf8'])), $v['hmac']['output'], 'hmac');
assertEq(bin2hex(BastionX::hmac(hex2bin($v['hmac']['long_key']), $v['hmac']['long_message_utf8'])), $v['hmac']['long_output'], 'hmac long');

// 7. HKDF / PBKDF2 / DeriveKey
assertEq(bin2hex(BastionX::hkdf(hex2bin($v['hkdf']['ikm']), hex2bin($v['hkdf']['salt']), $v['hkdf']['info_utf8'], (int)$v['hkdf']['length'])), $v['hkdf']['output'], 'hkdf');
assertEq(bin2hex(BastionX::pbkdf2($v['pbkdf2']['password_utf8'], $v['pbkdf2']['salt_utf8'], (int)$v['pbkdf2']['iterations'], (int)$v['pbkdf2']['length'])), $v['pbkdf2']['output'], 'pbkdf2');
assertEq(bin2hex(BastionX::deriveKey($v['derive_key']['context_utf8'], hex2bin($v['derive_key']['key_material']), (int)$v['derive_key']['length'])), $v['derive_key']['output'], 'deriveKey');

// 8. AEAD & AEAD-SIV
assertEq(bin2hex(BastionX::aeadEncrypt(hex2bin($v['aead']['key']), hex2bin($v['aead']['nonce']), hex2bin($v['aead']['plaintext']), $v['aead']['ad_utf8'])), $v['aead']['ciphertext_with_tag'], 'aeadEncrypt');
assertEq(bin2hex(BastionX::aeadDecrypt(hex2bin($v['aead']['key']), hex2bin($v['aead']['nonce']), hex2bin($v['aead']['ciphertext_with_tag']), $v['aead']['ad_utf8'])), $v['aead']['plaintext'], 'aeadDecrypt');
assertEq(bin2hex(BastionX::aeadSivEncrypt(hex2bin($v['aead_siv']['key']), hex2bin($v['aead_siv']['nonce']), hex2bin($v['aead_siv']['plaintext']), $v['aead_siv']['ad_utf8'])), $v['aead_siv']['ciphertext_with_tag'], 'aeadSivEncrypt');
assertEq(bin2hex(BastionX::aeadSivDecrypt(hex2bin($v['aead_siv']['key']), hex2bin($v['aead_siv']['nonce']), hex2bin($v['aead_siv']['ciphertext_with_tag']), $v['aead_siv']['ad_utf8'])), $v['aead_siv']['plaintext'], 'aeadSivDecrypt');

// 9. Negative tamper tests
$tampered = hex2bin($v['aead']['ciphertext_with_tag']);
$tampered[strlen($tampered) - 1] = chr(ord($tampered[strlen($tampered) - 1]) ^ 1);
$caught = false;
try {
    BastionX::aeadDecrypt(hex2bin($v['aead']['key']), hex2bin($v['aead']['nonce']), $tampered, $v['aead']['ad_utf8']);
} catch (BastionXException $e) {
    $caught = true;
}
if (!$caught) {
    fwrite(STDERR, "FAIL: AEAD tamper was not rejected\n");
    exit(1);
}

$sivTampered = hex2bin($v['aead_siv']['ciphertext_with_tag']);
$sivTampered[0] = chr(ord($sivTampered[0]) ^ 1);
$caught = false;
try {
    BastionX::aeadSivDecrypt(hex2bin($v['aead_siv']['key']), hex2bin($v['aead_siv']['nonce']), $sivTampered, $v['aead_siv']['ad_utf8']);
} catch (BastionXException $e) {
    $caught = true;
}
if (!$caught) {
    fwrite(STDERR, "FAIL: AEAD-SIV tamper was not rejected\n");
    exit(1);
}

echo "[PHP] All BastionX v2.0 cross-platform test vectors PASSED!\n";
