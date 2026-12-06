<?php
declare(strict_types=1);

/**
 * BastionX PHP File Encryptor CLI (BXPHP2 Format)
 *
 * Usage:
 *   php bxphp_encrypt.php --in=input.php --out=output.php --key=<64-hex-chars> [--expire=<unix-ts>]
 *   php bxphp_encrypt.php --genkey
 */

require_once __DIR__ . '/../php/BastionX.php';

$opts = getopt('', ['in:', 'out:', 'key:', 'expire::', 'genkey']);

if (isset($opts['genkey'])) {
    echo bin2hex(random_bytes(32)) . "\n";
    exit(0);
}

if (empty($opts['in']) || empty($opts['out']) || empty($opts['key'])) {
    fwrite(STDERR, "Usage:\n");
    fwrite(STDERR, "  php bxphp_encrypt.php --genkey\n");
    fwrite(STDERR, "  php bxphp_encrypt.php --in=src.php --out=enc.php --key=<64-hex-chars> [--expire=<unix-ts>]\n");
    exit(1);
}

$keyHex = (string)$opts['key'];
if (!preg_match('/^[0-9a-fA-F]{64}$/', $keyHex)) {
    fwrite(STDERR, "Error: --key must be 64 hex characters (32 bytes)\n");
    exit(1);
}
$key = hex2bin($keyHex);

$inPath = (string)$opts['in'];
$outPath = (string)$opts['out'];
$expireTs = isset($opts['expire']) ? (int)$opts['expire'] : 0;

$source = file_get_contents($inPath);
if ($source === false) {
    fwrite(STDERR, "Error: failed to read {$inPath}\n");
    exit(1);
}

$stub = "<?php /*BXPHP2*/ exit(\"BastionX Loader extension required.\\n\"); __halt_compiler();";
$magic = "BXPHP2\x00\x00";
$flags = pack('V', 0);
$expireBin = pack('P', $expireTs);
$nonce = random_bytes(BastionX::NONCE_SIZE);
$origLenBin = pack('P', strlen($source));

// AD binds magic, flags, expire_ts, and orig_len against any tampering
$ad = $magic . $flags . $expireBin . $origLenBin;
$ctAndTag = BastionX::aeadSivEncrypt($key, $nonce, $source, $ad);

$payload = $stub . $magic . $flags . $expireBin . $nonce . $origLenBin . $ctAndTag;
if (file_put_contents($outPath, $payload) === false) {
    fwrite(STDERR, "Error: failed to write {$outPath}\n");
    exit(1);
}

echo "Encrypted {$inPath} -> {$outPath} (" . strlen($source) . "B -> " . strlen($payload) . "B, expire={$expireTs})\n";
