<?php
/*
 * Challenge-response mode (attest as the verifier of a key PoP): POST /v1/device/challenge builds the request for the HEM
 * (nonce, aud, kid, pop_args) and keeps the verifier secret; POST /v1/device/validate with "challenge" checks the token
 * against it - nonce, aud, kid and the PoP, also pop.mac (ECDH / KEM) and pop.export (HPKE), which the one-way mode cannot.
 * PoP formats: the firmware (api_system.c hem_pop_*, HEM API reference "PoP canonical input"); the same computations as
 * hem-api-tester test_13.php. A challenge lives CH_TTL s, is used once, and sits in SQLite on the container tmpfs (lost on
 * a restart - the caller asks again).
 */
require_once __DIR__ . '/hpke.php';

const CH_TTL = 300;
const CH_MAX_OPEN = 5000;   // open challenges at most; then 503 (the per-IP limit is in nginx)
const PFX_ECDH = 'encedo-attest-pop:v1:ecdh';
const PFX_KEM  = 'encedo-attest-pop:v1:kem';
const PFX_HPKE = 'encedo-attest-pop:v1:hpke';
const PFX_CH   = 'encedo-attest-challenge:v1';
// key type -> ECDH curve: 'ec' with the OpenSSL curve name, X25519 / X448 raw (firmware verifier_eph_pub forms)
const CH_ECDH = [
    'SECP256R1' => ['type' => 'ec', 'curve' => 'prime256v1', 'Nsk' => 32, 'Npk' => 65],
    'SECP384R1' => ['type' => 'ec', 'curve' => 'secp384r1',  'Nsk' => 48, 'Npk' => 97],
    'SECP521R1' => ['type' => 'ec', 'curve' => 'secp521r1',  'Nsk' => 66, 'Npk' => 133],
    'SECP256K1' => ['type' => 'ec', 'curve' => 'secp256k1',  'Nsk' => 32, 'Npk' => 65],
    'CURVE25519' => ['type' => 'x25519', 'Nsk' => 32, 'Npk' => 32],
    'CURVE448'   => ['type' => 'x448',   'Nsk' => 56, 'Npk' => 56],
];
const CH_KEM = ['MLKEM512' => 0x0040, 'MLKEM768' => 0x0041, 'MLKEM1024' => 0x0042];
// key type -> [HPKE KEM, the default KDF of the KEM] (firmware hem_hpke.c; the PoP uses the default KDF)
const CH_HPKE = [
    'SECP256R1' => [0x0010, 1], 'SECP384R1' => [0x0011, 2], 'SECP521R1' => [0x0012, 3], 'CURVE25519' => [0x0020, 1], 'CURVE448' => [0x0021, 3],
    'MLKEM512' => [0x0040, 1], 'MLKEM768' => [0x0041, 1], 'MLKEM1024' => [0x0042, 3],
];

// ------------------------------------------------------------------ store
function ch_db(): PDO {
    static $db = null;
    if ($db === null) {
        $f = getenv('ATTEST_CHALLENGES') ?: sys_get_temp_dir() . '/attest_challenges.sqlite';
        $db = new PDO('sqlite:' . $f, null, null, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
        $db->exec('PRAGMA journal_mode = MEMORY');
        $db->exec('CREATE TABLE IF NOT EXISTS ch (id TEXT PRIMARY KEY, exp INTEGER NOT NULL, data TEXT NOT NULL)');
    }
    return $db;
}

// the stored challenge (its data), removed in the same transaction - used once, whatever the outcome; null if unknown / expired
function ch_take(string $id, ?int $now = null): ?array {
    if (!preg_match('/^[0-9a-f]{32}$/', $id)) return null;
    $db = ch_db(); $now ??= time();
    $db->exec('BEGIN IMMEDIATE');
    try {
        $q = $db->prepare('SELECT exp, data FROM ch WHERE id = ?'); $q->execute([$id]); $row = $q->fetch(PDO::FETCH_ASSOC);
        if ($row !== false) $db->prepare('DELETE FROM ch WHERE id = ?')->execute([$id]);
        $db->exec('COMMIT');
    } catch (Throwable $e) { $db->exec('ROLLBACK'); throw $e; }
    if ($row === false || (int)$row['exp'] < $now) return null;
    return json_decode($row['data'], true);
}

// ------------------------------------------------------------------ key forms
// key.pubkey.primary (NIST compressed) -> uncompressed 04||X||Y; null if not a point of the curve
function ch_nist_uncompressed(string $type, string $pub): ?string {
    if (!isset(NIST[$type]) || strlen($pub) !== 1 + NIST[$type]['size'] || ($pub[0] !== "\x02" && $pub[0] !== "\x03")) return null;
    $k = @openssl_pkey_get_public(spki_pem($type, $pub));
    while (openssl_error_string() !== false);
    if ($k === false) return null;
    $d = openssl_pkey_get_details($k)['ec'] ?? null; $n = NIST[$type]['size'];
    return $d ? "\x04" . str_pad($d['x'], $n, "\0", STR_PAD_LEFT) . str_pad($d['y'], $n, "\0", STR_PAD_LEFT) : null;
}
function ch_compress(string $u): string { $n = intdiv(strlen($u) - 1, 2); return chr(2 | (ord($u[strlen($u) - 1]) & 1)) . substr($u, 1, $n); }
// the form the HPKE KEM and the ECDH take: NIST uncompressed, the others raw (length checked by the callers)
function ch_peer(string $type, string $pub): ?string { return isset(NIST[$type]) ? ch_nist_uncompressed($type, $pub) : $pub; }

// an ephemeral ECDH key pair on the curve of $type: [sk, pub in the firmware form (NIST compressed, others raw)]
function ch_ecdh_keypair(string $type): ?array {
    $p = CH_ECDH[$type];
    if ($p['type'] === 'x25519') { $kp = sodium_crypto_box_keypair(); return [sodium_crypto_box_secretkey($kp), sodium_crypto_box_publickey($kp)]; }
    for ($i = 0; $i < 8; $i++) {   // a random scalar; OpenSSL refuses one out of range (P-521: top byte 0..1)
        $sk = random_bytes($p['Nsk']); if ($type === 'SECP521R1') $sk[0] = chr(ord($sk[0]) & 1);
        $k = hpke_ossl_sk($p, $sk);
        if ($k === false) continue;
        $d = openssl_pkey_get_details($k);
        if ($p['type'] === 'x448') return isset($d['x448']['pub_key']) ? [$sk, $d['x448']['pub_key']] : null;
        $n = intdiv($p['Npk'] - 1, 2);
        if (!isset($d['ec']['x'])) continue;
        return [$sk, ch_compress("\x04" . str_pad($d['ec']['x'], $n, "\0", STR_PAD_LEFT) . str_pad($d['ec']['y'], $n, "\0", STR_PAD_LEFT))];
    }
    return null;
}

function ch_mac(string $pfx, string $ss, string $aud, string $nonce, string $pub, string $last): string {
    $info = cn($pfx) . cn($aud) . cn($pub);
    return hash_hmac('sha256', $info . cn($nonce) . cn($last), hash_hkdf('sha256', $ss, 32, $info, $nonce), true);
}

// ------------------------------------------------------------------ POST /v1/device/challenge
// [HTTP status, answer]; $in = the decoded request body
function ch_create(array $in, ?int $now = null): array {
    $now ??= time(); $bad = fn(string $e) => [400, ['error' => $e]];
    $aud = $in['aud'] ?? null;
    if (!is_string($aud) || !preg_match('/^[\x20-\x7e]{1,64}$/D', $aud)) return $bad('aud: 1..64 printable ASCII');
    $kid = $in['kid'] ?? null;
    if ($kid !== null && (!is_string($kid) || !preg_match('/^[0-9a-fA-F]{32}$/D', $kid))) return $bad('kid: 32 hex');
    $pop = $in['pop'] ?? null;
    if ($pop !== null && !in_array($pop, ['sig', 'ecdh', 'kem', 'hpke'], true)) return $bad('pop: sig | ecdh | kem | hpke');
    if ($pop !== null && $kid === null) return $bad('pop needs kid');
    $type = $in['type'] ?? null; $pub = null;
    if (in_array($pop, ['ecdh', 'kem', 'hpke'], true)) {
        $types = match ($pop) { 'ecdh' => CH_ECDH, 'kem' => CH_KEM, 'hpke' => CH_HPKE };
        if (!is_string($type) || !isset($types[$type])) return $bad("type for $pop: " . implode(' | ', array_keys($types)));
        if ($pop !== 'ecdh') {
            $pub = b64_dec($in['pubkey'] ?? null);
            if ($pub === null) return $bad("pubkey (base64, key.pubkey.primary) required for $pop");
        }
    }
    $bind = null;
    if (array_key_exists('bind', $in)) { $bind = b64_dec($in['bind']); if ($bind === null || strlen($bind) > 64) return $bad('bind: base64, 1..64 B'); }

    $r = random_bytes(32);
    $nonce = $bind === null ? $r : hash('sha256', cn(PFX_CH) . cn($r) . cn($bind), true);
    $st = ['aud' => $aud, 'nonce' => base64_encode($nonce), 'kid' => $kid === null ? null : strtolower($kid), 'pop' => $pop, 'type' => $type,
           'pubkey' => $pub === null ? null : base64_encode($pub), 'bind' => $bind === null ? null : base64_encode($bind)];
    $args = null;
    switch ($pop) {
        case 'sig': $args = new stdClass(); break;
        case 'ecdh':
            $kp = ch_ecdh_keypair($type);
            if ($kp === null) return [500, ['error' => 'key generation']];
            $st['eph_sk'] = base64_encode($kp[0]); $st['eph_pub'] = base64_encode($kp[1]);
            $args = ['verifier_eph_pub' => $st['eph_pub']];
            break;
        case 'kem':
            $e = hpke_mlkem_encap(hpke_kem(CH_KEM[$type]), $pub);   // checks the length and the FIPS 203 key check
            if ($e === false) return $bad('pubkey: not an ' . $type . ' public key');
            $st['ss'] = base64_encode($e['shared_secret']); $st['ct_sha256'] = base64_encode(hash('sha256', $e['enc'], true));
            $args = ['ciphertext' => base64_encode($e['enc'])];
            break;
        case 'hpke':
            [$kem, $kdf] = CH_HPKE[$type];
            $pk = ch_peer($type, $pub);
            if ($pk === null || strlen($pk) !== hpke_kem($kem)['Npk']) return $bad('pubkey: not a ' . $type . ' public key');
            $x = hpke_export_s($kem, $kdf, $pk, cn(PFX_HPKE) . cn($aud) . cn($pk) . cn($nonce), 'pop', 32);
            if ($x === false) return $bad('pubkey: not a ' . $type . ' public key');
            $st['export'] = base64_encode($x['secret']);
            $args = ['enc' => base64_encode($x['enc'])];
            break;
    }

    $db = ch_db();
    $db->prepare('DELETE FROM ch WHERE exp < ?')->execute([$now]);
    if ((int)$db->query('SELECT COUNT(*) FROM ch')->fetchColumn() >= CH_MAX_OPEN) return [503, ['error' => 'busy']];
    $id = bin2hex(random_bytes(16));
    $db->prepare('INSERT INTO ch (id, exp, data) VALUES (?, ?, ?)')->execute([$id, $now + CH_TTL, json_encode($st, JSON_UNESCAPED_SLASHES)]);

    $req = ['nonce' => $st['nonce'], 'aud' => $aud];
    if ($st['kid'] !== null) $req['kid'] = $st['kid'];
    if ($args !== null) $req['pop_args'] = $args;
    return [200, ['challenge' => $id, 'expires' => $now + CH_TTL, 'request' => $req]];
}

// ------------------------------------------------------------------ the token against its challenge
// '' if the token answers the challenge, else why not (internal); $r = attest_check() of a valid JWT
function ch_check(array $r, array $st): string {
    $b = $r['body']; $key = $b['key'] ?? null; $pop = $b['pop'] ?? null;
    $nonce = base64_decode($st['nonce']);
    if (b64_dec($b['nonce'] ?? null) !== $nonce) return 'challenge: nonce';
    if (($b['aud'] ?? null) !== $st['aud']) return 'challenge: aud';
    if ($st['kid'] !== null && (!is_array($key) || strtolower((string)($key['kid'] ?? '')) !== $st['kid'])) return 'challenge: kid';
    if ($st['pop'] === null) return '';
    if (!is_array($key) || !is_array($pop)) return 'challenge: no pop';
    $pub = b64_dec($key['pubkey']['primary'] ?? null);
    if ($st['pop'] === 'sig') return ($r['pop'][0] === 'signature' && $r['pop'][1] === 'ok') ? '' : 'challenge: pop.signature';
    if (($key['type'] ?? null) !== $st['type'] || $pub === null) return 'challenge: key type';
    if ($st['pubkey'] !== null && $pub !== base64_decode($st['pubkey'])) return 'challenge: key pubkey';
    switch ($st['pop']) {
        case 'ecdh':
            $m = b64_dec($pop['mac'] ?? null); $p = CH_ECDH[$st['type']];
            $peer = ch_peer($st['type'], $pub);
            if ($m === null || strlen($m) !== 32 || $peer === null || strlen($peer) !== $p['Npk']) return 'challenge: pop.mac';
            $ss = hpke_dh($p, base64_decode($st['eph_sk']), $peer);
            if ($ss === false) return 'challenge: ecdh';
            return hash_equals(ch_mac(PFX_ECDH, $ss, $st['aud'], $nonce, $pub, base64_decode($st['eph_pub'])), $m) ? '' : 'challenge: pop.mac';
        case 'kem':
            $m = b64_dec($pop['mac'] ?? null);
            if ($m === null || strlen($m) !== 32) return 'challenge: pop.mac';
            return hash_equals(ch_mac(PFX_KEM, base64_decode($st['ss']), $st['aud'], $nonce, $pub, base64_decode($st['ct_sha256'])), $m) ? '' : 'challenge: pop.mac';
        case 'hpke':
            $x = b64_dec($pop['export'] ?? null);
            return ($x !== null && hash_equals(base64_decode($st['export']), $x)) ? '' : 'challenge: pop.export';
    }
    return 'challenge: pop';
}

// the answer of validate with a challenge: attest_status() + the challenge checks and the fields only it gives
function ch_status(array $r, ?array $cert, ?array $st): array {
    if ($st === null) return ['status' => 'invalid', 'challenge' => 'unknown'];
    $out = attest_status($r, $cert);
    if ($out['status'] === 'invalid') return $out;
    if (ch_check($r, $st) !== '') return ['status' => 'invalid'];
    $key = $r['body']['key'] ?? null;
    $out['pop'] = match ($r['pop'][0]) { 'signature' => 'signature', 'mac' => 'mac', 'export' => 'export', default => 'none' };
    $out['skid'] = $r['skid1'];
    if (is_array($key)) $out['key'] = array_intersect_key($key, ['kid' => 0, 'type' => 0, 'pubkey' => 0]);
    if ($st['bind'] !== null) $out['bind'] = $st['bind'];
    return $out;
}
