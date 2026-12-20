<?php
/*
 * Tests of the validation logic (no web server needed).
 *   php -d extension=pdo_sqlite tests/run.php [real-jwt-file [real-crt-file]]
 * Builds its own throw-away index in a temp dir (one known and one revoked device key), signs test tokens like the firmware does
 * and checks the status of each. With a file holding a real device JWT it also checks that one (expected: signature valid).
 */
require __DIR__ . '/../lib/verify.php';
require __DIR__ . '/../lib/store.php';
require __DIR__ . '/../lib/pki.php';
require __DIR__ . '/../lib/challenge.php';

$tmp = sys_get_temp_dir() . '/attest_test_' . getmypid();
@mkdir("$tmp/issued", 0777, true);

$CNF = "$tmp/openssl.cnf"; file_put_contents($CNF, "[req]\ndistinguished_name = dn\n[dn]\n");   // PHP on Windows has no default openssl.cnf
function ec_key(string $curve) { global $CNF; return openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => $curve, 'config' => $CNF]); }
function point($k): string { $d = openssl_pkey_get_details($k)['ec']; $n = strlen($d['x']) > 32 ? strlen($d['x']) : 32; return "\x04" . str_pad($d['x'], $n, "\0", STR_PAD_LEFT) . str_pad($d['y'], $n, "\0", STR_PAD_LEFT); }
function compressed($k, int $size): string { $d = openssl_pkey_get_details($k)['ec']; $y = str_pad($d['y'], $size, "\0", STR_PAD_LEFT); return chr(2 | (ord($y[$size - 1]) & 1)) . str_pad($d['x'], $size, "\0", STR_PAD_LEFT); }
function der2rs(string $der, int $size): string {
    $p = 2; if (ord($der[1]) & 0x80) $p += ord($der[1]) & 0x7f; $out = '';
    for ($k = 0; $k < 2; $k++) { $l = ord($der[$p + 1]); $v = ltrim(substr($der, $p + 2, $l), "\0"); $out .= str_pad($v, $size, "\0", STR_PAD_LEFT); $p += 2 + $l; }
    return $out;
}
function self_cert($k, string $file): void {   // the index reads only the public key of the certificate
    global $CNF;
    $csr = openssl_csr_new(['commonName' => 'test device'], $k, ['digest_alg' => 'sha256', 'config' => $CNF]);
    openssl_x509_export(openssl_csr_sign($csr, null, $k, 365, ['digest_alg' => 'sha256', 'config' => $CNF]), $pem);
    file_put_contents($file, $pem);
}
function ossl_cli(array $args): void { $cmd = escapeshellarg(ossl_bin()); foreach ($args as $a) $cmd .= ' ' . escapeshellarg($a); exec($cmd . ' 2>&1', $o, $rc); if ($rc) { echo implode("\n", $o), "\n"; exit(1); } }
function cli_key(string $alg): array {   // Ed448 / ML-DSA via openssl CLI: [private PEM file, raw public key]
    global $tmp; $f = "$tmp/" . $alg . '.key'; ossl_cli(['genpkey', '-algorithm', $alg, '-out', $f]);
    ossl_cli(['pkey', '-in', $f, '-pubout', '-outform', 'DER', '-out', "$f.pub"]);
    $der = file_get_contents("$f.pub"); $len = ['ED448' => 57, 'ML-DSA-44' => 1312][$alg];
    return [$f, substr($der, -$len)];
}
function cli_sign(string $keyFile, string $msg): string { global $tmp; file_put_contents("$tmp/m", $msg); ossl_cli(['pkeyutl', '-sign', '-inkey', $keyFile, '-rawin', '-in', "$tmp/m", '-out', "$tmp/s"]); return file_get_contents("$tmp/s"); }

// a token as the firmware makes it; $pop: null | callable(aud, nonce) -> [key claim, pop]
function token($dev, array $o = []): string {
    $pt = point($dev);
    $hdr = ['alg' => 'ES256', 'typ' => 'encedo-attest+jwt', 'kid' => $o['kid'] ?? sha1($pt), 'jwk' => ['kty' => 'EC', 'crv' => 'P-256', 'x' => b64url_enc(substr($pt, 1, 32)), 'y' => b64url_enc(substr($pt, 33, 32))]];
    $now = time() + ($o['shift'] ?? 0); $aud = 'test-verifier'; $nonce = random_bytes(32);
    $body = ['iss' => 'https://attest.encedo.com', 'aud' => $aud, 'iat' => $now, 'exp' => $now + 300, 'nonce' => base64_encode($nonce),
             'jti' => '67f3d46c-6912-4692-9979-621d2998b8d8', 'device' => ['hwv' => 'PPA rev 2.2', 'fwv' => 'Encedo nGINE FW v1.3.0', 'blv' => 'Encedo Secure Bootloader v2.0.2', 'cc_mode' => 0, 'policy' => []]];
    if (isset($o['pop'])) [$body['key'], $body['pop']] = ($o['pop'])($aud, $nonce);
    if (isset($o['body'])) $body = array_merge($body, $o['body']);
    foreach ($o['drop'] ?? [] as $k) unset($body[$k]);   // DEV-542: reduced tokens
    $si = b64url_enc(json_encode($hdr, JSON_UNESCAPED_SLASHES)) . '.' . b64url_enc(json_encode($body, JSON_UNESCAPED_SLASHES));
    openssl_sign($si, $der, $dev, OPENSSL_ALGO_SHA256);
    return $si . '.' . b64url_enc(der2rs($der, 32));
}
function key_claim(string $type, string $pub, array $modes): array { return ['kid' => bin2hex(random_bytes(16)), 'type' => $type, 'modes' => $modes, 'pubkey' => ['primary' => base64_encode($pub)], 'properties' => ['privatekey' => true, 'derived' => false]]; }
function canon(string $aud, string $nonce, string $pub): string { return cn(PFX_SIG) . cn($aud) . cn($pub) . cn($nonce); }

// ---- data: one known device, one revoked device
$known = ec_key('prime256v1'); $revoked = ec_key('prime256v1'); $unknown = ec_key('prime256v1');
self_cert($known, "$tmp/issued/known.pem"); self_cert($revoked, "$tmp/issued/revoked.pem");
file_put_contents("$tmp/revoked.txt", "# test\n" . sha1(point($revoked)) . "\n");
passthru('php -d extension=pdo_sqlite ' . escapeshellarg(__DIR__ . '/../tools/build_index.php') . ' ' . escapeshellarg("$tmp/issued") . ' ' . escapeshellarg("$tmp/revoked.txt") . ' ' . escapeshellarg("$tmp/index.sqlite"));
putenv("ATTEST_INDEX=$tmp/index.sqlite");

$fail = 0;
function expect(string $name, string $jwt, string $status, ?bool $expired = null, ?string $pop = null, ?string $crt = null): void {
    global $fail;
    $r = attest_check($jwt); $c = ($crt !== null && $r['ok']) ? device_cert_check($crt, $r['point']) : null; $s = attest_status($r, $c);
    if ($c && $c['why'] !== '') $r['why'] = $c['why'];
    $ok = $s['status'] === $status && ($expired === null || ($s['expired'] ?? null) === $expired) && ($pop === null || $r['pop'][1] === $pop);
    printf("%-52s %-17s %s%s\n", $name, $s['status'] . (!empty($s['expired']) ? '+expired' : ''), $ok ? 'OK' : 'FAIL', $ok || $r['why'] === '' ? '' : " ({$r['why']})");
    if (!$ok) $fail++;
}

// ---- level 1 + 2
expect('known device, fresh', token($known), 'valid', false);
expect('known device, expired', token($known, ['shift' => -3600]), 'valid', true);
expect('unknown device', token($unknown), 'valid_unverified', false);
expect('revoked device', token($revoked), 'invalid');
expect('header kid = SHA-256 of the key (FW 1.4)', token($known, ['kid' => hash('sha256', point($known))]), 'valid');
expect('header kid of another key', token($known, ['kid' => sha1(point($unknown))]), 'invalid');
$t = explode('.', token($known)); $b = json_decode(b64url_dec($t[1]), true); $b['aud'] = 'other';
expect('body changed after signing', $t[0] . '.' . b64url_enc(json_encode($b)) . '.' . $t[2], 'invalid');
$h = json_decode(b64url_dec($t[0]), true); $h['alg'] = 'none';
expect('alg none, no signature', b64url_enc(json_encode($h)) . '.' . $t[1] . '.', 'invalid');
expect('signature of another key', $t[0] . '.' . $t[1] . '.' . explode('.', token($unknown))[2], 'invalid');
expect('wrong iss', token($known, ['body' => ['iss' => 'https://evil.example']]), 'invalid');
expect('nonce 16 B', token($known, ['body' => ['nonce' => base64_encode(random_bytes(16))]]), 'invalid');
expect('truncated', substr(token($known), 0, 100), 'invalid');
expect('not a JWT', 'hello', 'invalid');
expect('whole {"attestation": ...} reply', json_encode(['attestation' => token($known)]), 'valid');

// ---- PoP signatures
foreach (['SECP256R1' => ['prime256v1', 32], 'SECP384R1' => ['secp384r1', 48], 'SECP521R1' => ['secp521r1', 66], 'SECP256K1' => ['secp256k1', 32]] as $type => [$curve, $size]) {
    $k = ec_key($curve); $pub = compressed($k, $size);
    $mk = fn($aud, $nonce) => [key_claim($type, $pub, ['ExDSA']), ['signature' => base64_encode((function () use ($k, $aud, $nonce, $pub, $type, $size) { openssl_sign(canon($aud, $nonce, $pub), $d, $k, NIST[$type]['algo']); return der2rs($d, $size); })())]];
    expect("PoP signature $type", token($known, ['pop' => $mk]), 'valid', false, 'ok');
}
$kp = sodium_crypto_sign_keypair(); $pub = sodium_crypto_sign_publickey($kp);
expect('PoP signature ED25519', token($known, ['pop' => fn($aud, $nonce) => [key_claim('ED25519', $pub, ['ExDSA']), ['signature' => base64_encode(sodium_crypto_sign_detached(canon($aud, $nonce, $pub), sodium_crypto_sign_secretkey($kp)))]]]), 'valid', false, 'ok');
expect('PoP signature ED25519, signed for another aud', token($known, ['pop' => fn($aud, $nonce) => [key_claim('ED25519', $pub, ['ExDSA']), ['signature' => base64_encode(sodium_crypto_sign_detached(canon('x', $nonce, $pub), sodium_crypto_sign_secretkey($kp)))]]]), 'invalid');
foreach (['ED448' => 'ED448', 'MLDSA44' => 'ML-DSA-44'] as $type => $alg) {
    [$kf, $pub] = cli_key($alg);
    expect("PoP signature $type", token($known, ['pop' => fn($aud, $nonce) => [key_claim($type, $pub, [$type === 'ED448' ? 'ExDSA' : 'MLDSA']), ['signature' => base64_encode(cli_sign($kf, canon($aud, $nonce, $pub)))]]]), 'valid', false, 'ok');
}
expect('PoP MAC (ECDH / KEM): not checked online', token($known, ['pop' => fn($aud, $nonce) => [key_claim('CURVE25519', random_bytes(32), ['ECDH']), ['mac' => base64_encode(random_bytes(32))]]]), 'valid', false, 'not checked');
expect('pop without key', token($known, ['body' => ['pop' => ['signature' => 'AAAA']]]), 'invalid');

// ---- DEV-542 (FW 1.4.0): reduced tokens, the blocks against the scope claim
$A = ['device' => ['assurance' => 'hard']];
$mac = fn($aud, $nonce) => [key_claim('CURVE25519', random_bytes(32), ['ECDH']), ['mac' => base64_encode(random_bytes(32))]];
$auth = ['auth' => ['type' => 'user', 'scope' => 'system:config']];
expect('scope key,assurance + kid + PoP MAC (the FW example)', token($known, ['pop' => $mac, 'body' => $A + ['scope' => ['key', 'assurance']]]), 'valid', false, 'not checked');
expect('scope assurance', token($known, ['body' => ['scope' => ['assurance'], 'device' => ['assurance' => 'soft']]]), 'valid');
expect('scope auth, no device block', token($known, ['drop' => ['device'], 'body' => ['scope' => ['auth']] + $auth]), 'valid');
expect('scope device (full block)', token($known, ['body' => ['scope' => ['device']]]), 'valid');
expect('scope device,auth', token($known, ['body' => ['scope' => ['device', 'auth']] + $auth]), 'valid');
expect('scope key, no key block (generic kid)', token($known, ['drop' => ['device'], 'body' => ['scope' => ['key']]]), 'valid');
expect('scope key,assurance,metadata + key.label', token($known, ['body' => $A + ['scope' => ['key', 'assurance', 'metadata'], 'key' => key_claim('ED25519', random_bytes(32), ['ExDSA']) + ['label' => 'k1']]]), 'valid');
expect('scope key,assurance,metadata, key without label/descr', token($known, ['body' => $A + ['scope' => ['key', 'assurance', 'metadata'], 'key' => key_claim('ED25519', random_bytes(32), ['ExDSA'])]]), 'valid');
expect('scope auth, device block present', token($known, ['body' => ['scope' => ['auth']] + $auth]), 'invalid');
expect('scope assurance, full device block', token($known, ['body' => ['scope' => ['assurance']]]), 'invalid');
expect('scope assurance, device with more than assurance', token($known, ['body' => ['scope' => ['assurance'], 'device' => ['assurance' => 'hard', 'hwv' => 'PPA']]]), 'invalid');
expect('scope assurance, assurance "medium"', token($known, ['body' => ['scope' => ['assurance'], 'device' => ['assurance' => 'medium']]]), 'invalid');
expect('scope assurance + device', token($known, ['body' => ['scope' => ['assurance', 'device']]]), 'invalid');
expect('scope device, device = assurance only', token($known, ['body' => $A + ['scope' => ['device']]]), 'invalid');
expect('scope auth, no auth block', token($known, ['drop' => ['device'], 'body' => ['scope' => ['auth']]]), 'invalid');
expect('scope assurance, auth block not granted', token($known, ['body' => $A + ['scope' => ['assurance']] + $auth]), 'invalid');
expect('scope assurance, key block not granted', token($known, ['pop' => $mac, 'body' => $A + ['scope' => ['assurance']]]), 'invalid');
expect('scope key,assurance + key.label, metadata not granted', token($known, ['body' => $A + ['scope' => ['key', 'assurance'], 'key' => key_claim('ED25519', random_bytes(32), ['ExDSA']) + ['label' => 'k1']]]), 'invalid');
expect('scope empty', token($known, ['body' => ['scope' => []]]), 'invalid');
expect('scope unknown item', token($known, ['body' => ['scope' => ['device', 'secrets']]]), 'invalid');
expect('scope repeated item', token($known, ['body' => ['scope' => ['device', 'device']]]), 'invalid');
expect('scope not a list', token($known, ['body' => ['scope' => 'device']]), 'invalid');
expect('no scope, no device block (as before)', token($known, ['drop' => ['device']]), 'invalid');
// device.assurance against the assurance of the certificate path (a passed certificate check, as device_cert_check() returns it)
foreach ([['hard', 'hard', 'valid'], ['hard', 'soft', 'invalid'], ['soft', 'hard', 'invalid']] as [$claim, $path, $want]) {
    $r = attest_check(token($unknown, ['body' => ['scope' => ['assurance'], 'device' => ['assurance' => $claim]]]));
    $s = attest_status($r, ['state' => 'ok', 'assurance' => $path]);
    $ok = $s['status'] === $want && ($want !== 'valid' || ($s['scope'] ?? null) === ['assurance']);
    printf("%-52s %-17s %s\n", "claim assurance $claim, certificate path $path", $s['status'], $ok ? 'OK' : 'FAIL'); if (!$ok) $fail++;
}

// ---- DEV-544: scope "host", the host block (module hostname, bridge, TLS certificate of the connection)
$H = ['hostname' => 'krzysztof.ence.do', 'allow_bridge' => true, 'bridge' => 'krzysztof.go.ence.do',
      'tls' => ['names' => ['krzysztof.ence.do', 'krzysztof.go.ence.do'], 'spki_sha256' => base64_encode(random_bytes(32))]];
$host = fn(array $h, array $scope = ['assurance', 'host']) => token($known, ['body' => $A + ['scope' => $scope, 'host' => $h]]);
expect('host: assurance,host, bridge + tls', $host($H), 'valid');
expect('host: host only, no device block', token($known, ['drop' => ['device'], 'body' => ['scope' => ['host'], 'host' => $H]]), 'valid');
expect('host: not initialised (http, no bridge, no tls)', $host(['hostname' => 'my.ence.do', 'allow_bridge' => false]), 'valid');
expect('host: tls names empty, no spki', $host(['tls' => ['names' => []]] + array_diff_key($H, ['tls' => 0])), 'valid');
expect('host: all six items', token($known, ['body' => ['scope' => ['key', 'device', 'auth', 'metadata', 'host'], 'host' => $H] + $auth]), 'valid');
expect('host: in scope, no host block', token($known, ['body' => $A + ['scope' => ['assurance', 'host']]]), 'invalid');
expect('host: block not in scope', $host($H, ['assurance']), 'invalid');
expect('host: block without a scope claim', token($known, ['body' => ['host' => $H]]), 'invalid');
expect('host: a list', $host([$H]), 'invalid');
expect('host: no hostname', $host(array_diff_key($H, ['hostname' => 0])), 'invalid');
expect('host: allow_bridge "true" (string)', $host(['allow_bridge' => 'true'] + $H), 'invalid');
expect('host: allow_bridge, no bridge', $host(array_diff_key($H, ['bridge' => 0])), 'invalid');
expect('host: bridge, allow_bridge false', $host(['allow_bridge' => false] + $H), 'invalid');
expect('host: bridge not *.go.ence.do', $host(['bridge' => 'krzysztof.evil.example'] + $H), 'invalid');
expect('host: bridge two labels deep', $host(['bridge' => 'a.b.go.ence.do'] + $H), 'invalid');
expect('host: bridge of another label', $host(['bridge' => 'other.go.ence.do'] + $H), 'invalid');
expect('host: bridge, hostname not <label>.ence.do', $host(['hostname' => 'krzysztof.example.com'] + $H), 'invalid');
expect('host: bridge, hostname two labels deep', $host(['hostname' => 'a.krzysztof.ence.do'] + $H), 'invalid');
expect('host: no bridge, any hostname', $host(['hostname' => 'hem.example.com', 'allow_bridge' => false]), 'valid');
expect('host: tls without names', $host(['tls' => ['spki_sha256' => $H['tls']['spki_sha256']]] + $H), 'invalid');
expect('host: tls 9 names', $host(['tls' => ['names' => array_fill(0, 9, 'a.ence.do')]] + $H), 'invalid');
expect('host: tls name not a string', $host(['tls' => ['names' => [1]]] + $H), 'invalid');
expect('host: spki_sha256 20 B', $host(['tls' => ['names' => [], 'spki_sha256' => base64_encode(random_bytes(20))]] + $H), 'invalid');
expect('host: spki_sha256 base64url', $host(['tls' => ['names' => [], 'spki_sha256' => rtrim(strtr(base64_encode("\xfb\xff" . random_bytes(30)), '+/', '-_'), '=')]] + $H), 'invalid');
// the real PPA token (FW 1.4.0 DEV-544 build, scope assurance,host over https; device key not in the test index)
$real = 'eyJhbGciOiJFUzI1NiIsInR5cCI6ImVuY2Vkby1hdHRlc3Qrand0Iiwia2lkIjoiMTYwMTliYTdjNzVkOTIwZTQ5OGYxMmE1Yjc3ZWE5NTBkMWNhMjkwNCIsImp3ayI6eyJrdHkiOiJFQyIsImNydiI6IlAtMjU2IiwieCI6Im5DNW5INWVGYVJfTkxKNVlOdHB5SHl5Ty01VjBMNFI2ZnJkSmx0Mk4xLUkiLCJ5IjoiYXY2WU5qcEtVc1RuZXZTYTZob3ctNVdwNU5qV0xGT180ZWhYR3BBaWY4OCJ9fQ.eyJpc3MiOiJodHRwczovL2F0dGVzdC5lbmNlZG8uY29tIiwiYXVkIjoiYnJpZGdlLXRlc3Q6djEiLCJpYXQiOjE3OTc3ODMyODksImV4cCI6MTc5Nzc4MzU4OSwibm9uY2UiOiJvQXFNV1ZDOHBOU0JWR1ZPbExPb2E2MWl5dFpyc2d5U0xBL1RsblBoTFFRPSIsImp0aSI6ImRhYjI1MjkzLTkyY2EtNDhkZC05ODU4LWNkNzljMzU0ZDNmOCIsInNjb3BlIjpbImFzc3VyYW5jZSIsImhvc3QiXSwiZGV2aWNlIjp7ImFzc3VyYW5jZSI6ImhhcmQifSwiaG9zdCI6eyJob3N0bmFtZSI6ImtyenlzenRvZi5lbmNlLmRvIiwiYWxsb3dfYnJpZGdlIjp0cnVlLCJicmlkZ2UiOiJrcnp5c3p0b2YuZ28uZW5jZS5kbyIsInRscyI6eyJuYW1lcyI6WyJrcnp5c3p0b2YuZW5jZS5kbyIsImtyenlzenRvZi5nby5lbmNlLmRvIl0sInNwa2lfc2hhMjU2IjoidURqWDJsSmNnSTZON2gxbG01OVRRaE1YZS80V3RGcDFpNVpLNFVocEpPMD0ifX19.0GbckO8FaXJB2PRGA2VUwlHoeWs9rkLdqZG1RN3GCxYQF6EN-6nwGiitQl1X8AQ9uPPDnsiz5vwqPadIpDLStw';
expect('host: real PPA token (DEV-544 build)', $real, 'valid_unverified');
$s = attest_status(attest_check($real));
$ok = ($s['scope'] ?? null) === ['assurance', 'host'] && ($s['host']['bridge'] ?? null) === 'krzysztof.go.ence.do' && ($s['host']['tls']['spki_sha256'] ?? null) === 'uDjX2lJcgI6N7h1lm59TQhMXe/4WtFp1i5ZK4UhpJO0=';
printf("%-52s %-17s %s\n", 'host: real token, scope + host echoed', $s['status'], $ok ? 'OK' : 'FAIL'); if (!$ok) $fail++;

// ---- challenge-response mode (lib/challenge.php): attest builds the HEM request and keeps the verifier secret
putenv("ATTEST_CHALLENGES=$tmp/challenges.sqlite");
// the device side of each PoP, as the firmware does it (hem_pop_*): [key claim, pop] for the request of a challenge
function dev_pop(string $pop, string $type, array $dk, array $req): array {
    $aud = $req['aud']; $nonce = base64_decode($req['nonce']); $a = $req['pop_args'];
    $kc = ['kid' => $req['kid'], 'type' => $type, 'modes' => [$pop === 'hpke' ? 'HPKE' : ($pop === 'kem' ? 'MLKEM' : 'ECDH')], 'pubkey' => ['primary' => base64_encode($dk['pub'])], 'properties' => ['privatekey' => true, 'derived' => false]];
    switch ($pop) {
        case 'ecdh':
            $eph = base64_decode($a['verifier_eph_pub']);
            $ss = $type === 'SECP256R1'   // P-256 through ext openssl directly, the others through the HPKE DH primitive
                ? openssl_pkey_derive(openssl_pkey_get_public(spki_pem($type, $eph)), $dk['key'], 32)
                : hpke_dh(CH_ECDH[$type], $dk['sk'], ch_peer($type, $eph));
            return [$kc, ['mac' => base64_encode(ch_mac(PFX_ECDH, $ss, $aud, $nonce, $dk['pub'], $eph))]];
        case 'kem':
            $ct = base64_decode($a['ciphertext']);
            $ss = hpke_mlkem_decap(hpke_kem(CH_KEM[$type]), $dk['sk'], $ct);
            return [$kc, ['mac' => base64_encode(ch_mac(PFX_KEM, $ss, $aud, $nonce, $dk['pub'], hash('sha256', $ct, true)))]];
        case 'hpke':
            [$kem, $kdf] = CH_HPKE[$type]; $pk = $dk['hpk'];
            $x = hpke_export_r($kem, $kdf, $dk['sk'], base64_decode($a['enc']), cn(PFX_HPKE) . cn($aud) . cn($pk) . cn($nonce), 'pop', 32);
            return [$kc, ['export' => base64_encode($x)]];
    }
    throw new Exception($pop);
}
// a device key of $type for $pop: sk (raw / seed), pub (key.pubkey.primary form), hpk (HPKE serialized), key (ext openssl, P-256 ECDH)
function dev_key(string $pop, string $type): array {
    if ($pop === 'ecdh' && $type === 'SECP256R1') { $k = ec_key('prime256v1'); return ['key' => $k, 'pub' => compressed($k, 32)]; }
    if ($pop === 'ecdh') { [$sk, $pub] = ch_ecdh_keypair($type); return ['sk' => $sk, 'pub' => $pub]; }
    $kem = $pop === 'kem' ? CH_KEM[$type] : CH_HPKE[$type][0];
    $kp = hpke_keygen($kem);
    return ['sk' => $kp['sk'], 'hpk' => $kp['pk'], 'pub' => isset(NIST[$type]) ? ch_compress($kp['pk']) : $kp['pk']];
}
function ch_new(array $in): array { [$code, $out] = ch_create($in); if ($code !== 200) throw new Exception("challenge $code " . json_encode($out)); return $out; }
// the status of validate with a challenge (as public/index.php), the answer and whether it is what we want
function ch_expect(string $name, string $jwt, string $id, string $want, array $more = []): array {
    global $fail;
    $r = attest_check($jwt); $s = ch_status($r, null, ch_take($id));
    $ok = $s['status'] === $want; foreach ($more as $k => $v) $ok = $ok && (($s[$k] ?? null) === $v);
    printf("%-52s %-17s %s\n", $name, $s['status'], $ok ? 'OK' : 'FAIL'); if (!$ok) { $fail++; echo '   ', json_encode($s), "\n"; }
    return $s;
}
$withReq = fn(array $req, array $o = []) => token($known, ['body' => ['aud' => $req['aud'], 'nonce' => $req['nonce']] + ($o['body'] ?? [])] + array_diff_key($o, ['body' => 0]));

// requests refused
foreach ([['aud' => ''], ['aud' => 'a', 'pop' => 'sig'], ['aud' => 'a', 'kid' => 'xyz'], ['aud' => 'a', 'kid' => str_repeat('a', 32), 'pop' => 'ecdh'],
          ['aud' => 'a', 'kid' => str_repeat('a', 32), 'pop' => 'kem', 'type' => 'MLKEM768'], ['aud' => 'a', 'kid' => str_repeat('a', 32), 'pop' => 'hpke', 'type' => 'ED25519', 'pubkey' => 'AAAA'],
          ['aud' => 'a', 'kid' => str_repeat('a', 32), 'pop' => 'kem', 'type' => 'MLKEM768', 'pubkey' => base64_encode(random_bytes(1184))],
          ['aud' => 'a', 'kid' => str_repeat('a', 32), 'pop' => 'hpke', 'type' => 'SECP256R1', 'pubkey' => base64_encode("\x02" . str_repeat("\xff", 32))],
          ['aud' => 'a', 'bind' => base64_encode(random_bytes(65))], ['aud' => 'a', 'pop' => 'x', 'kid' => str_repeat('a', 32)]] as $i => $in) {
    [$code] = ch_create($in); $ok = $code === 400;
    printf("%-52s %-17s %s\n", "challenge request refused #$i", (string)$code, $ok ? 'OK' : 'FAIL'); if (!$ok) $fail++;
}
// no PoP: nonce / aud / single use / expiry
$c = ch_new(['aud' => 'gw.test']);
ch_expect('challenge, no pop', $withReq($c['request']), $c['challenge'], 'valid', ['pop' => 'none', 'skid' => sha1(point($known))]);
ch_expect('challenge used twice', $withReq($c['request']), $c['challenge'], 'invalid', ['challenge' => 'unknown']);
$c = ch_new(['aud' => 'gw.test']);
ch_expect('challenge, token of another nonce', token($known, ['body' => ['aud' => 'gw.test']]), $c['challenge'], 'invalid');
$c = ch_new(['aud' => 'gw.test']);
ch_expect('challenge, token of another aud', $withReq(['aud' => 'other'] + $c['request']), $c['challenge'], 'invalid');
$c = ch_new(['aud' => 'gw.test']); $r = attest_check($withReq($c['request'])); $st = ch_take($c['challenge'], time() + CH_TTL + 1);
$ok = ch_status($r, null, $st) === ['status' => 'invalid', 'challenge' => 'unknown'];
printf("%-52s %-17s %s\n", 'challenge expired', 'invalid', $ok ? 'OK' : 'FAIL'); if (!$ok) $fail++;
$c = ch_new(['aud' => 'gw.test']);
ch_expect('challenge, token past exp (device clock)', $withReq($c['request'], ['shift' => -3600]), $c['challenge'], 'valid', ['expired' => true]);
ch_expect('challenge id unknown', $withReq($c['request']), str_repeat('0', 32), 'invalid', ['challenge' => 'unknown']);
$c = ch_new(['aud' => 'gw.test', 'bind' => base64_encode('wg-public-key-32-bytes-long.....')]);
ch_expect('challenge with bind (echoed)', $withReq($c['request']), $c['challenge'], 'valid', ['bind' => base64_encode('wg-public-key-32-bytes-long.....')]);
// kid
$kid = bin2hex(random_bytes(16));
$c = ch_new(['aud' => 'gw.test', 'kid' => $kid]);
ch_expect('challenge kid, token without key', $withReq($c['request']), $c['challenge'], 'invalid');
// signature PoP
$kp = sodium_crypto_sign_keypair(); $epub = sodium_crypto_sign_publickey($kp);
$sigpop = fn($req) => [['kid' => $req['kid']] + key_claim('ED25519', $epub, ['ExDSA']), ['signature' => base64_encode(sodium_crypto_sign_detached(canon($req['aud'], base64_decode($req['nonce']), $epub), sodium_crypto_sign_secretkey($kp)))]];
$c = ch_new(['aud' => 'gw.test', 'kid' => $kid, 'pop' => 'sig']); [$kc, $pp] = $sigpop($c['request']);
ch_expect('challenge pop sig ED25519', $withReq($c['request'], ['body' => ['key' => $kc, 'pop' => $pp]]), $c['challenge'], 'valid', ['pop' => 'signature']);
$c = ch_new(['aud' => 'gw.test', 'kid' => $kid, 'pop' => 'sig']); [$kc] = $sigpop($c['request']);
ch_expect('challenge pop sig, token without pop', $withReq($c['request'], ['body' => ['key' => $kc]]), $c['challenge'], 'invalid');
// ECDH-MAC, KEM-MAC, HPKE export: every key type
$cases = [];
foreach (array_keys(CH_ECDH) as $t) $cases[] = ['ecdh', $t];
foreach (array_keys(CH_KEM) as $t) $cases[] = ['kem', $t];
foreach (array_keys(CH_HPKE) as $t) $cases[] = ['hpke', $t];
foreach ($cases as [$pop, $type]) {
    $dk = dev_key($pop, $type);
    $in = ['aud' => 'gw.test', 'kid' => $kid, 'pop' => $pop, 'type' => $type] + ($pop === 'ecdh' ? [] : ['pubkey' => base64_encode($dk['pub'])]);
    $c = ch_new($in); [$kc, $pp] = dev_pop($pop, $type, $dk, $c['request']);
    ch_expect("challenge pop $pop $type", $withReq($c['request'], ['body' => ['key' => $kc, 'pop' => $pp]]), $c['challenge'], 'valid', ['pop' => $pop === 'hpke' ? 'export' : 'mac', 'key' => $kc ? array_intersect_key($kc, ['kid' => 0, 'type' => 0, 'pubkey' => 0]) : null]);
    $c = ch_new($in); [$kc, $pp] = dev_pop($pop, $type, $dk, $c['request']); $f = $pop === 'hpke' ? 'export' : 'mac';
    $v = base64_decode($pp[$f]); $v[0] = chr(ord($v[0]) ^ 1); $pp[$f] = base64_encode($v);
    ch_expect("challenge pop $pop $type, $f changed", $withReq($c['request'], ['body' => ['key' => $kc, 'pop' => $pp]]), $c['challenge'], 'invalid');
}
// KEM / HPKE: the token key must be the key of the challenge
$dk = dev_key('hpke', 'MLKEM768'); $dk2 = dev_key('hpke', 'MLKEM768');
$c = ch_new(['aud' => 'gw.test', 'kid' => $kid, 'pop' => 'hpke', 'type' => 'MLKEM768', 'pubkey' => base64_encode($dk['pub'])]);
[$kc, $pp] = dev_pop('hpke', 'MLKEM768', $dk, $c['request']); $kc['pubkey']['primary'] = base64_encode($dk2['pub']);
ch_expect('challenge pop hpke, token of another key', $withReq($c['request'], ['body' => ['key' => $kc, 'pop' => $pp]]), $c['challenge'], 'invalid');
// one-way mode: pop.export is accepted unchecked (was invalid), as pop.mac
expect('no challenge: pop.export accepted, not checked', token($known, ['pop' => fn($aud, $nonce) => [key_claim('MLKEM768', random_bytes(1184), ['HPKE', 'MLKEM']), ['export' => base64_encode(random_bytes(32))]]]), 'valid', false, 'not checked');
expect('no challenge: pop.export 16 B', token($known, ['pop' => fn($aud, $nonce) => [key_claim('MLKEM768', random_bytes(1184), ['HPKE', 'MLKEM']), ['export' => base64_encode(random_bytes(16))]]]), 'invalid');

// ---- device certificate against the Encedo PKI (needs tools/sync_pki.php; the real certificate as argument 2)
if (pki_ready()) {
    self_cert($known, "$tmp/self.pem");
    expect('crt: self-signed, key of the token', token($known), 'invalid', null, null, file_get_contents("$tmp/self.pem"));
    expect('crt: not a certificate', token($unknown), 'invalid', null, null, base64_encode(random_bytes(300)));
    if (isset($argv[2]) && is_file($argv[2])) {
        $real = file_get_contents($argv[2]);
        expect('crt: real Encedo certificate, token of another key', token($unknown), 'invalid', null, null, $real);
        preg_match('/eyJ[A-Za-z0-9_.-]+/', file_get_contents($argv[1]), $mm);
        expect('crt: real certificate + real token (chain, CRLs, key)', $mm[0] ?? '', 'valid', null, null, $real);
    }
} else echo "Encedo PKI not synced (php tools/sync_pki.php) - certificate cases skipped\n";

// ---- a real device token
if (isset($argv[1]) && is_file($argv[1])) {
    preg_match('/eyJ[A-Za-z0-9_.-]+/', file_get_contents($argv[1]), $mm);   // the JWT inside any text (JSON line, md)
    $r = attest_check($mm[0] ?? ''); $s = attest_status($r);
    printf("%-52s %-17s %s\n", 'real device JWT (' . basename($argv[1]) . ')', $s['status'] . (!empty($s['expired']) ? '+expired' : ''), $r['ok'] ? 'signature OK, pop ' . $r['pop'][0] . ' ' . $r['pop'][1] : "FAIL ({$r['why']})");
    if (!$r['ok']) $fail++;
}

foreach (array_merge(glob("$tmp/issued/*") ?: [], glob("$tmp/*") ?: []) as $f) if (is_file($f)) @unlink($f);   // the index stays open (Windows: left in temp)
@rmdir("$tmp/issued"); @rmdir($tmp);
echo $fail ? "\n$fail FAILED\n" : "\nALL OK\n";
exit($fail ? 1 : 0);
