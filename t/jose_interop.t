use strict;
use warnings;
use Test::More;

use Crypt::JWT qw(encode_jwt decode_jwt);
use Crypt::Misc qw(encode_b64u decode_b64u);
use JSON qw(encode_json decode_json);

sub check_payload {
  my ($label, $expected, %args) = @_;
  my $payload = eval { decode_jwt(%args, decode_payload => 0) };
  is($payload, $expected, $label) or diag $@;
}

my $key = '0123456789abcdef';
my %dir = (alg => 'dir', enc => 'A128GCM', key => $key);

# An empty GCM plaintext has an empty, but still present, ciphertext.
for my $bits (128, 192, 256) {
  my $enc = "A${bits}GCM";
  my $k = 'k' x ($bits / 8);
  my %args = (alg => 'dir', enc => $enc, key => $k, payload => '');
  my $compact = encode_jwt(%args);
  for my $padding (0, 1) {
    check_payload("$enc empty compact, tolerate_padding=$padding", '',
                  key => $k, token => $compact, tolerate_padding => $padding);
    my @parts = split /\./, $compact;
    $parts[3] = '=';
    eval { decode_jwt(key => $k, token => join('.', @parts), tolerate_padding => $padding) };
    like($@, qr/invalid token format/, "$enc rejects padding alone, tolerate_padding=$padding");
  }
  my $flat = encode_jwt(%args, serialization => 'flattened');
  check_payload("$enc empty flattened", '', key => $k, token => $flat);
  my $jwe = decode_json($flat);
  is($jwe->{ciphertext}, '', "$enc includes empty ciphertext");
  delete $jwe->{ciphertext};
  eval { decode_jwt(key => $k, token => encode_json($jwe)) };
  like($@, qr/unsupported .*Serialization/, "$enc still requires ciphertext");
}

# JavaScript jose 6.3.1 encrypted 'x' to the single byte 0x30 ('0', base64url MA).
my $zero_ct = 'eyJhbGciOiJkaXIiLCJlbmMiOiJBMTI4R0NNIn0..naulb0WDSmExVlX2.MA.ZGyVUlGgzGsjjq6Vi2W-Vg';
check_payload('one-byte ciphertext 0x30', 'x', key => $key, token => $zero_ct);

# JavaScript jose 6.3.1, direct ECDH-ES with X25519, apu=Alice and apv=Bob.
my $x25519 = {
  kty => 'OKP', crv => 'X25519',
  x => 'vtQLyxRJSesZMNjpKWqaUyq3CG6pViD7392A3pjhXks',
  d => 'wFae34eWY3UY71QbQjP5J6PfvBGdfWuVxS75swseNE8',
};
my $direct = 'eyJhbGciOiJFQ0RILUVTIiwiZW5jIjoiQTI1NkNCQy1IUzUxMiIsImVwayI6eyJ4IjoiWGVkcmZWb0p3c1E1SUw3eTZ0NTROMk9xODY0NVV0dkRkN0pNNVc0cXVVQSIsImNydiI6IlgyNTUxOSIsImt0eSI6Ik9LUCJ9LCJhcHUiOiJRV3hwWTJVIiwiYXB2IjoiUW05aSJ9..8-nh51CXHPpaAMEhmj7JxA.PpDxcRALGQN17DhseTuxMQ.12D2VhaYUC0K-qWGWRIfTBoHKXdhVmGeBonUNLBvGhY';
check_payload('X25519 ECDH-ES with A256CBC-HS512', 'test', key => $x25519, token => $direct);

# Perl can stringify small or large JSON numbers using an exponent.
for my $json (
  '{"nbf":-1,"iat":0.000001,"exp":1e+30}',
  '{"nbf":1e-6,"iat":-1.5,"exp":1E30}',
  '{"nbf":"1.0","iat":"0","exp":"9999999999"}', # legacy decimal strings
) {
  my $token = encode_jwt(alg => 'HS256', key => $key, payload => $json);
  my $claims = eval { decode_jwt(token => $token, key => $key, verify_iat => 1) };
  is_deeply($claims, decode_json($json), "accept NumericDates $json") or diag $@;
}
for my $case (['exp', -1], ['nbf', 1e30], ['iat', 1e30]) {
  my ($claim, $value) = @$case;
  my $token = encode_jwt(alg => 'HS256', key => $key, payload => {$claim => $value});
  eval { decode_jwt(token => $token, key => $key, "verify_$claim" => 1) };
  like($@, qr/JWT: $claim claim check failed/, "enforce $claim time check for $value");
}
for my $bad ('"-1"', '"1e-6"', '"NaN"', '"Inf"', 'false', '[]') {
  my $token = encode_jwt(alg => 'HS256', key => $key, payload => qq({"nbf":$bad}));
  eval { decode_jwt(token => $token, key => $key) };
  like($@, qr/JWT: nbf claim must be a NumericDate/, "reject non-numeric nbf $bad");
}

my %pbes = (alg => 'PBES2-HS256+A128KW', enc => 'A128GCM', key => $key, payload => 'test');
for my $ser (qw(compact flattened)) {
  my $jws = encode_jwt(alg => 'HS256', key => $key, payload => '0', serialization => $ser);
  check_payload("$ser JWS payload 0x30", '0', key => $key, token => $jws);

  # RFC 7518 section 4.8.1.2 requires a JSON integer even for a string option.
  my $token = encode_jwt(%pbes, serialization => $ser, extra_headers => {p2c => '4096'});
  my $protected = $ser eq 'compact' ? (split /\./, $token)[0] : decode_json($token)->{protected};
  like(decode_b64u($protected), qr/"p2c"\s*:\s*4096\s*[,}]/, "$ser numeric p2c");
  check_payload("$ser PBES2 round trip", 'test', key => $key, token => $token);
}

for my $bad (0, -1, 1.5, 'abc', '2147483648') {
  eval { encode_jwt(%pbes, extra_headers => {p2c => $bad}) };
  like($@, qr/JWE: invalid p2c/, "reject invalid p2c '$bad'");
}

{
  local $Crypt::JWT::MAX_PBES2_ITER = 100;
  for my $bad (101, undef, JSON::true, [], '1e1') {
    eval { encode_jwt(%pbes, extra_headers => {p2c => $bad}) };
    like($@, qr/invalid p2c/, 'reject out-of-policy count ' . encode_json([$bad]));
  }
  eval { encode_jwt(%pbes) };
  like($@, qr/invalid p2c/, 'the default count must also fit the budget');
  for my $bad (7, 8.5, 10000, 'bad', undef, [], JSON::true) {
    eval { encode_jwt(%pbes, extra_headers => {p2c => 100, p2s => $bad}) };
    like($@, qr/invalid p2s/, 'reject invalid salt length ' . encode_json([$bad]));
  }
  for my $len (8, '9999', undef) {
    my $token = encode_jwt(%pbes, extra_headers => {p2c => '100', defined $len ? (p2s => $len) : ()});
    my ($header, $data) = decode_jwt(token => $token, key => $key, decode_header => 1);
    is(length(decode_b64u($header->{p2s})), $len || 16, 'PBES2 salt length');
    is($data, 'test', 'PBES2 round trip at iteration limit');
  }
}

for my $aad ('', '0') {
  my $token = encode_jwt(%dir, serialization => 'flattened', aad => $aad, payload => 'test');
  my $jwe = decode_json($token);
  if (length $aad) {
    is($jwe->{aad}, 'MA', 'keep AAD 0x30');
  }
  else {
    ok(!exists $jwe->{aad}, 'omit empty AAD');
  }
  check_payload("flattened AAD '$aad' round trip", 'test', key => $key, token => $token);
}

# Tokens from before the AAD and p2c encoding fixes.
my $empty_aad = '{"iv":"xhoJRrtwUExMlKvY","aad":"","ciphertext":"_155WDP6","tag":"LjqNwLwLphorAzHO7U-UzA","protected":"eyJhbGciOiJkaXIiLCJlbmMiOiJBMTI4R0NNIn0"}';
my $string_p2c = 'eyJhbGciOiJQQkVTMi1IUzI1NitBMTI4S1ciLCJwMnMiOiJWRmdINWJILWxNTFVQX0hMQnZQR1hBIiwiZW5jIjoiQTEyOEdDTSIsInAyYyI6IjQwOTYifQ.YuT6RpkkjbIMcUY8eKGZj5ZBcekJ1wbp.D5Eo_rTZXade_Sgs.CE84F1jv.UmVVB59ZPODrEij7iKff-g';
check_payload('legacy explicit empty AAD', 'legacy', key => $key, token => $empty_aad);
check_payload('legacy string p2c', 'legacy', key => $key, token => $string_p2c);

my $jwks = {keys => [
  {kty => 'oct', kid => '0', k => encode_b64u($key)},
  {kty => 'oct', kid => '',  k => encode_b64u('fedcba9876543210')},
]};
my %flat = (%dir, serialization => 'flattened', payload => 'test');
for my $jwk (@{$jwks->{keys}}) {
  my $kid = $jwk->{kid};
  for my $opts ({alg => 'HS256'}, {alg => 'dir', enc => 'A128GCM'}) {
    my $token = encode_jwt(%$opts, key => $jwk, payload => 'test', extra_headers => {kid => $kid});
    check_payload("$opts->{alg} JWKS lookup for kid '$kid'", 'test', token => $token, kid_keys => $jwks);
  }
  for my $where (qw(extra_headers unprotected_headers shared_unprotected_headers)) {
    my $token = encode_jwt(%flat, key => $jwk, $where => {kid => $kid});
    check_payload("flattened JWE kid '$kid' in $where", 'test', token => $token, kid_keys => $jwks);
  }
  for my $args (
    {signatures => [{alg => 'HS256', key => $jwk, extra_headers => {kid => $kid}}]},
    {enc => 'A128GCM', recipients => [{alg => 'dir', key => $jwk, unprotected_headers => {kid => $kid}}]},
  ) {
    my $token = encode_jwt(%$args, serialization => 'general', payload => 'test');
    check_payload("General JSON kid '$kid'", 'test', token => $token, kid_keys => $jwks, serialization => 'general');
  }
}

for my $bad (123, 0, undef, JSON::false, [], {}) {
  my $header = {kid => $bad};
  for my $args (
    {alg => 'HS256', key => $key, extra_headers => $header},
    {%flat, unprotected_headers => $header},
    {serialization => 'general', signatures => [{alg => 'HS256', key => $key, unprotected_headers => $header}]},
    {serialization => 'general', enc => 'A128GCM', recipients => [{alg => 'dir', key => $key, unprotected_headers => $header}]},
    {serialization => 'general', enc => 'A128GCM', recipients => [{alg => 'dir', key => $key}], shared_unprotected_headers => $header},
  ) {
    eval { encode_jwt(%$args, payload => 'test') };
    like($@, qr/invalid 'kid'/, 'reject non-string kid in ' . ($args->{serialization} || 'compact') . ' header');
  }
}

for my $kid ('0', 'unknown') {
  my $token = decode_json(encode_jwt(%flat, extra_headers => {kid => $kid}));
  $token->{header} = {kid => ''};
  eval { decode_jwt(token => encode_json($token), kid_keys => $jwks) };
  like($@, qr/JWE: duplicate header parameter 'kid'/, "reject duplicate kid '$kid' before key lookup");
}

for my $case (
  ['missing kid', encode_jwt(%flat)],
  ['unknown shared kid', encode_jwt(%flat, shared_unprotected_headers => {kid => 'unknown'})],
  ['unknown protected kid', encode_jwt(%flat, extra_headers => {kid => 'unknown'})],
) {
  eval { decode_jwt(token => $case->[1], kid_keys => $jwks) };
  like($@, qr/JWE: kid_keys lookup failed/, "flattened JWE rejects $case->[0]");
}

my $no_kid = encode_jwt(alg => 'HS256', key => $key, payload => 'test');
eval { decode_jwt(token => $no_kid, kid_keys => $jwks) };
like($@, qr/kid_keys lookup failed/, 'missing kid remains distinct from an empty kid');

my $hs = $key x 2;
my $raw_jws = {
  protected => 'eyJhbGciOiJIUzI1NiIsImI2NCI6ZmFsc2UsImNyaXQiOlsiYjY0Il19',
  payload => 'signed text', signature => 'mhEkDxXbZ5hcinX--JtLYi_zrkNjqs6RBBgploh9T8Y',
};
# jose 6.3.1 signed the literal bytes with b64=false. Neither payload may
# be passed through a base64url decoder, even when it uses that alphabet.
my $raw_compact = "$raw_jws->{protected}.signed-text.QeIdrIyu883HhWEoQgXdkLK5fgn8dwR8qLUguy1RDrs";
for my $case (['flattened', encode_json($raw_jws)], ['compact', $raw_compact]) {
  my ($ser, $token) = @$case;
  for my $ignore (0, 1) {
    eval { decode_jwt(token => $token, key => $hs, decode_payload => 0, ignore_signature => $ignore) };
    like($@, qr/JWS: .*b64/, "$ser rejects unencoded payload, ignore_signature=$ignore");
  }
  check_payload("$ser jose 6.3.1 unencoded bytes", $ser eq 'compact' ? 'signed-text' : 'signed text',
                token => $token, key => $hs, unencoded_payload => 1);
  my %opts = (alg => 'HS256', key => $hs, payload => 'signed text', serialization => $ser);
  eval { encode_jwt(%opts, extra_headers => {b64 => JSON::false, crit => ['b64']}) };
  like($@, qr/JWS: .*b64/, "$ser cannot sign with b64=false");
  my $encoded = encode_jwt(%opts, extra_headers => {b64 => JSON::true, crit => ['b64']});
  check_payload("$ser explicit b64=true", 'signed text', token => $encoded, key => $hs);
}

for my $case (
  [{b64 => JSON::false}, qr/b64/],
  [{b64 => 'false'}, qr/b64/],
  [{b64 => 1}, qr/b64/],
  [{crit => 'b64'}, qr/crit/],
  [{crit => []}, qr/crit/],
  [{crit => ['b64']}, qr/crit/],
  [{crit => ['b64', 'b64'], b64 => JSON::true}, qr/crit/],
  [{crit => ['other'], other => 1}, qr/crit/],
  [{crit => ['b64', 'other'], b64 => JSON::true, other => 1}, qr/crit/],
) {
  my ($header, $error) = @$case;
  eval { encode_jwt(alg => 'HS256', key => $hs, payload => 'test', extra_headers => $header) };
  like($@, $error, 'reject JWS header on encode ' . encode_json($header));
  my $protected = encode_b64u(encode_json({alg => 'HS256', %$header}));
  eval { decode_jwt(token => "$protected.dGVzdA.", ignore_signature => 1) };
  like($@, $error, 'reject JWS header on decode ' . encode_json($header));
}

# Flattened tokens from JavaScript jose 6.3.1. The JWS signing input starts
# with a dot when the protected header is absent.
my $jws = {
  header => {alg => 'HS256'}, payload => 'dGVzdA',
  signature => 'y64aOv4Y8poKCy_SA9LTrkSNh-5Qe-K7povufp1Wzoo',
};
check_payload('JWS without protected', 'test', token => encode_json($jws), key => $hs, accepted_alg => 'HS256');
my $general_jws = { payload => $jws->{payload}, signatures => [
  { header => $jws->{header}, signature => $jws->{signature} }
] };
check_payload('General JWS without protected', 'test', token => encode_json($general_jws),
              key => $hs, verify_signatures => 'all', accepted_alg => 'HS256');
my %detached = %$jws;
delete $detached{payload};
check_payload('detached JWS without protected', 'test', token => encode_json(\%detached),
              key => $hs, accepted_alg => 'HS256', detached_payload => 'test');
for my $header ({b64 => JSON::false}, {crit => ['b64']}) {
  my ($name) = keys %$header;
  my $token = encode_json({%$jws, header => {alg => 'HS256', %$header}});
  eval { decode_jwt(token => $token, key => $hs) };
  like($@, qr/JWS: .*'$name' must be protected/, "reject unprotected $name on decode");
  eval { encode_jwt(alg => 'HS256', key => $hs, payload => 'test', serialization => 'flattened',
                    unprotected_headers => $header) };
  like($@, qr/JWS: .*'$name' must be protected/, "reject unprotected $name on encode");
}
my $empty_jws = { %$jws, payload => '', signature => '-nTxRXrHfi0ThFhqBwriZjTVtV4rt_7KcBctlyco3do' };
check_payload('JWS without protected and with empty payload', '', token => encode_json($empty_jws), key => $hs);

my $split_jws = { %$jws, protected => 'eyJraWQiOiIwIn0', signature => 'oHScIPCCgRdScxUI567CWC4S6cUL1PA1mnLb7TuAHWE' };
my $hs_keys = {keys => [{kty => 'oct', kid => '0', k => encode_b64u($hs)}]};
my ($hdr, $data) = eval { decode_jwt(token => encode_json($split_jws), kid_keys => $hs_keys, decode_header => 1) };
is($data, 'test', 'JWS with protected kid and unprotected alg') or diag $@;
is_deeply($hdr, {kid => '0', alg => 'HS256'}, 'JWS returns both headers');
my $duplicate = { %$split_jws, header => {alg => 'HS256', kid => '0'} };
eval { decode_jwt(token => encode_json($duplicate), ignore_signature => 1) };
like($@, qr/JWS: duplicate header parameter 'kid'/, 'ignore_signature still rejects overlapping JWS headers');

# Without a protected header, the JWE authentication input is empty or
# starts with a dot followed by the encoded external AAD.
my $jwe = {
  header => {alg => 'dir', enc => 'A128GCM'},
  ciphertext => 'oVd-kQ', iv => '79hVk5pyIW97uCAV', tag => '1Il-A43sGPrz7i4jz6SJqQ',
};
my $shared_jwe = {
  unprotected => {alg => 'dir', enc => 'A128GCM'}, aad => 'YWFk',
  ciphertext => 'KLLlnw', iv => 'K84T4qsfvKR1BC1X', tag => 'v0a1qPTUnroJI1gktYnvZw',
};
my $split_jwe = {
  header => {alg => 'A128KW', kid => '0'}, unprotected => {enc => 'A128CBC-HS256'}, aad => 'YWFk',
  encrypted_key => 'yNLhPp2VGSYI0TemwGILtZzQunkfUuwuyeBEqDd_cVRe-1wyANs7UA',
  ciphertext => 'B9qayD9cOS5kqj_qfoBjSw', iv => 'OByPCnCPyZgoLCkSaFhEgg', tag => 'LMlAQe1oORE6VSvZ2OlCRQ',
};
check_payload('JWE with only header', 'test', token => encode_json($jwe), key => $key);
eval { decode_jwt(token => encode_json({%$jwe, unprotected => {alg => 'dir'}}), key => $key) };
like($@, qr/JWE: duplicate header parameter 'alg'/, 'reject overlapping JWE headers without protected');
check_payload('JWE with only unprotected and AAD', 'test', token => encode_json($shared_jwe), key => $key);
check_payload('General JWE without protected and with an empty recipient', 'test',
              token => encode_json({%$shared_jwe, recipients => [{}]}), key => $key, serialization => 'general');
my $general_jwe = { %$split_jwe };
$general_jwe->{recipients} = [{header => delete $general_jwe->{header}, encrypted_key => delete $general_jwe->{encrypted_key}}];
check_payload('General JWE with split headers and AAD', 'test', token => encode_json($general_jwe),
              serialization => 'general', kid_keys => $jwks, accepted_alg => 'A128KW', accepted_enc => 'A128CBC-HS256');
check_payload('JWE with split headers and AAD', 'test', token => encode_json($split_jwe), kid_keys => $jwks,
              accepted_alg => 'A128KW', accepted_enc => 'A128CBC-HS256');

eval { decode_jwt(token => encode_json($jws), key => $hs, accepted_alg => 'HS512') };
like($@, qr/not accepted_alg/, 'enforce accepted_alg on unprotected JWS alg');
eval { decode_jwt(token => encode_json({%$split_jws, signature => $jws->{signature}}), key => $hs) };
like($@, qr/JWS: invalid signature/, 'JWS still authenticates protected bytes when alg is unprotected');
eval { decode_jwt(token => encode_json({%$shared_jwe, aad => 'eA'}), key => $key) };
like($@, qr/JWE: tag mismatch/, 'JWE without protected still authenticates AAD');
eval { decode_jwt(token => encode_json({%$jws, header => {alg => 'none'}, signature => ''})) };
like($@, qr/alg 'none' not allowed/, 'unprotected alg none still requires allow_none');

for my $case (['JWS', $jws, $hs], ['JWE', $jwe, $key]) {
  my ($what, $token, $k) = @$case;
  for my $bad (undef, '', '0', [], encode_b64u('[]')) {
    eval { decode_jwt(token => encode_json({%$token, protected => $bad}), key => $k) };
    like($@, qr/$what: invalid header part/, "$what rejects protected " . encode_json([$bad]));
  }
  my %missing = %$token;
  delete $missing{header};
  eval { decode_jwt(token => encode_json(\%missing), key => $k) };
  like($@, qr/$what: missing header/, "$what requires at least one header");
  eval { decode_jwt(token => encode_json({%$token, header => {}}), key => $k) };
  like($@, qr/$what: missing header 'alg'/, "$what requires alg");
}

eval { decode_jwt(token => encode_json({%$jwe, header => {alg => 'dir'}}), key => $key) };
like($@, qr/JWE: missing header 'enc'/, 'JWE requires enc');
eval { decode_jwt(token => encode_json({%$jws, header => []}), key => $hs) };
like($@, qr/JWS: invalid 'header'/, 'JWS rejects a non-object header');
eval { decode_jwt(token => encode_json({%$jws, signature => undef}), key => $hs) };
like($@, qr/JWS: invalid 'signature'/, 'JWS rejects a null signature');
my $embedded = { %$jws, header => {alg => 'HS256', jwk => $hs_keys->{keys}[0]} };
eval { decode_jwt(token => encode_json($embedded), key_from_jwk_header => 1) };
like($@, qr/JWS: jwk header does not contain a key/, 'JWS ignores unprotected embedded keys');

# jose 6.3.1 with an embedded Ed25519 public JWK. The EdDSA fixture
# also includes alg, use and key_ops on the key.
for my $case (
  ['Ed25519', 'eyJhbGciOiJFZDI1NTE5IiwiandrIjp7ImNydiI6IkVkMjU1MTkiLCJ4IjoiMW01eUNVQ2xYY2c5a2FocTk1VkE1UThxUDhadGhlSms3czc1cnFuOGN1byIsImt0eSI6Ik9LUCJ9fQ.dGVzdA._gq7HQlQXmEf7ZO4tCdLWruP9QthcDEMXQMD5WIeK2EkLQIpuhbWTRcjCaHUzo0enTPDGiabZkajuLat7gB3DQ'],
  ['EdDSA', 'eyJhbGciOiJFZERTQSIsImp3ayI6eyJjcnYiOiJFZDI1NTE5IiwieCI6IjFtNXlDVUNsWGNnOWthaHE5NVZBNVE4cVA4WnRoZUprN3M3NXJxbjhjdW8iLCJrdHkiOiJPS1AiLCJhbGciOiJFZERTQSIsInVzZSI6InNpZyIsImtleV9vcHMiOlsidmVyaWZ5Il19fQ.dGVzdA.t2USRvB6-M9GwvXDtjf-K33Q9DEC4eXz7jF2dI7Y4m_etK4EStrwxCseeD3fSeh4riqgtcVRNzunTukliM7nBw'],
) {
  my ($alg, $compact) = @$case;
  my %token;
  @token{qw(protected payload signature)} = split /\./, $compact;
  my %opts = (accepted_alg => $alg, key_from_jwk_header => 1);
  check_payload("$alg compact embedded public JWK", 'test', token => $compact, %opts);
  check_payload("$alg flattened embedded public JWK", 'test', token => encode_json(\%token), %opts);
}

eval { decode_jwt(token => encode_json({%$jwe, unprotected => {zip => 'DEF'}}), key => $key) };
like($@, qr/JWE: 'zip' must be protected/, 'JWE rejects unprotected compression');

# Authenticated JWE produced before the critical header check was added.
my $critical = 'eyJjcml0IjpbImV4YW1wbGUiXSwiYWxnIjoiZGlyIiwiZXhhbXBsZSI6MSwiZW5jIjoiQTEyOEdDTSJ9..nNlS3yeotIg5thtI.ZV0i0w.rLuvay01hucHr79pErgydw';
my %parts;
@parts{qw(protected iv ciphertext tag)} = (split /\./, $critical)[0, 2, 3, 4];
for my $ser (qw(compact flattened)) {
  my $token = $ser eq 'compact' ? $critical : encode_json(\%parts);
  eval { decode_jwt(token => $token, key => $key) };
  like($@, qr/JWE: .*'crit'/, "$ser rejects unsupported critical JWE extension");
  for my $crit (['example'], ['b64'], [], 'example', undef) {
    eval { encode_jwt(%dir, serialization => $ser, payload => 'test',
                      extra_headers => {crit => $crit, example => 1}) };
    like($@, qr/JWE: .*'crit'/, "$ser rejects JWE crit on encode " . encode_json([$crit]));
  }
  my $ok = encode_jwt(%dir, serialization => $ser, payload => 'test', zip => 'deflate',
                      extra_headers => {example => 1});
  check_payload("$ser protected zip and noncritical extension", 'test', token => $ok, key => $key);
}

for my $where (qw(header unprotected)) {
  my $arg = $where eq 'header' ? 'unprotected_headers' : 'shared_unprotected_headers';
  for my $case ([zip => 'DEF'], [crit => ['example']]) {
    my ($name, $value) = @$case;
    my $bad = {$name => $value};
    eval { encode_jwt(%flat, $arg => $bad) };
    like($@, qr/JWE: '$name' must be protected/, "reject $name in JWE $where on encode");
    my $token = decode_json(encode_jwt(%flat));
    $token->{$where} = $bad;
    eval { decode_jwt(token => encode_json($token), key => $key) };
    like($@, qr/JWE: '$name' must be protected/, "reject $name in JWE $where on decode");
  }
}

done_testing;
