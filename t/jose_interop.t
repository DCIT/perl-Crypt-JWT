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
for my $jwk (@{$jwks->{keys}}) {
  my $kid = $jwk->{kid};
  for my $opts ({alg => 'HS256'}, {alg => 'dir', enc => 'A128GCM'}) {
    my $token = encode_jwt(%$opts, key => $jwk, payload => 'test', extra_headers => {kid => $kid});
    check_payload("$opts->{alg} JWKS lookup for kid '$kid'", 'test', token => $token, kid_keys => $jwks);
  }
}
my $no_kid = encode_jwt(alg => 'HS256', key => $key, payload => 'test');
eval { decode_jwt(token => $no_kid, kid_keys => $jwks) };
like($@, qr/kid_keys lookup failed/, 'missing kid remains distinct from an empty kid');

done_testing;
