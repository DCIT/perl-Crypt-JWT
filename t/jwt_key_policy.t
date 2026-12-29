use strict;
use warnings;
use Test::More;
use Crypt::JWT qw(encode_jwt decode_jwt);
use Crypt::Misc qw(encode_b64u);
use Crypt::PK::ECC;
use Crypt::PK::Ed25519;
use Crypt::PK::Ed448;
use Crypt::PK::RSA;
use Crypt::PK::X25519;
use JSON qw(encode_json);

sub rejects {
  my ($call, $error, $label) = @_;
  eval { $call->() };
  like($@, $error, $label);
}

my %strict = (strict_key_policy => 1);
my $raw = 'k' x 64;
my $jwk = { kty => 'oct', k => encode_b64u($raw), kid => 'a', alg => 'HS256', use => 'sig' };
my %sign = (alg => 'HS256', payload => 'test', extra_headers => {kid => 'a'});
my $signed = encode_jwt(%strict, %sign, key => {%$jwk, key_ops => ['sign']});
is(decode_jwt(%strict, token => $signed, key => {%$jwk, key_ops => ['verify']}), 'test', 'strict HS256');

my $other = {%$jwk, alg => 'HS384'};
my $legacy = encode_jwt(%sign, key => $other);
is(decode_jwt(token => $legacy, key => $other), 'test', 'legacy JWS family matching');
is(decode_jwt(%strict, token => $signed, key => $raw), 'test', 'raw key without metadata');
rejects(sub { decode_jwt(%strict, token => $signed, kid_keys => {keys => [$other]}) },
        qr/JWK 'alg'/, 'exact JWK algorithm for key sets');
for my $case (
  [alg => 'HS384'], [alg => undef], [use => 'enc'], [use => undef],
  [key_ops => 'verify'], [key_ops => undef], [key_ops => []],
  [key_ops => ['sign', 'verify', 'verify']], [key_ops => ['sign', 'verify', undef]],
  [key_ops => ['sign', 'verify', 'encrypt']],
) {
  my ($field, $value) = @$case;
  my $key = {%$jwk, $field => $value};
  my $label = encode_json($case);
  rejects(sub { encode_jwt(%strict, %sign, key => $key) }, qr/JWK '$field'/, "sign rejects $label");
  rejects(sub { decode_jwt(%strict, token => $signed, key => $key) }, qr/JWK '$field'/, "verify rejects $label");
}
rejects(sub { encode_jwt(%strict, %sign, key => {%$jwk, key_ops => ['verify']}) },
        qr/key_ops/, 'verify cannot sign');
rejects(sub { decode_jwt(%strict, token => $signed, key => {%$jwk, key_ops => ['sign']}) },
        qr/key_ops/, 'sign cannot verify');

for my $curve (qw(Ed25519 Ed448)) {
  my $pk = "Crypt::PK::$curve"->new->generate_key;
  my $pub = $pk->export_key_jwk('public', 1);
  my $priv = $pk->export_key_jwk('private', 1);
  my $token = encode_jwt(%strict, %sign, alg => $curve, key => {%$priv, alg => $curve});
  is(decode_jwt(%strict, token => $token, key => {%$pub, alg => $curve}), 'test', "strict $curve");
  is(decode_jwt(token => $token, key => {%$pub, alg => 'EdDSA'}), 'test', "$curve legacy EdDSA alias");
  rejects(sub { decode_jwt(%strict, token => $token, key => {%$pub, alg => 'EdDSA'}) },
          qr/JWK 'alg'/, "strict $curve requires exact JWK alg");
  my $eddsa = encode_jwt(%strict, %sign, alg => 'EdDSA', key => {%$priv, alg => 'EdDSA'});
  is(decode_jwt(%strict, token => $eddsa, key => $pub), 'test', "strict EdDSA with $curve");
}

for my $case ([ES256 => 'P-256'], [ES256K => 'secp256k1'], [ES384 => 'P-384'], [ES512 => 'P-521']) {
  my ($alg, $crv) = @$case;
  my $key = Crypt::PK::ECC->new->generate_key($crv);
  my $pub = $key->export_key_jwk('public', 1);
  $pub->{crv} = 'P-256K' if $alg eq 'ES256K';
  my $token = encode_jwt(%strict, %sign, alg => $alg, key => $key);
  is(decode_jwt(%strict, token => $token, key => $pub), 'test', "$alg accepts $crv");
  my $wrong = $alg eq 'ES256' ? 'ES256K' : 'ES256';
  rejects(sub { encode_jwt(%strict, %sign, alg => $wrong, key => $key) }, qr/curve/, "$wrong rejects $crv object");
  my $pem = $key->export_key_pem('public');
  my $bad = encode_jwt(%sign, alg => $wrong, key => $key);
  rejects(sub { decode_jwt(%strict, token => $bad, key => \$pem) }, qr/curve/, "$wrong rejects $crv PEM");
  rejects(sub { decode_jwt(%strict, token => $bad, key => $pub) }, qr/curve/, "$wrong rejects $crv without alg");
}

my $rsa = Crypt::PK::RSA->new->generate_key(256, 65537);
my $pub = $rsa->export_key_jwk('public', 1);
my $priv = $rsa->export_key_jwk('private', 1);
my $public = {%$pub, alg => 'RS384'};
my $sig = encode_jwt(%sign, alg => 'RS256', key => $rsa, extra_headers => {jwk => $public});
rejects(sub { decode_jwt(%strict, token => $sig, key_from_jwk_header => 1) },
        qr/JWK 'alg'/, 'strict embedded key lookup');
my $json = encode_json($public);
rejects(sub { decode_jwt(%strict, token => $sig, key => \$json) }, qr/JWK 'alg'/, 'JWK JSON by reference');
rejects(sub { encode_jwt(%strict, %sign, alg => 'RS256', key => {%$priv, use => 'enc'}, keypass => 'test') },
        qr/JWK 'use'/, 'keypass preserves metadata checks');

my $x = Crypt::PK::X25519->new->generate_key;
my $oct = { kty => 'oct', k => encode_b64u('k' x 32) };
my %enc = (enc => 'A256GCM', payload => 'test');
for my $case (
  ['dir', $oct, $oct, 'encrypt', 'decrypt'],
  ['A256KW', $oct, $oct, 'wrapKey', 'unwrapKey'],
  ['A256GCMKW', $oct, $oct, 'wrapKey', 'unwrapKey'],
  ['PBES2-HS256+A128KW', $oct, $oct, 'wrapKey', 'unwrapKey'],
  ['RSA-OAEP-256', $pub, $priv, 'wrapKey', 'unwrapKey'],
  ['ECDH-ES', $x->export_key_jwk('public', 1), $x->export_key_jwk('private', 1), 'deriveKey', 'deriveBits'],
  ['ECDH-ES+A256KW', $x->export_key_jwk('public', 1), $x->export_key_jwk('private', 1), 'deriveBits', 'deriveKey'],
) {
  my ($alg, $ek, $dk, $write, $read) = @$case;
  my %meta = (use => 'enc', alg => $alg eq 'dir' ? $enc{enc} : $alg);
  my $token = encode_jwt(%strict, %enc, alg => $alg, key => {%$ek, %meta, key_ops => [$write]});
  is(decode_jwt(%strict, token => $token, key => {%$dk, %meta, key_ops => [$read]}), 'test', "strict $alg");
  my $bad_ops = $alg eq 'dir' ? ['wrapKey', 'unwrapKey'] : ['encrypt', 'decrypt'];
  for my $bad ({alg => 'A128GCM'}, {use => 'sig'}, {key_ops => $bad_ops}) {
    my ($field) = keys %$bad;
    rejects(sub { encode_jwt(%strict, %enc, alg => $alg, key => {%$ek, %$bad}) },
            qr/JWK '$field'/, "$alg encrypt rejects wrong $field");
    rejects(sub { decode_jwt(%strict, token => $token, key => {%$dk, %$bad}) },
            qr/JWK '$field'/, "$alg decrypt rejects wrong $field");
  }
}
for my $alg (qw(A128KW A192KW A256KW A128GCMKW A192GCMKW A256GCMKW)) {
  my $key = $alg =~ /256/ ? 'k' x 16 : 'k' x 32;
  rejects(sub { encode_jwt(%strict, %enc, alg => $alg, key => $key) }, qr/key length/, "$alg checks KEK on encode");
  my $token = encode_jwt(%enc, alg => $alg, key => $key);
  rejects(sub { decode_jwt(%strict, token => $token, key => $key) }, qr/key length/, "$alg checks KEK on decode");
}

for my $ser (qw(flattened general)) {
  my %args = (serialization => $ser);
  my %payload = (payload => 'test');
  my %wrong = (alg => 'HS256', key => $other);
  my %bad = $ser eq 'general' ? (signatures => [{alg => 'HS256', key => $raw}, \%wrong]) : %wrong;
  rejects(sub { encode_jwt(%strict, %args, %payload, %bad) }, qr/JWK 'alg'/, "$ser checks each signer");
  my $token = encode_jwt(%args, %payload, %bad);
  rejects(sub { decode_jwt(%strict, %args, token => $token, key => $other) },
          qr/JWK 'alg'|no matching/, "$ser checks verification keys");
  my $wrong = {%$oct, key_ops => ['decrypt']};
  my %wrap = (alg => 'A256KW', key => $wrong);
  my %jwe = $ser eq 'general' ? (recipients => [{alg => 'A256KW', key => $oct}, \%wrap]) : %wrap;
  rejects(sub { encode_jwt(%strict, %args, %enc, %jwe) }, qr/key_ops/, "$ser checks each recipient");
  my $jwe = encode_jwt(%args, %enc, %jwe);
  rejects(sub { decode_jwt(%strict, %args, token => $jwe, key => $wrong) },
          qr/key_ops|no matching/, "$ser checks unwrapping keys");
}

{
  my %general = (%strict, serialization => 'general');
  my $jws = encode_jwt(%general, payload => 'test', signatures => [
    map { {alg => $_, key => $raw} } qw(HS384 HS256)
  ]);
  my ($header) = decode_jwt(%general, token => $jws, key => $jwk, decode_header => 1);
  is($header->{alg}, 'HS256', 'any skips an incompatible JWK algorithm');
  rejects(sub { decode_jwt(%general, token => $jws, key => $jwk, verify_signatures => 'all') },
          qr/signature verification failed/, 'all rejects an incompatible JWK algorithm');
  my $jwe = encode_jwt(%general, %enc, recipients => [
    map { {alg => $_, key => $oct} } qw(A256KW A256GCMKW)
  ]);
  ($header) = decode_jwt(%general, token => $jwe, key => {%$oct, alg => 'A256GCMKW'}, decode_header => 1);
  is($header->{alg}, 'A256GCMKW', 'recipient search skips an incompatible JWK algorithm');
}

done_testing;
