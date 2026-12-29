use strict;
use warnings;
use Test::More;

use Crypt::JWT qw(encode_jwt decode_jwt);
use Crypt::PK::Ed25519;
use Crypt::PK::Ed448;
use Crypt::Misc qw(encode_b64u decode_b64u);
use JSON qw(decode_json);

# RFC 9864: Ed25519 + Ed448 (fully-specified), EdDSA (deprecated, curve given by the key)

my $payload = 'Example of Ed25519 signing';

sub header_alg { decode_json(decode_b64u((split /\./, $_[0])[0]))->{alg} }

# error message of a failed decode_jwt
sub failure {
  my @rv = eval { decode_jwt(@_, decode_payload=>0) };
  my $err = $@;
  return 'NO EXCEPTION' if !$err;
  $err =~ s/ at \S+ line \d+\.?\s*\z//;
  return $err;
}

sub relabel {
  my ($token, $alg) = @_;
  my @parts = split /\./, $token;
  $parts[0] = encode_b64u(qq({"alg":"$alg"}));
  return join '.', @parts;
}

sub test_curve {
  my ($crv, $priv, $pub, $siglen) = @_; # Crypt::PK::Ed25519 or Crypt::PK::Ed448 objects
  my %keys = (
    'object' => [$priv, $pub],
    'JWK'    => [$priv->export_key_jwk('private', 1), $pub->export_key_jwk('public', 1)],
    'PEM'    => [\$priv->export_key_pem('private'), \$pub->export_key_pem('public')],
  );
  my $jwk_pub = $keys{JWK}[1];

  for my $alg ('EdDSA', $crv) {
    for my $form (sort keys %keys) {
      my ($sk, $pk) = @{$keys{$form}};
      my $token = encode_jwt(key=>$sk, alg=>$alg, payload=>$payload);
      is(header_alg($token), $alg, "$crv/$alg/$form: header alg");
      is(length(decode_b64u((split /\./, $token)[2])), $siglen, "$crv/$alg/$form: signature length");
      is(decode_jwt(key=>$pk, token=>$token, decode_payload=>0), $payload, "$crv/$alg/$form: decode");
    }
    my $token = encode_jwt(key=>$priv, alg=>$alg, payload=>$payload);
    my $other = $alg eq 'EdDSA' ? $crv : 'EdDSA';

    # accepted_alg is literal
    is(decode_jwt(key=>$pub, token=>$token, decode_payload=>0, accepted_alg=>$alg), $payload, "$crv/$alg: accepted_alg");
    is(decode_jwt(key=>$pub, token=>$token, decode_payload=>0, accepted_alg=>['EdDSA', $crv]), $payload, "$crv/$alg: accepted_alg list");
    like(failure(key=>$pub, token=>$token, accepted_alg=>$other), qr/not accepted_alg/, "$crv/$alg: accepted_alg=>'$other'");

    # alg is covered by the signature
    is(failure(key=>$pub, token=>relabel($token, $other)), 'JWS: invalid signature', "$crv/$alg: re-labelled as $other");

    # JWK 'alg' member
    for my $jwk_alg ('EdDSA', $crv) {
      is(decode_jwt(key=>{%$jwk_pub, alg=>$jwk_alg}, token=>$token, decode_payload=>0), $payload, "$crv/$alg: JWK alg=>'$jwk_alg'");
    }
    like(failure(key=>{%$jwk_pub, alg=>'ES256'}, token=>$token), qr/does not match token alg/, "$crv/$alg: JWK alg=>'ES256'");
    my $wrong = $crv eq 'Ed448' ? 'Ed25519' : 'Ed448';
    like(failure(key=>{%$jwk_pub, alg=>$wrong}, token=>$token), qr/alg\/crv mismatch/, "$crv/$alg: JWK alg=>'$wrong'");

    # kid_keys
    my $kid_token = encode_jwt(key=>$priv, alg=>$alg, payload=>$payload, extra_headers=>{kid=>'key1'});
    is(decode_jwt(kid_keys=>{keys=>[{%$jwk_pub, kid=>'key1'}]}, token=>$kid_token, decode_payload=>0), $payload, "$crv/$alg: kid_keys");

    for my $ser (qw(compact flattened)) {
      my $embedded = encode_jwt(key => $priv, alg => $alg, payload => $payload, serialization => $ser,
                                extra_headers => {jwk => $jwk_pub});
      is(decode_jwt(token => $embedded, key_from_jwk_header => 1, accepted_alg => $alg), $payload,
         "$crv/$alg: $ser embedded public key");
    }
  }
}

my $ed25519 = Crypt::PK::Ed25519->new({ kty=>'OKP', crv=>'Ed25519', # RFC 8037 A.1
  d=>'nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A', x=>'11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo' });
my $ed25519_pub = Crypt::PK::Ed25519->new(\$ed25519->export_key_pem('public'));
test_curve('Ed25519', $ed25519, $ed25519_pub, 64);

# Embedded keys are opt-in and must come from the protected header.
sub test_embedded_key {
  my ($priv, $other_curve) = @_;
  my $pub = $priv->export_key_jwk('public', 1);
  my $mismatch = $other_curve->export_key_jwk('public', 1);
  my $crv = $pub->{crv};
  my %sign = (alg => 'EdDSA', key => $priv, payload => $payload);
  my %verify = (key_from_jwk_header => 1);
  my $token = encode_jwt(%sign, extra_headers => {jwk => $pub});
  is(failure(token => $token), 'JWS: missing key', "embedded $crv key ignored by default");
  like(failure(%verify, token => $token, accepted_alg => $crv), qr/not accepted_alg/, "$crv: honor accepted_alg");
  like(failure(%verify, token => $token, kid_keys => {keys => []}), qr/kid_keys lookup failed/, "$crv: no fallback after kid_keys");
  my $other = ref($priv)->new->generate_key->export_key_jwk('public', 1);
  is(failure(%verify, token => $token, key => $other), 'JWS: invalid signature', "$crv: explicit key takes priority");
  my $flat = encode_jwt(%sign, serialization => 'flattened', unprotected_headers => {jwk => $pub});
  like(failure(%verify, token => $flat), qr/jwk header does not contain a key/, "ignore unprotected $crv key");
  my $hmac = encode_jwt(alg => 'HS256', key => 'k' x 32, payload => $payload, extra_headers => {jwk => $pub});
  like(failure(%verify, token => $hmac), qr/unsupported jwk header/, "reject $crv key for HMAC");
  my $mixed = encode_jwt(%sign, alg => $crv, extra_headers => {jwk => $mismatch});
  like(failure(%verify, token => $mixed), qr/jwk header/, "reject mismatched embedded curve for $crv");

  for my $case (
    ['private key', $priv->export_key_jwk('private', 1), qr/must be a public key/],
    ['null d',      {%$pub, d => undef},          qr/must be a public key/],
    ['X25519',      {%$pub, crv => 'X25519'},     qr/jwk header/],
    ['X448',        {%$pub, crv => 'X448'},       qr/jwk header/],
    ['missing x',   {kty => 'OKP', crv => $crv},  qr/jwk header/],
    ['short x',     {%$pub, x => 'AA'},           qr/jwk header/],
    ['wrong size',  {%$pub, x => $mismatch->{x}}, qr/jwk header/],
    ['padded x',    {%$pub, x => $pub->{x}.'='},  qr/jwk header/],
    ['wrong alg',   {%$pub, alg => 'ES256'},      qr/does not match token alg/],
    ['wrong use',   {%$pub, use => 'enc'},        qr/does not allow sig/],
    ['wrong ops',   {%$pub, key_ops => ['sign']}, qr/does not include/],
    ['wrong key',   $other,                       qr/invalid signature/],
  ) {
    my ($label, $jwk, $error) = @$case;
    my $bad = encode_jwt(%sign, extra_headers => {jwk => $jwk});
    like(failure(%verify, token => $bad), $error, "reject embedded $crv JWK with $label");
  }
}

# Ed25519 is deterministic - same signing as EdDSA, only the header differs
{
  my $token = encode_jwt(key=>$ed25519, alg=>'Ed25519', payload=>$payload);
  my ($h, $p, $s) = split /\./, $token;
  is($h, encode_b64u('{"alg":"Ed25519"}'), "Ed25519: header");
  is($s, encode_b64u($ed25519->sign_message("$h.$p")), "Ed25519: signature");
}

# Ed448 alg needs Ed448 key
ok(!eval { encode_jwt(key=>$ed25519, alg=>'Ed448', payload=>$payload) }, "Ed448: encode with Ed25519 key");
ok(!eval { encode_jwt(key=>$ed25519->export_key_jwk('private', 1), alg=>'Ed448', payload=>$payload) }, "Ed448: encode with Ed25519 JWK");

{
  my $ed448 = Crypt::PK::Ed448->new->generate_key;
  my $ed448_pub = Crypt::PK::Ed448->new(\$ed448->export_key_pem('public'));
  test_curve('Ed448', $ed448, $ed448_pub, 114);

  test_embedded_key($ed25519, $ed448_pub);
  test_embedded_key($ed448, $ed25519_pub);

  # fully-specified alg vs. key of the other curve
  ok(!eval { encode_jwt(key=>$ed448, alg=>'Ed25519', payload=>$payload) }, "Ed25519: encode with Ed448 key");
  my $t448 = encode_jwt(key=>$ed448, alg=>'Ed448', payload=>$payload);
  isnt(failure(key=>$ed25519_pub, token=>$t448), 'NO EXCEPTION', "Ed448: decode with Ed25519 key");
  isnt(failure(key=>$ed448_pub, token=>relabel($t448, 'Ed25519')), 'NO EXCEPTION', "Ed448: token re-labelled as Ed25519");
  my $t25519 = encode_jwt(key=>$ed25519, alg=>'Ed25519', payload=>$payload);
  isnt(failure(key=>$ed448_pub, token=>$t25519), 'NO EXCEPTION', "Ed25519: decode with Ed448 key");
  isnt(failure(key=>$ed448_pub->export_key_jwk('public', 1), token=>$t25519), 'NO EXCEPTION', "Ed25519: decode with Ed448 JWK");
}

done_testing;
