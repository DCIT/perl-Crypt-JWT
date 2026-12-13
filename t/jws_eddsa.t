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
  }
}

my $ed25519 = Crypt::PK::Ed25519->new({ kty=>'OKP', crv=>'Ed25519', # RFC 8037 A.1
  d=>'nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A', x=>'11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo' });
my $ed25519_pub = Crypt::PK::Ed25519->new(\$ed25519->export_key_pem('public'));
test_curve('Ed25519', $ed25519, $ed25519_pub, 64);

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
