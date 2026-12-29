use strict;
use warnings;

# RFC 7518 section 4.6.1.1: the "epk" header value is a JWK, "represented as
# a JSON object", with public key parameters only.

use Test::More;

use Crypt::JWT qw(encode_jwt decode_jwt);
use Crypt::PK::ECC;
use Crypt::PK::X25519;
use Crypt::PK::X448;
use Crypt::Misc qw(decode_b64u);
use JSON qw(decode_json);

my @algs = qw(ECDH-ES ECDH-ES+A128KW ECDH-ES+A192KW ECDH-ES+A256KW);
my %keys = (
  'P-256'     => Crypt::PK::ECC->new->generate_key('secp256r1'),
  'P-521'     => Crypt::PK::ECC->new->generate_key('secp521r1'),
  'secp256k1' => Crypt::PK::ECC->new->generate_key('secp256k1'),
  'X25519'    => Crypt::PK::X25519->new->generate_key,
  'X448'      => Crypt::PK::X448->new->generate_key,
);

for my $crv (sort keys %keys) {
  my $public = decode_json($keys{$crv}->export_key_jwk('public'));
  for my $alg (@algs) {
    my $token  = encode_jwt(payload => 'test', alg => $alg, enc => 'A128GCM', key => $public);
    my $header = decode_json(decode_b64u((split /\./, $token)[0]));
    is(ref $header->{epk}, 'HASH', "$crv $alg: epk is a JSON object");
    is(eval { $header->{epk}{crv} }, $crv, "$crv $alg: epk crv");
    is($header->{epk}{kty}, $public->{kty}, "$crv $alg: epk key type");
    is_deeply([grep { $_ eq 'd' } eval { keys %{$header->{epk}} }], [], "$crv $alg: epk has no private part");
    is(decode_jwt(token => $token, key => $keys{$crv}), 'test', "$crv $alg: round trip");
  }
}

{
  my $private = $keys{X448};
  my $public = Crypt::PK::X448->new(\$private->export_key_pem('public'));
  my $pem = $private->export_key_pem('private');
  for my $alg (@algs) {
    my $token = encode_jwt(payload => 'test', alg => $alg, enc => 'A256CBC-HS512', key => $public,
                           serialization => 'flattened', extra_headers => {apu => 'QWxpY2U', apv => 'Qm9i'});
    my ($header, $payload) = decode_jwt(token => $token, key => \$pem, decode_header => 1);
    is(length(decode_b64u($header->{epk}{x})), 56, "X448 $alg: 56-byte public key");
    is($payload, 'test', "X448 $alg: flattened round trip with apu and apv");
  }
}

# tokens made by Crypt::JWT <= 0.039, with epk as a string, still decode
my $legacy_key = Crypt::PK::ECC->new(\'{"crv":"P-256","d":"lenbK0kVyFHgyPY5AM4XFKRfZWer3QcsCkOL8hKN0H8","kty":"EC","x":"8vWR6chdWsXx-Ia4Gv4_Zj6es8gOZqhEXVA78LKvVgM","y":"aYC7s6K_U3lq0uNc27pJ6wiYpeBaigbQGS_qCiDHU5g"}');
for my $token (
  'eyJlbmMiOiJBMTI4R0NNIiwiZXBrIjoie1wiY3J2XCI6XCJQLTI1NlwiLFwia3R5XCI6XCJFQ1wiLFwieFwiOlwiWkRZdkVXaWFwaTFLYmhsWVhZVld2RllGbTV0Unl5cHZSeVRINlh5VUxOSVwiLFwieVwiOlwiVkpYY2ZnUUNrZ3pJTHhYWWYyaWhCSTdXdjZQdW9udkFWN2stb2ROWDRoNFwifSIsImFsZyI6IkVDREgtRVMifQ..4oBTm481LH_4s36d.QzVkDeZx.TB-VtPt2KtoiRMphEBU6FA',
  'eyJlbmMiOiJBMTI4R0NNIiwiYWxnIjoiRUNESC1FUytBMTI4S1ciLCJlcGsiOiJ7XCJjcnZcIjpcIlAtMjU2XCIsXCJrdHlcIjpcIkVDXCIsXCJ4XCI6XCIzU0lNZks4eTRwcS13cDJVbFB2OUUzMlpwdTVyTHdsREJCM3UxS0l4T1RrXCIsXCJ5XCI6XCJDLU5LcGgzS2tNYUFVWkVCOWNwQ3VGVjBlbXRQNkQ3dzQybVNuOFl1N29ZXCJ9In0.QkltvmBRz2xya9LWcVTVVxDyV2iLZ23u.UJWtVw_lXlkg26T_.FwurGiFb.T0zorpVFsHnXcP9F1HXN3g',
) {
  is(decode_jwt(token => $token, key => $legacy_key), 'legacy', 'epk as a string is still accepted');
}

done_testing;
