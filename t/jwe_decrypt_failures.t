use strict;
use warnings;
use Test::More;

use Crypt::JWT qw(encode_jwt decode_jwt);
use Crypt::PK::RSA;
use Crypt::PRNG qw(random_bytes);
use Crypt::Misc qw(encode_b64u decode_b64u);
use JSON qw(decode_json encode_json);

# RFC 7516 section 11.5: all rejected RSA1_5 tokens have to fail the same way

my $rsaPriv = <<'EOF';
-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQCoVm/Sl5r+Ofky
jioRSZK26GW6WyjyfWKddsSi13/NOtCn0rRErSF/u3QrgGMpWFqKohqbi1VVC+SZ
h4F5ivUyac7/Q33t0wHP/t+a/K/SGAdoF1DmZHm7ctOUejy2NETv4bNmYazqMxzK
PsdtehsM9Almmo3LomOWINVfFbydYkN63EYGWqZOPUTV+vZEKxkut4M49IMh50bW
6nP1GtpKGwgPN5585wqJtwBop55UjeuQBTz+Y5q4tJe/fuGWTSHqxK0lveplBfI5
SRWSNciSG827+97S/suItPgb87FgbOk5BwKeKYp2iPM0/oa1UNow+H5CRIkTfZQK
iz1HfAjZAgMBAAECggEBAJSYcG9KSpQdor8gxTurYWo6LQpazAN58SIkpCFG71a/
k06BbYWt+oMhesOnumDV0F7OB4TEctf2/p0UA5PBuP3+bq3f6vqTp+buCn5qjd18
PpWA93XYvahdDS3k1VDVRQEnj9BRamz2H3TcA/i8r8I4bU/4IDDgMN5mL1OXAX8+
vt7j3YZdwsEBQk4MDrnfwQPadjDzFBxvNsDCv7DTtSNE2KY5u058DQcIimzH/ouQ
ip7qIYKGKxA2C3jIN399ngZY5QhTWGqArU/pq9WXtDkyTQ9OL23y6LVfgQSrpSKW
zjknlaShu4CcWR5r+4p+zxOf1s2sShVaB1t8Eer/xs0CgYEA0qaOkT174vRG3E/6
7gU3lgOgoT6L3pVHuu7wfrIEoxycPa5/mZVG54SgvQUofGUYEGjR0lavUAjClw9t
OzcODHX8RAxkuDntAFntBxgRM+IzAy8QzeRl/cbhgVjBTAhBcxg+3VySv5GdxFyr
QaIo8Oy/PPI1L4EFKZHmicBd3tsCgYEAzJPqCDKqaJH9TAGfzt6b4aNt9fpirEcd
pAF1bCedFfQmUZM0LG3rMtOAIhjEXgADt5GB8ZNK3BQl8BJyMmKs57oKmbVcODER
CtPqjECXXsxH+az9nzxatPvcb7imFW8OlWslwr4IIRKdEjzEYs4syQJz7k2ktqOp
YI5/UfYnw1sCgYApNaZMaZ/T3YADV646ZFDkix8gjFDmoYOf4WCxGHhpxI4YTwvt
atOtNTgQ4nJyK4DSrP7nTEgNuzj+PmlbHUElVOueEGKf280utWj2a1HqOYVLSSjb
bqQ5SnARUuC11COhtYuO2K5oxb78jDiApY2m3FnpPWUEPxRYdo+IQVbb4wKBgCZ9
JajJL3phDRDBtXlMNHOtNcDzjKDw+Eik5Zylj05UEumCEmzReVCkrhS8KCWvRwPA
Ynw6w/jH6aNTNRz5p6IpRFlK38DKqnQpDpW4iUISmPAGdekBh+dJA14ZlVWvAUVn
VUFgU1M1l0uZFzGnrJFc3sbU4Mpj3DgIVzfqYezFAoGBALEQD4oCaZfEv77H9c4S
U6xzPe8UcLgdukek5vifLCkT2+6eccTZZjgQRb1plsXbaPHQRJTZcnUmWp9+98gS
8c1vm2YFafgdkSk9Qd1oU2Fv1aOQy4VovOFzJ3CcR+2r7cbRfcpLGnintHtp9yek
02p+d5g4OChfFNDhDtnIqjvY
-----END PRIVATE KEY-----
EOF

my $priv = Crypt::PK::RSA->new(\$rsaPriv);
my $pub  = Crypt::PK::RSA->new(\$priv->export_key_pem('public'));
my $klen = $priv->size; # modulus length in bytes
my $expected_error = 'JWE: tag mismatch';

# error message of a failed decode_jwt
sub failure {
  my @rv = eval { decode_jwt(@_) };
  my $err = $@;
  return 'NO EXCEPTION' if !$err;
  $err =~ s/ at \S+ line \d+\.?\s*\z//;
  return $err;
}

# replace one part of a compact JWE
sub replace_part {
  my ($token, $index, $octets) = @_;
  my @parts = split /\./, $token, -1;
  $parts[$index] = encode_b64u($octets);
  return join '.', @parts;
}

for my $enc (qw/A128GCM A192GCM A256GCM A128CBC-HS256 A192CBC-HS384 A256CBC-HS512/) {
  my $cek_len = $enc =~ /^A(\d+)GCM$/ ? $1/8 : $enc =~ /^A(\d+)CBC/ ? 2*$1/8 : die;
  my $token = encode_jwt(key=>$pub, alg=>'RSA1_5', enc=>$enc, payload=>{hello=>'world'});
  my ($ecek, $tag) = map { decode_b64u($_) } (split /\./, $token, -1)[1, 4];
  is(decode_jwt(key=>$priv, token=>$token)->{hello}, 'world', "RSA1_5+$enc: valid token");

  my %bad_ecek = (
    # invalid padding
    'wrong block type'      => $pub->encrypt("\x00\x01" . ("\xFF" x ($klen - 3 - $cek_len)) . "\x00" . random_bytes($cek_len), 'none'),
    'no zero separator'      => $pub->encrypt("\x00\x02" . ("\x41" x ($klen - 2)), 'none'),
    'padding string < 8'     => $pub->encrypt("\x00\x02" . ("\x41" x 4) . "\x00" . ("\x42" x ($klen - 7)), 'none'),
    'nonzero first byte'     => $pub->encrypt("\x01\x02" . ("\x41" x ($klen - 3 - $cek_len)) . "\x00" . random_bytes($cek_len), 'none'),
    # valid padding, wrong CEK length
    'empty CEK'             => $pub->encrypt('', 'v1.5'),
    'short CEK (8 bytes)'    => $pub->encrypt(random_bytes(8), 'v1.5'),
    'CEK one byte shorter'   => $pub->encrypt(random_bytes($cek_len - 1), 'v1.5'),
    'CEK one byte longer'    => $pub->encrypt(random_bytes($cek_len + 1), 'v1.5'),
    # valid padding, wrong CEK
    'different CEK'         => $pub->encrypt(random_bytes($cek_len), 'v1.5'),
    # malformed ecek
    'truncated ecek'        => substr($ecek, 0, -1),
    'one byte ecek'          => "\x01",
    'oversized ecek'         => $ecek . "\x00",
    'ecek >= modulus'        => "\xFF" x $klen,
  );
  for my $name (sort keys %bad_ecek) {
    my $bad = replace_part($token, 1, $bad_ecek{$name});
    is(failure(key=>$priv, token=>$bad), $expected_error, "RSA1_5+$enc: $name");
  }
  is(failure(key=>$priv, token=>replace_part($token, 1, $bad_ecek{'no zero separator'}), accepted_alg=>'RSA1_5'),
     $expected_error, "RSA1_5+$enc: invalid padding + accepted_alg");
  is(failure(key=>$priv, token=>replace_part($token, 1, $bad_ecek{'short CEK (8 bytes)'}), decode_payload=>0),
     $expected_error, "RSA1_5+$enc: short CEK + decode_payload=>0");
  is(failure(key=>$priv, token=>replace_part($token, 4, random_bytes(length $tag))),
     $expected_error, "RSA1_5+$enc: forged tag");
  is(failure(key=>$priv, token=>replace_part($token, 3, random_bytes(32))),
     $expected_error, "RSA1_5+$enc: forged ciphertext");

  # flattened
  my $flat= decode_json(encode_jwt(key=>$pub, alg=>'RSA1_5', enc=>$enc, payload=>{hello=>'world'}, serialization=>'flattened',
                                    unprotected_headers=>{kid=>'key1'}, shared_unprotected_headers=>{jku=>'https://example.com/keys.jwks'}));
  is(decode_jwt(key=>$priv, token=>JSON->new->canonical->encode($flat))->{hello}, 'world', "RSA1_5+$enc: valid token (flattened)");
  $flat->{encrypted_key} = encode_b64u($bad_ecek{'wrong block type'});
  is(failure(key=>$priv, token=>JSON->new->canonical->encode($flat)), $expected_error, "RSA1_5+$enc: invalid padding (flattened)");

  # RSA-OAEP token re-labelled as RSA1_5
  my $oaep= encode_jwt(key=>$pub, alg=>'RSA-OAEP', enc=>$enc, payload=>{hello=>'world'});
  (my $hdr = decode_b64u((split /\./, $oaep, -1)[0])) =~ s/"RSA-OAEP"/"RSA1_5"/ or die;
  my $relabelled = replace_part($oaep, 0, $hdr);
  is(failure(key=>$priv, token=>$relabelled), $expected_error, "RSA1_5+$enc: re-labelled RSA-OAEP token");
  like(failure(key=>$priv, token=>$relabelled, accepted_alg=>'RSA-OAEP'), qr/not accepted_alg/, "RSA1_5+$enc: re-labelled RSA-OAEP token + accepted_alg");
}

# other errors stay visible
{
  my $token = encode_jwt(key=>$pub, alg=>'RSA1_5', enc=>'A128GCM', payload=>{hello=>'world'});
  like(failure(key=>$pub, token=>$token), qr/no private key/, "RSA1_5: decoding with a public key");
  (my $hdr = decode_b64u((split /\./, $token, -1)[0])) =~ s/"A128GCM"/"A128XXX"/ or die;
  like(failure(key=>$priv, token=>replace_part($token, 0, $hdr)), qr/unsupported enc 'A128XXX'/, "RSA1_5: unsupported enc");
}

# All key management modes must reject unsupported enc values before unwrapping.
for my $alg (qw(dir A128KW RSA-OAEP)) {
  my ($ekey, $dkey) = $alg eq 'RSA-OAEP' ? ($pub, $priv) : ('k' x 16) x 2;
  my $token = encode_jwt(key => $ekey, alg => $alg, enc => 'A128GCM', payload => 'test');
  for my $enc ('A128CBC-HS512', 'A256CBC-HS256', "A128GCM\n") {
    my $bad = replace_part($token, 0, encode_json({alg => $alg, enc => $enc}));
    like(failure(key => $dkey, token => $bad), qr/^JWE: unsupported enc '\Q$enc\E'/,
         "$alg rejects malformed enc " . encode_json([$enc]));
  }
}

# RFC 7518 section 4.8.1. Check both PBES2 parameters before deriving a key.
{
  my $key = 'test password';
  local $Crypt::JWT::MAX_PBES2_ITER = 4096;
  my $token = encode_jwt(alg => 'PBES2-HS256+A128KW', enc => 'A128GCM', key => $key,
                         payload => 'test', extra_headers => {p2s => 8, p2c => 4096});
  is(decode_jwt(token => $token, key => $key), 'test', 'PBES2 accepts 8-byte salt and maximum count');
  my $header = decode_json(decode_b64u((split /\./, $token)[0]));
  for my $case (
    [p2c => undef, 0, -1, 1.5, '1.5', '1e3', JSON::true, [], 4097],
    [p2s => undef, '', encode_b64u('1234567'), 'MTIzNDU2Nzg!', 'MTIzNDU2Nzg=', 12345678900, [], JSON::true],
  ) {
    my ($name, @invalid) = @$case;
    my %bad = %$header;
    delete $bad{$name};
    like(failure(key => $key, token => replace_part($token, 0, encode_json(\%bad))),
         qr/^JWE: invalid $name/, "PBES2 rejects missing $name");
    for my $value (@invalid) {
      $bad{$name} = $value;
      my $t = replace_part($token, 0, encode_json(\%bad));
      like(failure(key => $key, token => $t), qr/^JWE: invalid $name/, "PBES2 rejects $name " . encode_json([$value]));
    }
  }
}

# tag mismatch croaks (A*GCM used to return undef)
for my $alg(qw/dir A128KW RSA-OAEP/) {
  my ($ekey, $dkey) = $alg =~ /^RSA/ ? ($pub, $priv) : ('1234567890123456') x 2;
  for my $enc (qw/A128GCM A128CBC-HS256/) {
    my $k = $alg eq 'dir' && $enc =~ /CBC/ ? '12345678901234567890123456789012' : $ekey;
    my $d = $alg eq 'dir' && $enc =~ /CBC/ ? $k : $dkey;
    my $token = encode_jwt(key=>$k, alg=>$alg, enc=>$enc, payload=>{hello=>'world'});
    my ($ct, $tag) = map { decode_b64u($_) } (split /\./, $token, -1)[3, 4];
    is(decode_jwt(key=>$d, token=>$token)->{hello}, 'world', "$alg+$enc: valid token");
    is(failure(key=>$d, token=>replace_part($token, 4, random_bytes(length $tag))), $expected_error, "$alg+$enc: forged tag");
    is(failure(key=>$d, token=>replace_part($token, 3, random_bytes(length $ct))), $expected_error, "$alg+$enc: forged ciphertext");
    is(failure(key=>$d, token=>replace_part($token, 4, random_bytes(length $tag)), decode_payload=>0), $expected_error, "$alg+$enc: forged tag + decode_payload=>0");
  }
}

done_testing;
