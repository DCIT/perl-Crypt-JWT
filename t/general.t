use strict;
use warnings;
use Test::More;
use Crypt::JWT qw(encode_jwt decode_jwt);
use Crypt::Misc qw(encode_b64u decode_b64u);
use Crypt::PK::ECC;
use Crypt::PK::RSA;
use Crypt::PK::Ed25519;
use Crypt::PK::Ed448;
use Crypt::PK::X25519;
use Crypt::PK::X448;
use JSON qw(encode_json decode_json);

sub rejects {
  my ($call, $error, $label) = @_;
  eval { $call->() };
  like($@, $error, $label);
}

my ($a, $b) = ('a' x 32, 'b' x 32);
my $keys = { keys => [
  { kid => 'a', kty => 'oct', k => encode_b64u($a) },
  { kid => 'b', kty => 'oct', k => encode_b64u($b) },
] };
my %jws = (serialization => 'general', payload => {iss => 'joe'}, signatures => [
  { alg => 'HS256', key => $a, extra_headers => {kid => 'a', typ => 'JWT'} },
  { alg => 'HS384', key => $b, unprotected_headers => {kid => 'b'} },
]);
my $token = encode_jwt(%jws, auto_jti => 1);
my $obj = decode_json($token);
is_deeply([sort keys %$obj], [qw(payload signatures)], 'only payload and signatures at top level');
is(scalar @{$obj->{signatures}}, 2, 'two signatures');
ok(!exists $obj->{signatures}[0]{header}, 'omit empty unprotected header');
is_deeply($obj->{signatures}[1]{header}, {kid => 'b'}, 'per-signature header');
ok(!exists $jws{signatures}[0]{extra_headers}{alg}, 'signing leaves caller headers alone');

my %verify = (token => $token, kid_keys => $keys, decode_header => 1);
my ($h, $p) = decode_jwt(%verify, serialization => 'general');
is($h->{kid}, 'a', 'any is the default and returns first success');
is($p->{iss}, 'joe', 'decoded claims');
my $count = 0;
($h, $p) = decode_jwt(%verify, verify_signatures => 'all', verify_jti => sub { ++$count; length($_[0]) });
is($count, 1, 'verify claims once');
is_deeply([map { $_->{kid} } @$h], [qw(a b)], 'all returns verified headers in wire order');
($h, $p) = decode_jwt(%verify, verify_signatures => 'any', accepted_alg => 'HS384');
is($h->{kid}, 'b', 'any skips disallowed algorithms');
($h, $p) = decode_jwt(%verify, verify_signatures => 'any', key => $b);
is($h->{kid}, 'b', 'single key can verify a later signature');
($h, $p) = decode_jwt(%verify, verify_signatures => ['b'], kid_keys => encode_json($keys));
is_deeply([map { $_->{kid} } @$h], ['b'], 'required IDs use trusted kid_keys');
($h, $p) = decode_jwt(%verify, verify_signatures => [qw(b a)]);
is_deeply([map { $_->{kid} } @$h], [qw(a b)], 'required IDs in either order');

# jose 6.3.1 signed "test" with the two keys above. Only signer b needs
# the private extension. Both signatures verify in jose with it enabled.
for my $raw (0, 1) {
  my $ordinary = $raw
    ? { protected => encode_b64u('{"alg":"HS256","kid":"a","b64":false,"crit":["b64"]}'),
        signature => '3KGVlNwvXCxII5E1jZfcFpR7hYQoivygSHq5RT7Q1xE' }
    : { protected => encode_b64u('{"alg":"HS256","kid":"a"}'),
        signature => 'B4pAUL_84VAQ-uuTSOinPgCv2SAMKyfutUbvaDSQcyw' };
  my $extended = $raw
    ? { protected => encode_b64u('{"alg":"HS256","kid":"b","crit":["b64","urn:example:counter"],"urn:example:counter":1,"b64":false}'),
        signature => 'gBvhinh9y_MEU-CjUS-e9qK5gf3asSvaTU5U9hjPWdE' }
    : { protected => encode_b64u('{"alg":"HS256","kid":"b","crit":["urn:example:counter"],"urn:example:counter":1}'),
        signature => 'FgfHylT4QNuGk-JAmjTSDH6kDIAdnVAmZ9h-QIPcqUA' };
  my $part = $raw ? 'test' : 'dGVzdA';
  for my $entries ([$ordinary, $extended], [$extended, $ordinary]) {
    my $j = encode_json({ payload => $part, signatures => $entries });
    my %args = (%verify, token => $j, unencoded_payload => $raw);
    my $order = $entries->[0] == $ordinary ? 'a,b' : 'b,a';
    my $label = "order=$order unencoded=$raw";
    my ($header, $data) = eval { decode_jwt(%args, verify_signatures => 'any') };
    is($data, 'test', "any accepts signer a despite unsupported crit on b ($label)") or diag $@;
    is($header->{kid}, 'a', "any returns signer a ($label)");
    my ($headers) = eval { decode_jwt(%args, verify_signatures => ['a']) };
    is_deeply($headers, [$header], "requiring a succeeds ($label)") or diag $@;
    rejects(sub { decode_jwt(%args, verify_signatures => 'all') }, qr/verification failed/, "all rejects unsupported crit ($label)");
    for my $required (['b'], ['a', 'b']) {
      rejects(sub { decode_jwt(%args, verify_signatures => $required) }, qr/required signatures/,
              "unsupported crit cannot satisfy required IDs @$required ($label)");
    }
  }
  my $only = encode_json({ payload => $part, signatures => [$extended] });
  rejects(sub { decode_jwt(%verify, token => $only, unencoded_payload => $raw, verify_signatures => 'any') },
          qr/no matching/, 'any needs a signature with supported extensions');
  my $flat = encode_json({%$extended, payload => $part});
  my $compact = "$extended->{protected}.$part.$extended->{signature}";
  for my $single ($flat, $compact) {
    for my $ignore (0, 1) {
      rejects(sub { decode_jwt(token => $single, key => $b, unencoded_payload => $raw, ignore_signature => $ignore) },
              qr/unsupported 'crit'/, "single signature rejects unsupported crit even with ignore_signature=$ignore");
    }
  }
  if ($raw) {
    my $bad = { protected => encode_b64u('{"alg":"HS256","b64":false,"crit":["other"],"other":1}'), signature => '' };
    my $j = encode_json({ payload => $part, signatures => [$ordinary, $bad] });
    rejects(sub { decode_jwt(%verify, token => $j, unencoded_payload => 1, verify_signatures => 'any') },
            qr/b64=false requires 'b64'/, 'every unencoded signature must list b64 in crit');
  }
}

for my $i (0, 1) {
  my $bad = decode_json($token);
  $bad->{signatures}[$i]{signature} = encode_b64u('x' x 32);
  my $other = $keys->{keys}[1-$i];
  for my $case ([token => encode_json($bad)], [kid_keys => {keys => [$other]}]) {
    my $label = "$case->[0] failure at $i";
    ($h, $p) = decode_jwt(%verify, @$case, verify_signatures => 'any');
    is($h->{kid}, $other->{kid}, "any accepts $label");
    rejects(sub { decode_jwt(%verify, @$case, verify_signatures => 'all') }, qr/verification failed/, "all rejects $label");
    rejects(sub { decode_jwt(%verify, @$case, verify_signatures => ['a','b']) }, qr/required signatures/, "required rejects $label");
  }
}
my ($first, $second) = @{$obj->{signatures}};
for my $crit (undef, 'other', [], [''], [undef], [1], [{}], ['missing'], ['other', 'other'], ['alg'], ['crit']) {
  my $bad = { protected => encode_b64u(encode_json({alg => 'HS256', other => 1, crit => $crit})), signature => '' };
  my $j = encode_json({%$obj, signatures => [$first, $bad]});
  rejects(sub { decode_jwt(%verify, token => $j, verify_signatures => 'any') },
          qr/'crit'/, 'malformed crit rejects the whole JWS ' . encode_json([$crit]));
}
rejects(sub { encode_jwt(%jws, signatures => [{alg => 'HS256', key => $a, extra_headers => {crit => ['other'], other => 1}}]) },
        qr/'crit'/, 'General JWS encoding rejects unsupported critical extensions');
for my $entries ([$first], [$first, $first]) {
  my $subset = encode_json({%$obj, signatures => $entries});
  my $data = decode_jwt(%verify, token => $subset, verify_signatures => 'all', decode_header => 0);
  is($data->{iss}, 'joe', 'all checks the supplied signatures');
  rejects(sub { decode_jwt(%verify, token => $subset, verify_signatures => [qw(a b)]) },
          qr/required signatures/, 'missing or duplicated signature cannot satisfy required IDs');
}
for my $policy ([], ['a','a'], [undef], 'unknown', undef, {}) {
  rejects(sub { decode_jwt(%verify, verify_signatures => $policy) }, qr/verify_signatures|required key ID/, 'reject invalid policy');
}
rejects(sub { decode_jwt(%verify) }, qr/opt-in/, 'general decoding is opt-in');
rejects(sub { decode_jwt(%verify, verify_signatures => ['a'], key => $a) }, qr/kid_keys/, 'explicit key cannot override required key lookup');
rejects(sub { decode_jwt(%verify, verify_signatures => 'any', kid_keys => {keys => [@{$keys->{keys}}[0,0]]}) },
        qr/duplicate kid/, 'invalid trusted key sets fail outside individual signature checks');
for my $kty (qw(RSA EC OKP)) {
  my $asym = {kid => 'other', kty => $kty};
  for my $mixed ([$asym, @{$keys->{keys}}], [@{$keys->{keys}}, $asym]) {
    rejects(sub { decode_jwt(%verify, verify_signatures => 'any', kid_keys => {keys => $mixed}) },
            qr/mixes symmetric/, "reject mixed JWKS starting with $mixed->[0]{kty} (oct and $kty)");
  }
}
my $restricted = { keys => [ $keys->{keys}[0], {%{$keys->{keys}[1]}, key_ops => ['sign']} ] };
rejects(sub { decode_jwt(%verify, verify_signatures => 'all', kid_keys => $restricted) },
        qr/verification failed/, 'enforce JWK key_ops for every signature');
rejects(sub { decode_jwt(%verify, verify_signatures => 'any', key => 'wrong') }, qr/no matching/, 'no successful signatures');
rejects(sub { decode_jwt(%verify, verify_signatures => 'all', verify_typ => 'JWT') }, qr/verification failed/, 'typ checked on every required signature');
rejects(sub { decode_jwt(%verify, verify_signatures => 'any', verify_iss => 'other') }, qr/iss claim/, 'claims still checked');
rejects(sub { decode_jwt(%verify, verify_signatures => 'any', ignore_signature => 1) }, qr/ignore_signature/, 'cannot skip verification');
my $none = {protected => encode_b64u('{"alg":"none"}'), signature => ''};
rejects(sub { decode_jwt(%verify, token => encode_json({%$obj, signatures => [$none]}),
                         verify_signatures => 'any', allow_none => 1) }, qr/no matching/, 'none never counts');
for my $bad (
  {signatures => []}, {signatures => {}}, {signatures => [undef]}, {signatures => [{}]},
  {signature => 'x'}, {recipients => [{}]}, {protected => 'x'}, {header => {}},
  {signatures => [$first, {%$second, header => {alg => 'HS384'}}]},
  {signatures => [$first, {%$second, header => {crit => []}}]},
  {signatures => [$first, {%$second, protected => encode_b64u('{"alg":"HS384","b64":false,"crit":["b64"]}')} ]},
) {
  rejects(sub { decode_jwt(%verify, token => encode_json({%$obj, %$bad}), verify_signatures => 'any') },
          qr/JW[ST]:/, 'reject malformed General JWS before any succeeds');
}
for my $ser (qw(compact flattened)) {
  my $single = encode_jwt(alg => 'HS256', key => $a, payload => 'data', serialization => $ser);
  rejects(sub { decode_jwt(token => $single, key => $a, verify_signatures => 'all') },
          qr/expected General/, "cannot bypass signature policy with $ser");
}
for my $unencoded (0, 1) {
  for my $detached (0, 1) {
    my $bytes = $detached ? "\xff\0.test" : "a.\xc3\xa9";
    my $j = encode_jwt(%jws, payload => $bytes, unencoded_payload => $unencoded, detached => $detached,
      signatures => [map { {alg => 'HS256', key => $_, extra_headers => {kid => substr($_,0,1)}} } ($a, $b)]);
    my %args = (token => $j, kid_keys => $keys, verify_signatures => 'all', unencoded_payload => $unencoded);
    $args{detached_payload} = $bytes if $detached;
    is(decode_jwt(%args), $bytes, "byte-preserving JWS unencoded=$unencoded detached=$detached");
    rejects(sub { decode_jwt(%args, detached_payload => 'different') }, qr/verification failed|conflicts/, 'reject changed or conflicting payload');
  }
}
my $zipped = encode_jwt(%jws, zip => 'deflate', payload => 'test' x 128);
is(decode_jwt(token => $zipped, kid_keys => $keys, verify_signatures => 'all'), 'test' x 128, 'compress only once');

my $ec = Crypt::PK::ECC->new->generate_key('secp256r1');
my %jwe = (serialization => 'general', enc => 'A256GCM', payload => 'shared', aad => "\x00external",
           extra_headers => {typ => 'test'}, shared_unprotected_headers => {custom => 'shared'},
           recipients => [
             {alg => 'A256KW', key => $a, unprotected_headers => {kid => 'a'}},
             {alg => 'A256GCMKW', key => $b, unprotected_headers => {kid => 'b'}},
             {alg => 'ECDH-ES+A128KW', key => $ec, unprotected_headers => {kid => 'ec'}},
             {alg => 'PBES2-HS256+A128KW', key => 'password', unprotected_headers => {kid => 'pw', p2c => 1000}},
           ]);
my $jwe = encode_jwt(%jwe);
my $encrypted = decode_json($jwe);
my $rec = $encrypted->{recipients};
is(scalar @$rec, 4, 'four recipients');
ok(!exists $encrypted->{encrypted_key} && !exists $encrypted->{header}, 'omit flattened members');
is_deeply(decode_json(decode_b64u($encrypted->{protected})), {enc => 'A256GCM', typ => 'test'}, 'shared protected header');
ok($rec->[1]{header}{iv} && $rec->[1]{header}{tag}, 'GCMKW IV and tag per recipient');
is(ref($rec->[2]{header}{epk}), 'HASH', 'ECDH ephemeral JWK per recipient');
ok($rec->[3]{header}{p2s} && $rec->[3]{header}{p2c} == 1000, 'PBES2 salt and count per recipient');
my %decrypt = (token => $jwe, serialization => 'general');
{
  my @headers = ({}, {kid => 'other'}, {kid => '0'});
  my $set = {keys => [{kid => '0', kty => 'oct', k => encode_b64u($a)}]};
  my $signed = encode_jwt(%jws, signatures => [
    map { {alg => 'HS256', key => $a, extra_headers => $_} } @headers
  ]);
  my $wrapped = encode_jwt(%jwe, recipients => [
    map { {alg => 'A256KW', key => $a, unprotected_headers => $_} } @headers
  ]);
  for my $case (['JWS', $signed], ['JWE', $wrapped]) {
    my ($what, $message) = @$case;
    my %args = (token => $message, serialization => 'general', kid_keys => $set, decode_header => 1);
    my @misses;
    local $SIG{__DIE__} = sub { push @misses, $_[0] if $_[0] =~ /kid_keys lookup failed/ };
    my ($got) = decode_jwt(%args);
    is($got->{kid}, '0', "$what skips missing and unknown IDs and accepts ID '0'");
    is_deeply(\@misses, [], "$what skips absent keys without throwing");
    ($got) = decode_jwt(%args, key => $a);
    ok(!exists $got->{kid}, "$what explicit key takes precedence on the first entry without kid");
    rejects(sub { decode_jwt(%args, kid_keys => {keys => []}) }, qr/no matching/, "$what no matching key");
  }
}
{
  my $signed = encode_jwt(%jws, signatures => [
    map { {alg => 'HS256', key => $a, extra_headers => {typ => $_}} } qw(first second)
  ]);
  my $wrapped = encode_jwt(%jwe, extra_headers => {}, recipients => [
    map { {alg => 'A256KW', key => $a, unprotected_headers => {typ => $_}} } qw(first second)
  ]);
  for my $case (['JWS', $signed], ['JWE', $wrapped]) {
    my ($what, $message) = @$case;
    my %args = (token => $message, serialization => 'general', key => $a);
    my ($got) = decode_jwt(%args, decode_header => 1, verify_typ => sub { $_[0] eq 'second' });
    is($got->{typ}, 'second', "$what false callback allows fallback");
    my $calls = 0;
    rejects(sub { decode_jwt(%args, verify_typ => sub { die "callback exception\n" if ++$calls == 1; 1 }) },
            qr/^callback exception\n\z/, "$what propagates callback exceptions");
    is($calls, 1, "$what stops on a callback exception");
    rejects(sub { decode_jwt(%args, verify_typ => []) }, qr/verify_typ must/, "$what bad verify_typ");
    rejects(sub { decode_jwt(%args, accepted_alg => {}) }, qr/accepted_alg must/, "$what bad accepted_alg");
    rejects(sub { decode_jwt(%args, accepted_alg => [undef]) }, qr/accepted_alg must/, "$what bad algorithm list");
    rejects(sub { decode_jwt(token => $message, serialization => 'general') }, qr/missing key/, "$what missing key");
    my $called;
    rejects(sub { decode_jwt(%args, key => $b, verify_typ => sub { ++$called }) }, qr/no matching/, "$what wrong key");
    ok(!$called, "$what does not call verify_typ for unauthenticated entries");
  }
  for my $policy ('all', ['a']) {
    rejects(sub { decode_jwt(%verify, verify_signatures => $policy, verify_typ => sub { die "check failed\n" }) },
            qr/^check failed\n\z/, 'propagate exceptions under all and required policies');
  }
  rejects(sub { decode_jwt(%decrypt, key => $a, accepted_enc => {}) }, qr/accepted_enc must/, 'bad accepted_enc');
}
for my $recipient (@{$jwe{recipients}}) {
  my ($header, $data) = decode_jwt(%decrypt, key => $recipient->{key}, decode_header => 1, verify_typ => 'test');
  is($data, 'shared', "$recipient->{alg} alone decrypts the message");
  is($header->{kid}, $recipient->{unprotected_headers}{kid}, 'selected recipient header');
  is($header->{custom}, 'shared', 'shared unprotected header');
}
($h, $p) = decode_jwt(%decrypt, kid_keys => $keys, accepted_alg => 'A256GCMKW', decode_header => 1);
is($h->{kid}, 'b', 'per-recipient lookup and algorithm filter');
rejects(sub { decode_jwt(%decrypt, key => $a, accepted_enc => 'A128GCM') }, qr/JWE:/, 'restrict shared enc');
rejects(sub { decode_jwt(%decrypt, key => 'c' x 32) }, qr/no matching/, 'no recipient matches');
rejects(sub { decode_jwt(%decrypt, key => $a, verify_signatures => 'any') }, qr/requires General JWS/, 'cannot substitute JWE for JWS');
for my $bad (
  {tag => encode_b64u('x' x 16)}, {aad => encode_b64u('changed')}, {ciphertext => ''},
  {recipients => []}, {recipients => [undef]}, {header => {}}, {encrypted_key => ''},
  {unprotected => {enc => 'A256GCM'}}, {unprotected => {zip => 'DEF'}},
  {recipients => [$rec->[0], {%{$rec->[1]}, header => {alg => 'A256GCMKW', typ => 'other'}}]},
) {
  rejects(sub { decode_jwt(%decrypt, key => $a, token => encode_json({%$encrypted, %$bad})) },
          qr/JW[ET]:/, 'reject malformed or unauthenticated General JWE');
}
for my $alg (qw(dir ECDH-ES)) {
  my $direct = {alg => $alg, key => $alg eq 'dir' ? $a : $ec};
  rejects(sub { encode_jwt(%jwe, recipients => [$jwe{recipients}[0], $direct]) }, qr/single recipient/, "$alg requires one recipient");
  my $single = encode_jwt(%jwe, recipients => [$direct], payload => '');
  ok(!exists decode_json($single)->{recipients}[0]{encrypted_key}, "$alg omits empty encrypted_key");
  is(decode_jwt(%decrypt, token => $single, key => $direct->{key}), '', "$alg single recipient empty payload");
  my $mixed = decode_json($single);
  push @{$mixed->{recipients}}, $rec->[0];
  rejects(sub { decode_jwt(%decrypt, token => encode_json($mixed), key => $direct->{key}) },
          qr/single recipient/, "reject $alg among multiple recipients");
}
for my $bad (
  {signatures => []}, {signatures => [{alg => 'none'}]}, {signatures => [{alg => 'dir', key => $a}]},
  {recipients => []}, {key => $a}, {serialization => 'flattened'},
  {signatures => [{alg => 'HS256', key => $a, unprotected_headers => {alg => 'HS256'}}]},
) {
  rejects(sub { encode_jwt(%jws, %$bad) }, qr/JW[ST]:/, 'reject invalid General JWS options');
}
rejects(sub { encode_jwt(%jwe, extra_headers => {epk => {}}) }, qr/duplicate header/, 'generated epk cannot overlap');
{
  local $Crypt::JWT::MAX_JOSE_ENTRIES = 1;
  rejects(sub { decode_jwt(%verify, verify_signatures => 'any') }, qr/too many signatures/, 'bound signatures');
  rejects(sub { decode_jwt(%decrypt, key => $a) }, qr/too many recipients/, 'bound recipients');
}
{
  my $pair = encode_jwt(%jwe, recipients => [@{$jwe{recipients}}[3,3]]);
  my $bad = decode_json($pair);
  $bad->{recipients}[0]{encrypted_key} = encode_b64u('x' x 40);
  local $Crypt::JWT::MAX_PBES2_ITER = 1500;
  rejects(sub { encode_jwt(%jwe, recipients => [@{$jwe{recipients}}[3,3]]) },
          qr/iteration budget exceeded/, 'bound aggregate PBES2 work during encoding');
  my $exact = encode_jwt(%jwe, recipients => [
    map { {alg => 'PBES2-HS256+A128KW', key => $_, unprotected_headers => {p2c => 750}} } qw(first second)
  ]);
  is(decode_jwt(%decrypt, token => $exact, key => 'second'), 'shared', 'last recipient fits exact budget');
  rejects(sub { decode_jwt(%decrypt, token => encode_json($bad), key => 'password') }, qr/no matching/, 'bound aggregate PBES2 work');
  is(decode_jwt(%decrypt, token => $pair, key => 'password'), 'shared', 'stop after first authenticated recipient');
}

# Exercise every signing and wrapping algorithm in a heterogeneous message.
# Pin the algorithm on each decode so another entry cannot satisfy the test.
my $rsa = Crypt::PK::RSA->new->generate_key(256, 65537);
my $ed = Crypt::PK::Ed25519->new->generate_key;
my %signing = (
  EdDSA => $ed, Ed25519 => $ed, Ed448 => Crypt::PK::Ed448->new->generate_key,
  ES256 => $ec, ES256K => Crypt::PK::ECC->new->generate_key('secp256k1'),
  ES384 => Crypt::PK::ECC->new->generate_key('secp384r1'),
  ES512 => Crypt::PK::ECC->new->generate_key('secp521r1'),
);
for my $bits (256, 384, 512) {
  $signing{"RS$bits"} = $signing{"PS$bits"} = $rsa;
  $signing{"HS$bits"} = 's' x ($bits / 8);
}
my $signed = encode_jwt(serialization => 'general', payload => 'shared',
  signatures => [map { {alg => $_, key => $signing{$_}} } sort keys %signing]);
for my $alg (sort keys %signing) {
  is(decode_jwt(token => $signed, key => $signing{$alg}, accepted_alg => $alg, verify_signatures => 'any'),
     'shared', "General JWS $alg");
}

my %wrapping = map { $_ => $rsa } qw(RSA1_5 RSA-OAEP RSA-OAEP-256 RSA-OAEP-384 RSA-OAEP-512);
my @curves = ($ec, Crypt::PK::X25519->new->generate_key, Crypt::PK::X448->new->generate_key);
for my $bits (128, 192, 256) {
  my $kw = 'A' . $bits . 'KW';
  $wrapping{$kw} = $wrapping{'A' . $bits . 'GCMKW'} = 'k' x ($bits / 8);
  $wrapping{"ECDH-ES+$kw"} = shift @curves;
  $wrapping{'PBES2-HS' . (2 * $bits) . "+$kw"} = 'password';
}
for my $enc (qw(A128GCM A192GCM A256GCM A128CBC-HS256 A192CBC-HS384 A256CBC-HS512)) {
  my $msg = encode_jwt(%jwe, enc => $enc, zip => 'deflate',
    recipients => [map { {alg => $_, key => $wrapping{$_}} } sort keys %wrapping]);
  for my $alg (sort keys %wrapping) {
    is(decode_jwt(%decrypt, token => $msg, key => $wrapping{$alg}, accepted_alg => $alg),
       'shared', "General JWE $alg + $enc compressed with external AAD");
  }
}
done_testing;
