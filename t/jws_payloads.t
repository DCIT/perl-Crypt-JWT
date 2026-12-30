use strict;
use warnings;
use Test::More;
use Crypt::JWT qw(encode_jwt decode_jwt);
use Crypt::Misc qw(encode_b64u);
use JSON qw(encode_json decode_json);

# RFC 7797 sections 4.1 and 4.2. The same bytes have different signing inputs.
my $key = {kty => 'oct', k => 'AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow'};
my $bytes = '$.02';
my $encoded = 'eyJhbGciOiJIUzI1NiJ9..5mvfOroL-g7HyqJoozehmsaqmvTYGEq5jTI1gVvoEoQ';
my $protected = 'eyJhbGciOiJIUzI1NiIsImI2NCI6ZmFsc2UsImNyaXQiOlsiYjY0Il19';
my $signature = 'A5dxf2s96_n5FLueVuW1Z_vh161FwXZC4YLPff6dmDY';
my $raw = "$protected..$signature";
my $json = qq({"protected":"$protected","payload":"\\u0024.02","signature":"$signature"});
my %verify = (key => $key, accepted_alg => 'HS256');
my %sign = (key => $key, alg => 'HS256');
is(decode_jwt(%verify, token => $encoded, detached_payload => $bytes), $bytes, 'detached with base64url');
is(decode_jwt(%verify, token => $raw, detached_payload => $bytes, unencoded_payload => 1), $bytes, 'RFC 7797 detached');
is(decode_jwt(%verify, token => $json, unencoded_payload => 1), $bytes, 'RFC 7797 flattened with JSON escape');
eval { decode_jwt(%verify, token => $raw, detached_payload => $bytes) };
like($@, qr/b64=false/, 'detached content alone does not enable b64=false');
eval { decode_jwt(%verify, token => $encoded, detached_payload => $bytes, unencoded_payload => 1) };
like($@, qr/requires b64=false/, 'require the selected encoding');

for my $format (qw(compact flattened)) {
  my %opts = (%sign, serialization => $format);
  for my $unencoded (0, 1) {
    my $label = "$format detached unencoded=$unencoded";
    for my $data ('', '0', "a.b\0\xff\n", '{"a":1}') {
      my $token = encode_jwt(%opts, payload => $data, detached => 1, unencoded_payload => $unencoded);
      if ($format eq 'compact') {
        like($token, qr/\A[\w-]+\.\.[\w-]+\z/, "$label empty middle segment");
      }
      else {
        ok(!exists decode_json($token)->{payload}, "$label omitted payload member");
      }
      my %args = (%verify, token => $token, unencoded_payload => $unencoded);
      is(decode_jwt(%args, detached_payload => $data), $data, "$label returns exact bytes");
      eval { decode_jwt(%args, detached_payload => $data . 'x') };
      like($@, qr/invalid signature/, "$label rejects changed content");
      if (length($data) || $format eq 'flattened') {
        eval { decode_jwt(%args) };
        like($@, qr/invalid signature|missing detached_payload/, "$label missing external content");
      }
    }

    my $inline = encode_jwt(%opts, payload => 'data', unencoded_payload => $unencoded);
    eval { decode_jwt(%verify, token => $inline, detached_payload => 'data', unencoded_payload => $unencoded) };
    like($@, qr/detached_payload/, "$label rejects simultaneous inline and external content");
  }

  for my $data ('', '0', 'a + %20/==', 'signed-text', '{"a":1}') {
    my $token = encode_jwt(%opts, payload => $data, unencoded_payload => 1);
    my $part = $format eq 'compact' ? (split /\./, $token)[1] : decode_json($token)->{payload};
    is($part, $data, "$format contains literal payload");
    my ($header, $result) = decode_jwt(%verify, token => $token, unencoded_payload => 1, decode_header => 1);
    is_deeply($header, {alg => 'HS256', b64 => JSON::false, crit => ['b64']}, "$format protected headers");
    is($result, $data, "$format unencoded round trip");
  }
}

for my $bad (undef, [], {}) {
  eval { decode_jwt(%verify, token => $encoded, detached_payload => $bad) };
  like($@, qr/detached_payload/, 'external content must be octets');
}
for my $bad ('a.b', "a\nb", "\0", "\x7f", "\xc3\xa9") {
  eval { encode_jwt(%sign, payload => $bad, unencoded_payload => 1) };
  like($@, qr/printable ASCII/, 'compact rejects invalid inline bytes');
  eval { decode_jwt(%verify, token => "$protected.$bad.$signature", unencoded_payload => 1, ignore_signature => 1) };
  like($@, qr/invalid token format/, 'compact parser rejects invalid inline bytes');
}

my %flat = (%sign, serialization => 'flattened', unencoded_payload => 1);
my $utf8 = "a.\0\n\"\\\xc3\xa9\xe2\x82\xac";
# U+1D11E is assigned in the Unicode tables shipped with Perl 5.8 and later.
$utf8 .= "\xf0\x9d\x84\x9e" if $] >= 5.008;
my $token = encode_jwt(%flat, payload => $utf8);
my $result = decode_jwt(%verify, token => $token, unencoded_payload => 1);
is($result, $utf8, 'flattened JSON preserves UTF-8 octets and control characters');
ok(!utf8::is_utf8($result), 'unencoded result is an octet string');
for my $bad ("\xff", "\xed\xa0\x80", "\xcd\xb8") {
  eval { encode_jwt(%flat, payload => $bad) };
  like($@, qr/UTF-8|Unicode/, 'flattened rejects invalid UTF-8, surrogate or unassigned character');
}
for my $bad (undef, 0, JSON::true, [], {}) {
  my $obj = decode_json($token);
  $obj->{payload} = $bad;
  eval { decode_jwt(%verify, token => encode_json($obj), unencoded_payload => 1, ignore_signature => 1) };
  like($@, qr/invalid 'payload'/, 'flattened payload must be a JSON string');
}

for my $header (
  {b64 => JSON::false}, {b64 => JSON::false, crit => []},
  {b64 => JSON::false, crit => ['b64', 'other'], other => 1},
  {b64 => 0, crit => ['b64']}, {b64 => JSON::true, crit => ['b64']},
  {b64 => JSON::false, crit => ['b64'], typ => 'application/JWT'},
) {
  my $h = encode_b64u(encode_json({%$header, alg => 'HS256'}));
  eval { decode_jwt(%verify, token => "$h.data.", unencoded_payload => 1, ignore_signature => 1) };
  like($@, qr/crit|b64/, 'enforce protected b64 and crit even without signature verification');
}
for my $header ({b64 => JSON::true}, {crit => []}, {typ => 'JWT'}) {
  eval { encode_jwt(%flat, payload => 'data', extra_headers => $header) };
  like($@, qr/crit|b64/, 'reject conflicting headers');
}
my $plain = encode_jwt(%sign, payload => 'test', detached => 1);
eval { decode_jwt(%verify, token => $plain, detached_payload => 'test', accepted_alg => 'HS512') };
like($@, qr/accepted_alg/, 'detached verification enforces accepted_alg');

my $content = '{"id":7}';
my $headers = {kid => 'signer'};
my $detached = encode_jwt(%flat, detached => 1, payload => $content, extra_headers => $headers);
is_deeply($headers, {kid => 'signer'}, 'generated critical headers stay local to the JWS');
my %lookup = (kid_keys => {keys => [{%$key, kid => 'signer'}]}, accepted_alg => 'HS256',
              detached_payload => $content, unencoded_payload => 1);
is_deeply(decode_jwt(%lookup, token => $detached, decode_payload => 1), {id => 7},
          'detached JWS supports key lookup and explicit JSON decoding');
my $conflict = decode_json($detached);
$conflict->{payload} = '';
eval { decode_jwt(%lookup, token => encode_json($conflict)) };
like($@, qr/detached_payload/, 'even an empty inline JSON payload conflicts with external data');

my %jwe = (alg => 'dir', enc => 'A128GCM', key => 'k' x 16, payload => 'test');
for my $option (qw(detached unencoded_payload)) {
  eval { encode_jwt(%jwe, $option => 1) };
  like($@, qr/require JWS/, "reject JWE $option");
}
eval { decode_jwt(token => encode_jwt(%jwe), key => $jwe{key}, detached_payload => 'test') };
like($@, qr/require JWS/, 'reject external payload for JWE');

done_testing;
