use strict;
use warnings;
use Test::More;

use Crypt::JWT qw(encode_jwt decode_jwt);

# verify_claims - checks of claims without a dedicated verify_XXX option

my $k = '1234567890123456';
my $payload = { iss=>'issuer', nonce=>'n-0S6_WzA2Mj', azp=>'client1', auth_time=>1311280969, amr=>['pwd', 'otp'], nothing=>undef };

# error message of a failed decode_jwt
sub failure {
  my @rv = eval { decode_jwt(key=>$k, @_) };
  my $err = $@;
  return 'NO EXCEPTION' if !$err;
  $err =~ s/ at \S+ line \d+\.?\s*\z//;
  return $err;
}

for ([HS256 => undef], [A128KW => 'A128GCM']) {
  my ($alg, $enc) = @$_;
  my $token = encode_jwt(key=>$k, alg=>$alg, ($enc ? (enc=>$enc) : ()), payload=>$payload);
  my $ok = sub { my $d = eval { decode_jwt(key=>$k, token=>$token, verify_claims=>$_[0]) }; $d && $d->{nonce} eq 'n-0S6_WzA2Mj' };

  # scalar
  ok($ok->({nonce=>'n-0S6_WzA2Mj'}), "$alg: scalar");
  ok($ok->({auth_time=>1311280969}), "$alg: scalar (number)");
  is(failure(token=>$token, verify_claims=>{nonce=>'other'}), 'JWT: nonce claim scalar check failed', "$alg: scalar mismatch");
  is(failure(token=>$token, verify_claims=>{nonce=>''}), 'JWT: nonce claim scalar check failed', "$alg: scalar mismatch (empty string)");
  is(failure(token=>$token, verify_claims=>{nothing=>''}), 'JWT: nothing claim scalar check failed', "$alg: scalar vs. null claim");
  is(failure(token=>$token, verify_claims=>{amr=>'pwd'}), 'JWT: amr claim scalar check failed', "$alg: scalar vs. array claim");

  # regexp
  ok($ok->({nonce=>qr/^n-/}), "$alg: regexp");
  is(failure(token=>$token, verify_claims=>{nonce=>qr/^x/}), 'JWT: nonce claim re check failed', "$alg: regexp mismatch");

  # code
  ok($ok->({amr=>sub { ref $_[0] eq 'ARRAY' && grep { $_ eq 'otp' } @{$_[0]} }}), "$alg: code");
  is(failure(token=>$token, verify_claims=>{amr=>sub { 0 }}), 'JWT: amr claim code check failed', "$alg: code mismatch");

  # more claims - all have to pass
  ok($ok->({nonce=>'n-0S6_WzA2Mj', azp=>qr/^client\d$/, auth_time=>sub { $_[0] > 0 }}), "$alg: more claims");
  is(failure(token=>$token, verify_claims=>{nonce=>'n-0S6_WzA2Mj', azp=>'client2'}), 'JWT: azp claim scalar check failed', "$alg: more claims, one mismatch");
  ok($ok->({}), "$alg: no claims");

  # missing claim
  is(failure(token=>$token, verify_claims=>{acr=>'x'}), 'JWT: acr claim required but missing', "$alg: missing claim");
  is(failure(token=>$token, verify_claims=>{acr=>sub { 1 }}), 'JWT: acr claim required but missing', "$alg: missing claim (code)");

  # together with other verify_XXX
  ok(eval { decode_jwt(key=>$k, token=>$token, verify_iss=>'issuer', verify_claims=>{nonce=>'n-0S6_WzA2Mj'}) }, "$alg: verify_iss + verify_claims");
  is(failure(token=>$token, verify_iss=>'other', verify_claims=>{nonce=>'n-0S6_WzA2Mj'}), 'JWT: iss claim scalar check failed', "$alg: verify_iss mismatch");

  # invalid arguments
  is(failure(token=>$token, verify_claims=>{nonce=>undef}), "JWT: verify_claims has undefined check for 'nonce'", "$alg: undefined check");
  is(failure(token=>$token, verify_claims=>{nonce=>['x']}), "JWT: verify_claims 'nonce' must be Regexp, Scalar or CODE", "$alg: invalid check");
  is(failure(token=>$token, verify_claims=>'nonce'), 'JWT: verify_claims must be a HASH ref', "$alg: not a HASH ref");
  is(failure(token=>$token, verify_claims=>['nonce']), 'JWT: verify_claims must be a HASH ref', "$alg: ARRAY ref");
  for my $claim (qw/exp nbf iat iss sub aud jti/) {
    is(failure(token=>$token, verify_claims=>{$claim=>'x'}), "JWT: verify_claims cannot check '$claim' (use verify_$claim)", "$alg: $claim not allowed");
  }

  # ignore_claims
  ok(eval { decode_jwt(key=>$k, token=>$token, ignore_claims=>1, verify_claims=>{nonce=>'other'}) }, "$alg: ignore_claims");

  # payload not decoded
  is(failure(token=>$token, decode_payload=>0, verify_claims=>{nonce=>'n-0S6_WzA2Mj'}),
     'JWT: cannot check verify_claims (payload not decoded JSON/HASH)', "$alg: decode_payload=>0");
  ok(eval { decode_jwt(key=>$k, token=>$token, decode_payload=>0, verify_claims=>{}) }, "$alg: decode_payload=>0, no claims");
  my $string = encode_jwt(key=>$k, alg=>$alg, ($enc ? (enc=>$enc) : ()), payload=>'plain string');
  is(failure(token=>$string, verify_claims=>{nonce=>'x'}), 'JWT: cannot check verify_claims (payload not decoded JSON/HASH)', "$alg: string payload");

  my $array = encode_jwt(key=>$k, alg=>$alg, ($enc ? (enc=>$enc) : ()), payload=>[]);
  my @warnings;
  local $SIG{__WARN__} = sub { push @warnings, @_ };
  for my $arg (qw(verify_iss verify_sub verify_aud verify_jti)) {
    my $error = "JWT: cannot check $arg (payload not decoded JSON/HASH)";
    is(failure(token=>$token, decode_payload=>0, $arg=>'issuer'), $error, "$alg: $arg needs decoded claims");
    is(failure(token=>$array, $arg=>qr/./), $error, "$alg: $arg regexp needs an object");
    is(failure(token=>$string, $arg=>sub { 1 }), $error, "$alg: $arg callback needs an object");
    for my $value ('', '0', 0) {
      is(failure(token=>$string, $arg=>$value), $error, "$alg: $arg '$value' is an active check");
    }
    is(decode_jwt(key=>$k, token=>$string, $arg=>undef), 'plain string', "$alg: undef disables $arg");
  }
  is_deeply(\@warnings, [], "$alg: no numeric conversion of claim checks");
  is(decode_jwt(key=>$k, token=>$string, verify_exp=>0, verify_nbf=>0, verify_iat=>0),
     'plain string', "$alg: disabled timestamp checks allow a string");
  is(decode_jwt(key=>$k, token=>$string, verify_iss=>'issuer', ignore_claims=>1),
     'plain string', "$alg: ignore_claims still skips issuer validation");
}

done_testing;
