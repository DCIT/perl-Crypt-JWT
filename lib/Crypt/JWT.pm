package Crypt::JWT;

use strict;
use warnings;

our $VERSION = '0.039';

use Exporter 'import';
our %EXPORT_TAGS = ( all => [qw(decode_jwt encode_jwt)] );
our @EXPORT_OK = ( @{ $EXPORT_TAGS{'all'} } );
our @EXPORT = qw();

use Carp;
use Crypt::Misc qw(decode_b64u encode_b64u slow_eq);
use JSON qw(decode_json encode_json);
use Crypt::PK::RSA;
use Crypt::PK::ECC;
use Crypt::PK::Ed25519;
use Crypt::PK::Ed448;
use Crypt::PK::X25519;
use Crypt::PK::X448;
use Crypt::PRNG qw(random_bytes);
use Crypt::KeyWrap ':all';
use Crypt::AuthEnc::GCM qw(gcm_encrypt_authenticate gcm_decrypt_verify);
use Crypt::Mac::HMAC qw(hmac);
use Compress::Raw::Zlib;
use Scalar::Util qw(looks_like_number);

# DoS guards on decode
our $MAX_PBES2_ITER     = 3_000_000;         # max accepted PBES2 'p2c' (iteration count)
our $MAX_INFLATED_SIZE  = 10 * 1024 * 1024;  # max accepted size of payload after 'zip' inflation
our $MAX_JOSE_ENTRIES   = 64;                # max signatures or recipients in General JSON

# Key-strength minimums. Values lower than the RFC 7518 strict requirement
# but high enough that the cryptographic security argument holds (see
# SECURITY CONSIDERATIONS in the POD). Tunable at startup if a deployer has
# a stronger or weaker policy.
our $MIN_HMAC_KEY_LEN   = 4;                 # minimum HMAC key length (bytes) for HS256/HS384/HS512
our $MIN_RSA_BITS       = 2048;              # minimum RSA modulus size (bits) for RS*/PS*/RSA-OAEP*/RSA1_5

my $RSA_JWE_ALG = qr/RSA(?:1_5|-OAEP(?:-256|-384|-512)?)/;
my $JWS_ALG = qr/(?:EdDSA|Ed25519|Ed448|(?:HS|RS|PS)(?:256|384|512)|ES(?:256|256K|384|512))/;
my $JWE_ALG = qr/(?:dir|A(?:128|192|256)(?:GCM)?KW|PBES2-(?:HS256\+A128KW|HS384\+A192KW|HS512\+A256KW)|$RSA_JWE_ALG|ECDH-ES(?:\+A(?:128|192|256)KW)?)/;

# Compact JWE can have empty ciphertext (fourth segment). Reject padding alone.
my $TOKEN_RE_STRICT  = qr/^([a-zA-Z0-9_-]+)=*\.([a-zA-Z0-9_-]*)=*\.([a-zA-Z0-9_-]*)=*(?:\.(?!=)([a-zA-Z0-9_-]*)=*\.([a-zA-Z0-9_-]+)=*)?$/;
my $TOKEN_RE_PADDING = qr/^([a-zA-Z0-9_-]+=*)\.([a-zA-Z0-9_-]*=*)\.([a-zA-Z0-9_-]*=*)(?:\.(?!=)([a-zA-Z0-9_-]*=*)\.([a-zA-Z0-9_-]+=*))?$/;
# RFC 7797 section 5.2. An '=' in the middle field is payload data.
my $JWS_UNENCODED_RE = qr/\A([a-zA-Z0-9_-]+=*)\.([\x20-\x2D\x2F-\x7E]*)\.([a-zA-Z0-9_-]*=*)\z/;

# JWS: https://tools.ietf.org/html/rfc7515
# JWE: https://tools.ietf.org/html/rfc7516
# JWK: https://tools.ietf.org/html/rfc7517
# JWA: https://tools.ietf.org/html/rfc7518
# JWT: https://tools.ietf.org/html/rfc7519
# X25519/X448/Ed25519/Ed448 https://tools.ietf.org/html/rfc8037

sub _prepare_rsa_key {
  my ($key) = @_;
  croak "JWT: undefined RSA key" unless defined $key;
  croak "JWT: invalid RSA key (cannot be scalar)" unless ref $key;
  # we need Crypt::PK::RSA object
  my $pk;
  if    (ref($key) eq 'Crypt::PK::RSA')                 { $pk = $key }
  elsif (ref($key) eq 'HASH' || ref($key) eq 'SCALAR')  { $pk = Crypt::PK::RSA->new($key) }
  elsif (ref($key) eq 'ARRAY')                          { $pk = Crypt::PK::RSA->new(@$key) }
  else {
    # handle also: Crypt::OpenSSL::RSA, Crypt::X509, Crypt::OpenSSL::X509
    my $str;
    if (ref($key) eq 'Crypt::OpenSSL::RSA') {
      # https://metacpan.org/pod/Crypt::OpenSSL::RSA
      $str = $key->is_private ? $key->get_private_key_string : $key->get_public_key_string;
    }
    elsif (ref($key) =~ /^Crypt::(X509|OpenSSL::X509)$/) {
      # https://metacpan.org/pod/Crypt::X509
      # https://metacpan.org/pod/Crypt::OpenSSL::X509
      $str = $key->pubkey;
    }
    $pk = Crypt::PK::RSA->new(\$str) if defined $str && !ref($str);
  }
  croak "JWT: invalid RSA key" unless $pk;
  # RFC 7518 sec 3.3: "A key of size 2048 bits or larger MUST be used".
  # Check via Crypt::PK::RSA->size which returns the modulus size in bytes.
  my $bits = $pk->size * 8;
  croak "JWT: RSA modulus too small ($bits bits, minimum $MIN_RSA_BITS)" if $bits < $MIN_RSA_BITS;
  return $pk;
}

sub _prepare_ecc_key {
  my ($key) = @_;
  croak "JWT: undefined ECC key" unless defined $key;
  croak "JWT: invalid ECC key (cannot be scalar)" unless ref $key;
  # we need Crypt::PK::ECC object
  return $key                       if ref($key) eq 'Crypt::PK::ECC';
  return Crypt::PK::ECC->new($key)  if ref($key) eq 'HASH' || ref($key) eq 'SCALAR';
  return Crypt::PK::ECC->new(@$key) if ref($key) eq 'ARRAY';
  croak "JWT: invalid ECC key";
}

sub _prepare_eddsa_key {
  my ($key, $alg) = @_; # alg: Ed25519, Ed448 or EdDSA (curve given by the key)
  my $name = $alg eq 'Ed448' ? 'Ed448' : 'Ed25519';
  croak "JWT: undefined $name key" unless defined $key;
  croak "JWT: invalid $name key (cannot be scalar)" unless ref $key;
  my @curves = $alg eq 'EdDSA' ? qw(Ed25519 Ed448) : ($alg);
  # we need Crypt::PK::Ed25519 or Crypt::PK::Ed448 object
  if (ref($key) =~ /^Crypt::PK::(Ed25519|Ed448)$/) {
    my $crv = $1;
    return $key if grep { $_ eq $crv } @curves;
    croak "JWT: invalid $name key";
  }
  croak "JWT: invalid $name key" unless ref($key) =~ /^(HASH|SCALAR|ARRAY)$/;
  my @args = ref($key) eq 'ARRAY' ? @$key : ($key);
  # RFC 8037 section 3.1: an OKP JWK identifies the EdDSA variant by crv.
  if (ref($args[0]) eq 'HASH' && ($args[0]{kty} || '') eq 'OKP') {
    @curves = grep { $_ eq ($args[0]{crv} || '') } @curves;
    croak "JWT: invalid $alg key" unless @curves;
  }
  my $err;
  for my $crv (@curves) {
    my $pk = eval { "Crypt::PK::$crv"->new(@args) };
    return $pk if $pk;
    $err ||= $@;
  }
  die $err;
}

my @ECDH_KEY_CLASSES = qw(Crypt::PK::ECC Crypt::PK::X25519 Crypt::PK::X448);

sub _prepare_ecdh_key {
  my ($key) = @_;
  croak "JWT: undefined ECDH key" unless defined $key;
  croak "JWT: invalid ECDH key (cannot be scalar)" unless ref $key;
  return $key if grep { ref($key) eq $_ } @ECDH_KEY_CLASSES;

  croak "JWT: invalid ECDH key" unless ref($key) =~ /\A(?:HASH|SCALAR|ARRAY)\z/;
  my @args = ref($key) eq 'ARRAY' ? @$key : ($key);
  for my $class (@ECDH_KEY_CLASSES) {
    my $pk = eval { $class->new(@args) };
    return $pk if $pk;
  }
  croak "JWT: invalid ECDH key";
}

sub _prepare_oct_key {
  my ($key) = @_;
  croak "JWT: undefined oct key" unless defined $key;
  if (ref $key eq 'HASH' && $key->{k} && $key->{kty} && $key->{kty} eq 'oct') {
    return decode_b64u($key->{k});
  }
  elsif (!ref $key) {
    return $key;
  }
  croak "JWT: invalid oct key";
}

sub _index_kid_keys {
  my ($kid_keys) = @_;
  $kid_keys = eval { decode_json($kid_keys) } if $kid_keys && !ref $kid_keys;
  croak "JWT: kid_keys must be a HASHREF or a valid JSON/HASH" if ref $kid_keys ne 'HASH';
  my %index;
  if (exists $kid_keys->{keys} && ref $kid_keys->{keys} eq 'ARRAY') {
    #FORMAT: { keys => [ {kid=>'A', kty=>?, ...}, {kid=>'B', kty=>?, ...} ] }
    # Sanity-check the keyset before lookup. Both checks defend against
    # ambiguous keysets where the lookup result depends on iteration order
    # (a possible alg-confusion vector).
    #   1. Duplicate kids: a token's 'kid' header must resolve to one key.
    #   2. Mixed symmetry: a keyset that contains BOTH symmetric (kty=oct)
    #      and asymmetric (RSA/EC/OKP) keys lets an attacker pick the type
    #      that suits a forged token.
    my ($has_oct, $has_asym);
    for my $k (@{$kid_keys->{keys}}) {
      croak "JWT: invalid JWK in kid_keys" unless ref($k) eq 'HASH';
      if (defined $k->{kid}) {
        croak "JWT: kid_keys contains duplicate kid '$k->{kid}'" if exists $index{$k->{kid}};
        $index{$k->{kid}} = $k;
      }
      $has_oct  = 1 if ($k->{kty} || '') eq 'oct';
      $has_asym = 1 if ($k->{kty} || '') =~ /^(RSA|EC|OKP)$/;
    }
    croak "JWT: kid_keys mixes symmetric (oct) and asymmetric keys" if $has_oct && $has_asym;
  }
  else {
    #FORMAT: { hexadec1 => "----BEGIN CERTIFICATE-----...", hexadec2 => "----BEGIN CERTIFICATE-----..." }
    #e.g. https://www.googleapis.com/oauth2/v1/certs
    for my $kid (keys %$kid_keys) {
      $index{$kid} = \$kid_keys->{$kid} if $kid_keys->{$kid} && !ref $kid_keys->{$kid};
    }
  }
  return \%index;
}

sub _kid_lookup {
  my ($kid, $index, $alg) = @_;
  return undef unless defined $kid && defined $alg;
  my $found = $index->{$kid};
  return $found if ref($found) eq 'SCALAR';
  return undef unless $found && $found->{kty};
  return $found if $found->{kty} eq 'oct' && $alg =~ /^(HS|dir|PBES2-HS|A)/;
  return $found if $found->{kty} eq 'OKP' && $alg =~ /^(EdDSA|Ed25519|Ed448|ECDH-ES)/;
  return $found if $found->{kty} eq 'EC'  && $alg =~ /^(ES|EC)/;
  return $found if $found->{kty} eq 'RSA' && $alg =~ /^(RS|PS)/;
  croak "JWT: key type '$found->{kty}' cannot be used with alg '$alg'";
}

sub _b64u_to_hash {
  my $b64url = shift;
  return {} if $b64url eq ''; # absent protected header in JSON serialization
  my $json = decode_b64u($b64url);
  return undef unless $json;
  my $hash = eval { decode_json($json) };
  return undef unless ref $hash eq 'HASH';
  return $hash;
}

sub _prepare_json_headers {
  my ($what, $token, @unprotected) = @_;
  if (exists $token->{protected}) {
    my $value = $token->{protected};
    croak "$what: invalid header part" unless defined $value && !ref($value) && length $value;
  }
  else {
    croak "$what: missing header" unless grep { exists $token->{$_} } @unprotected;
    # RFC 7515 section 5.1 and RFC 7516 section 5.1 use the empty string
    # for the absent encoded header in the signing input or AAD.
    $token->{protected} = '';
  }
  for my $name (@unprotected) {
    $token->{$name} = {} unless exists $token->{$name};
    croak "$what: invalid '$name' (expected a JSON object)" unless ref $token->{$name} eq 'HASH';
  }
}

sub _check_entries {
  my ($name, $entries) = @_;
  croak "JWT: '$name' must be a nonempty array" unless ref($entries) eq 'ARRAY' && @$entries;
  croak "JWT: too many $name (limit $MAX_JOSE_ENTRIES)" if @$entries > $MAX_JOSE_ENTRIES;
  croak "JWT: expected objects in '$name'" if grep { ref($_) ne 'HASH' } @$entries;
}

sub _check_b64u {
  my ($name, $value) = @_;
  # Only the last partial group can have nonzero unused bits. Avoid
  # decoding and re-encoding a potentially large payload or ciphertext.
  croak "JWT: invalid '$name'" unless _is_json_string($value) && $value =~ /\A[A-Za-z0-9_-]*\z/
    && length($value) % 4 != 1;
  my $tail = length($value) % 4;
  return unless $tail;
  my $last = substr($value, -$tail);
  croak "JWT: invalid '$name'" unless encode_b64u(decode_b64u($last)) eq $last;
}

sub _encode_headers {
  my ($headers) = @_;
  return {} unless defined $headers;
  croak "JWT: headers must be a hash reference" unless ref($headers) eq 'HASH';
  my %copy = %$headers;
  $copy{jwk} = _normalize_ec_jwk($copy{jwk}) if ref($copy{jwk}) eq 'HASH';
  return \%copy;
}

sub _resolve_key {
  my ($what, $header, $protected, $args) = @_;
  my $key;
  if (exists $args->{key}) {
    $key = defined $args->{keypass} ? [$args->{key}, $args->{keypass}] : $args->{key};
  }
  elsif (exists $args->{kid_keys}) {
    $key = _kid_lookup($header->{kid}, $args->{kid_keys}, $header->{alg});
    croak "$what: kid_keys lookup failed" unless defined $key;
  }
  elsif ($what eq 'JWS' && $args->{key_from_jwk_header}) {
    $key = _jwk_from_header($protected, $header->{alg});
  }
  croak "$what: missing key" unless defined $key;
  return _normalize_ec_jwk($key);
}

# RFC 7515 and RFC 7516 section 7.2.1 require disjoint header names.
sub _check_disjoint_headers {
  my ($what, $protected, @unprotected) = @_;
  my %seen;
  for my $header (@unprotected) {
    next unless ref($header) eq 'HASH';
    for my $name (keys %$header) {
      croak "$what: duplicate header parameter '$name'" if exists $protected->{$name} || $seen{$name}++;
    }
  }
}

sub _add_claims {
  my ($payload, %args) = @_;
  #### claims (defined for JWS only)
  # "exp"   Expiration Time
  # "nbf"   Not Before
  # "iat"   Issued At
  # "iss"   Issuer
  # "sub"   Subject
  # "aud"   Audience
  # "jti"   JWT ID
  my $now = time;
  $payload->{iat} = $now                       if $args{auto_iat};
  $payload->{exp} = $now + $args{relative_exp} if defined $args{relative_exp};
  $payload->{nbf} = $now + $args{relative_nbf} if defined $args{relative_nbf};
  $payload->{jti} = Crypt::Misc::random_v4uuid() if $args{auto_jti};
}

sub _normalize_ec_jwk {
  my ($jwk) = @_;
  # RFC 8812 section 3.1. CryptX may export secp256k1 as P-256K.
  # Keep caller-owned keys and the original decoded header intact.
  return $jwk unless ref($jwk) eq 'HASH' && ($jwk->{kty} || '') eq 'EC' && ($jwk->{crv} || '') eq 'P-256K';
  return { %$jwk, crv => 'secp256k1' };
}

sub _jwk_from_header {
  my ($protected, $alg) = @_;
  my $jwk = $protected->{jwk};
  croak "JWS: jwk header does not contain a key" unless ref($jwk) eq 'HASH' && defined $jwk->{kty};
  croak "JWS: jwk header must be a public key" if grep { exists $jwk->{$_} } qw(d p q dp dq qi oth);

  return $jwk if $jwk->{kty} eq 'RSA' && $alg =~ /\A(?:RS|PS)(?:256|384|512)\z/;
  return $jwk if $jwk->{kty} eq 'EC'  && $alg =~ /\AES(?:256|256K|384|512)\z/;
  if ($jwk->{kty} eq 'OKP' && $alg =~ /\A(?:Ed25519|Ed448|EdDSA)\z/) {
    my $crv = $jwk->{crv} || '';
    croak "JWS: invalid curve in jwk header for alg '$alg'"
      unless ($crv eq 'Ed25519' || $crv eq 'Ed448') && ($alg eq 'EdDSA' || $alg eq $crv);
    # Unpadded base64url lengths for 32-byte Ed25519 and 57-byte Ed448 public keys.
    my $len = $crv eq 'Ed448' ? 76 : 43;
    my $x = $jwk->{x};
    croak "JWS: invalid $crv public key in jwk header"
      unless _is_json_string($x) && $x =~ /\A[A-Za-z0-9_-]{$len}\z/ && encode_b64u(decode_b64u($x)) eq $x;
    return $jwk;
  }
  croak "JWS: unsupported jwk header for alg '$alg'";
}

sub _check_jwk_constraints {
  # RFC 7517 sections 4.2/4.3/4.4: enforce JWK metadata when the key is supplied as
  # a JWK hash via 'key', 'kid_keys' or the protected 'jwk' header. For
  # non-JWK key forms (Crypt::PK::* objects, scalar refs, bare HMAC scalars)
  # there is no metadata to consult and we silently skip.
  my ($key, $alg, $what) = @_;   # $what is 'JWS' or 'JWE'
  return unless ref $key eq 'HASH';

  # 'alg' (sec 4.4): if present, must match. For JWS the same RSA/EC key can
  # legitimately verify across different hash sizes within the same family
  # (PS256 key verifying a PS384 token, ES512 key verifying an ES256 token,
  # etc.) - see RFC 7520 examples. So JWS matches by family (HS/RS/PS/ES/
  # EdDSA), while JWE - where a different alg means a different padding or
  # wrap mechanism, not just a hash size - still requires exact match.
  if (defined $key->{alg}) {
    my $jwk_alg = $key->{alg};
    my $ok;
    if ($what eq 'JWS') {
      # RFC 9864: Ed25519/Ed448 are EdDSA with the curve spelled out
      my $fam_of = sub { $_[0] =~ /^(HS|RS|PS|ES|EdDSA)/ ? $1 : $_[0] =~ /^Ed(25519|448)$/ ? 'EdDSA' : $_[0] };
      $ok = $fam_of->($jwk_alg) eq $fam_of->($alg);
    }
    else {
      $ok = $jwk_alg eq $alg;
    }
    croak "$what: JWK 'alg' ($jwk_alg) does not match token alg ($alg)" unless $ok;
  }

  # 'use' (sec 4.2): 'sig' for JWS verify, 'enc' for JWE decrypt
  my $expected_use = $what eq 'JWS' ? 'sig' : 'enc';
  if (defined $key->{use} && $key->{use} ne $expected_use) {
    croak "$what: JWK 'use' ($key->{use}) does not allow $expected_use op";
  }

  # 'key_ops' (sec 4.3): if present, must include the operation we are about to do
  if (ref $key->{key_ops} eq 'ARRAY') {
    my @want = $what eq 'JWS' ? ('verify') : ('decrypt', 'unwrapKey', 'deriveKey', 'deriveBits');
    my %ops  = map { $_ => 1 } @{$key->{key_ops}};
    my $found = 0;
    $found ||= $ops{$_} for @want;
    croak "$what: JWK 'key_ops' [@{$key->{key_ops}}] does not include any of: @want" unless $found;
  }

  # EC self-consistency: an EC JWK's 'alg' implies a specific curve per
  # RFC 7518 sec 3.4. If the JWK's 'crv' disagrees with what the 'alg'
  # demands, the JWK is malformed and we refuse to use it. ES521 is
  # accepted as a historical alias for ES512 (used in some older test
  # vectors and implementations).
  if (($key->{kty} || '') eq 'EC' && defined $key->{alg} && defined $key->{crv}) {
    my %ec_curve_for = (
      ES256  => 'P-256',
      ES256K => 'secp256k1',
      ES384  => 'P-384',
      ES512  => 'P-521',
      ES521  => 'P-521',
    );
    if (exists $ec_curve_for{$key->{alg}}) {
      croak "$what: JWK alg/crv mismatch ($key->{alg} requires $ec_curve_for{$key->{alg}}, got $key->{crv})"
        if $ec_curve_for{$key->{alg}} ne $key->{crv};
    }
    elsif ($key->{alg} =~ /^ES/) {
      croak "$what: JWK has unknown ECDSA alg '$key->{alg}'";
    }
  }

  # OKP self-consistency: JWK 'alg' Ed25519/Ed448 (RFC 9864) names the curve
  if (($key->{kty} || '') eq 'OKP' && defined $key->{alg} && defined $key->{crv} && $key->{alg} =~ /^Ed(25519|448)$/) {
    croak "$what: JWK alg/crv mismatch ($key->{alg} requires $key->{alg}, got $key->{crv})" if $key->{alg} ne $key->{crv};
  }
}

sub _check_accepted {
  my ($what, $value, $check) = @_;
  return unless defined $check;
  my $r = ref $check;
  if    ($r eq 'Regexp') { croak "JWT: $what '$value' does not match accepted_$what" if $value !~ $check }
  elsif ($r eq 'ARRAY')  { my %ok = map { $_ => 1 } @$check;
                           croak "JWT: $what '$value' not in accepted_$what" unless $ok{$value} }
  elsif (!$r)            { croak "JWT: $what '$value' not accepted_$what" if $value ne $check }
  else                   { croak "JWT: accepted_$what must be Regexp, ARRAY ref, or Scalar (got $r)" }
}

sub _normalize_typ {
  my $typ = lc shift;
  # RFC 7515 section 4.1.9: a value without a slash implies application/.
  return index($typ, '/') < 0 ? "application/$typ" : $typ;
}

# Distinguish JSON numbers from numeric strings before stringifying them.
sub _is_json_string {
  my ($value) = @_;
  return defined $value && !ref $value
      && (!looks_like_number($value) || encode_json([$value]) =~ /\A\["/);
}

sub _verify_header {
  my ($header, %args) = @_;

  # currently we only check "typ" header parameter
  my $check = $args{verify_typ};
  return if !defined $check;

  if (exists $header->{typ}) {
    if (ref $check eq 'Regexp') {
      my $value = $header->{typ};
      $value = "" if !defined $value;
      croak "JWT: typ header re check failed" unless $value =~ $check;
    }
    elsif (ref $check eq 'CODE') {
      croak "JWT: typ header code check failed" unless $check->($header->{typ});
    }
    elsif (!ref $check) {
      my $value = $header->{typ};
      croak "JWT: typ header scalar check failed"
        unless _is_json_string($value) && _normalize_typ($value) eq _normalize_typ($check);
    }
    else {
      croak "JWT: verify_typ must be Regexp, Scalar or CODE";
    }
  }
  else {
    croak "JWT: typ header required but missing"
  }

}

sub _check_numeric_date {
  my ($payload, $claim) = @_;
  my $value = $payload->{$claim};
  if (defined $value && !ref $value) {
    # Keep accepting non-negative decimal strings for backwards compatibility.
    return if "$value" =~ /\A(?:0|[1-9][0-9]*)(?:\.[0-9]+)?\z/;
    # Negative and exponent forms must be JSON numbers. Use the original
    # scalar since stringifying the copy can affect how JSON::XS encodes it.
    return if looks_like_number($value) && encode_json([$payload->{$claim}]) =~ /\A\[-?[0-9]/;
  }
  croak "JWT: $claim claim must be a NumericDate";
}

sub _verify_claims {
  my ($payload, %args) = @_;

  return if $args{ignore_claims};

  my $other = $args{verify_claims}; # { claim_name => check }
  if (defined $other) {
    croak "JWT: verify_claims must be a HASH ref" unless ref $other eq 'HASH';
    for my $claim (sort keys %$other) {
      croak "JWT: verify_claims cannot check '$claim' (use verify_$claim)" if $claim =~ /^(exp|nbf|iat|iss|sub|aud|jti)$/;
      croak "JWT: verify_claims has undefined check for '$claim'" unless defined $other->{$claim};
    }
  }

  if (ref($payload) ne 'HASH') {
    # https://github.com/DCIT/perl-Crypt-JWT/issues/31
    # payload needs to be decoded into a HASH for checking any verify_XXXX
    for my $claim (qw(exp nbf iat iss sub aud jti)) {
      if (defined $args{"verify_$claim"} && $args{"verify_$claim"} != 0) {
        croak "JWT: cannot check verify_$claim (payload not decoded JSON/HASH)";
      }
    }
    croak "JWT: cannot check verify_claims (payload not decoded JSON/HASH)" if $other && %$other;
    return; # nothing to check
  }

  my $leeway = $args{leeway} || 0;
  my $now = time;

  ### exp
  if(defined $payload->{exp}) {
    if (!defined $args{verify_exp} || $args{verify_exp}==1) {
      _check_numeric_date($payload, 'exp');
      croak "JWT: exp claim check failed ($payload->{exp}/$leeway vs. $now)" if $payload->{exp} + $leeway <= $now;
    }
  }
  elsif ($args{verify_exp} && $args{verify_exp}==1) {
    croak "JWT: exp claim required but missing"
  }

  ### nbf
  if(defined $payload->{nbf}) {
    if (!defined $args{verify_nbf} || $args{verify_nbf}==1) {
      _check_numeric_date($payload, 'nbf');
      croak "JWT: nbf claim check failed ($payload->{nbf}/$leeway vs. $now)" if $payload->{nbf} - $leeway > $now;
    }
  }
  elsif ($args{verify_nbf} && $args{verify_nbf}==1) {
    croak "JWT: nbf claim required but missing"
  }

  ### iat
  if (exists $args{verify_iat}) { #default (non existing verify_iat) == no iat check
    if(defined $payload->{iat}) {
      if (!defined $args{verify_iat} || $args{verify_iat}==1) {
        _check_numeric_date($payload, 'iat');
        croak "JWT: iat claim check failed ($payload->{iat}/$leeway vs. $now)" if $payload->{iat} - $leeway > $now;
      }
    }
    elsif ($args{verify_iat} && $args{verify_iat}==1) {
      croak "JWT: iat claim required but missing"
    }
  }

  ### aud
  if (defined $args{verify_aud}) {
    my $check = $args{verify_aud};
    if (exists $payload->{aud}) {
      my $match = 0;
      # aud claim is a bit special as it can be either a string or an array of strings
      my @aud_list = ref $payload->{aud} eq 'ARRAY' ? @{$payload->{aud}} : ( $payload->{aud} );
      for my $value (@aud_list) {
        if (ref $check eq 'Regexp') {
          $value = "" if !defined $value;
          $match = 1 if $value =~ $check;
        }
        elsif (ref $check eq 'CODE') {
          $match = 1 if $check->($value);
        }
        elsif (!ref $check) {
          $match = 1 if defined $value && $value eq $check;
        }
      }
      croak "JWT: aud claim check failed" if !$match;
    }
    else {
      croak "JWT: aud claim required but missing"
    }
  }

  ### iss, sub, jti
  foreach my $claim (qw(iss sub jti)) {
    my $check = $args{"verify_$claim"};
    _check_claim($payload, $claim, $check, "verify_$claim") if defined $check;
  }

  ### other claims (e.g. nonce)
  if ($other) {
    _check_claim($payload, $_, $other->{$_}, "verify_claims '$_'") for sort keys %$other;
  }
}

sub _check_claim {
  my ($payload, $claim, $check, $optname) = @_;
  croak "JWT: $claim claim required but missing" unless exists $payload->{$claim};
  my $value = $payload->{$claim};
  if (ref $check eq 'Regexp') {
    $value = "" if !defined $value;
    croak "JWT: $claim claim re check failed" unless $value =~ $check;
  }
  elsif (ref $check eq 'CODE') {
    croak "JWT: $claim claim code check failed" unless $check->($value);
  }
  elsif (!ref $check) {
    croak "JWT: $claim claim scalar check failed" unless defined $value && $value eq $check;
  }
  else {
    croak "JWT: $optname must be Regexp, Scalar or CODE";
  }
}

sub _payload_zip {
  my ($payload, $header, $z) = @_;
  my @zip = ref $z eq 'ARRAY' ? @$z : ($z);
  if ($zip[0] eq 'deflate') {
    my $level = defined $zip[1] ? $zip[1] : 6;
    $header->{zip} = "DEF";
    my $d = Compress::Raw::Zlib::Deflate->new(-Bufsize => 1024, -WindowBits => -&MAX_WBITS(), -AppendOutput => 1, -Level => $level );
    my $output = '';
    $d->deflate($payload, $output) == Z_OK or croak "JWT: deflate failed";
    $d->flush($output) == Z_OK             or croak "JWT: deflate/flush failed";
    croak "JWT: deflate/output failed" unless $output;
    $payload = $output;
  }
  else {
    croak "JWT: unknown zip method '$zip[0]'";
  }
  return $payload;
}

sub _payload_unzip {
  my ($payload, $z) = @_;
  if ($z eq "DEF") {
    my $d = Compress::Raw::Zlib::Inflate->new(
      -Bufsize     => $MAX_INFLATED_SIZE,
      -WindowBits  => -&MAX_WBITS(),
      -LimitOutput => 1,
    );
    my $output = '';
    my $status = $d->inflate($payload, $output);
    croak "JWT: inflated payload exceeds limit ($MAX_INFLATED_SIZE bytes)" if $status == Z_BUF_ERROR;
    croak "JWT: inflate failed (status=$status)" if $status != Z_STREAM_END;
    $payload = $output;
  }
  else {
    croak "JWT: unknown zip method '$z'";
  }
  return $payload;
}

sub _payload_enc {
  my ($payload) = @_;
  if (ref($payload) =~ /^(HASH|ARRAY)$/) {
    $payload = JSON->new->utf8->canonical->encode($payload);
  }
  else {
    utf8::downgrade($payload, 1) or croak "JWT: payload cannot contain wide character";
  }
  return $payload;
}

sub _payload_dec {
  my ($payload, $decode_payload) = @_;
  return $payload if defined $decode_payload && $decode_payload == 0;
  my $de = $payload;
  $de = eval { decode_json($de) };
  if ($decode_payload) {
    croak "JWT: payload not a valid JSON" unless $de;
    return $de;
  }
  else {
    return defined $de ? $de : $payload;
  }
}

sub _encrypt_jwe_cek {
  my ($key, $hdr, $out, $cek) = @_;
  my $alg = $hdr->{alg};
  my $enc = $hdr->{enc};
  my $cek_len = _enc_cek_len($enc);

  if ($alg eq 'dir') {
    return (_prepare_oct_key($key), '');
  }
  elsif ($alg eq 'ECDH-ES') {
    $key = _prepare_ecdh_key($key);
    my ($cek, $epk) = ecdh_key_wrap($key, $enc, $hdr->{apu}, $hdr->{apv});
    $out->{epk} = _normalize_ec_jwk(decode_json($epk)); # RFC 7518 section 4.6.1.1
    return ($cek, '');
  }

  # Only the first recipient generates a CEK. All subsequent wraps use
  # exactly the same CEK, even when the key management algorithms differ.
  $cek = random_bytes($cek_len) unless defined $cek;
  my $ecek;
  if ($alg =~ /^A(128|192|256)KW$/) {
    # RFC 7518 sec 4.4 wraps via "AES Key Wrap algorithm specified in RFC 3394"
    $ecek = aes_key_wrap(_prepare_oct_key($key), $cek, 'AES', 0);
    return ($cek, $ecek);
  }
  elsif ($alg =~ /^A(128|192|256)GCMKW$/) {
    my ($t, $i);
    ($ecek, $t, $i) = gcm_key_wrap(_prepare_oct_key($key), $cek);
    $out->{tag} = encode_b64u($t);
    $out->{iv}  = encode_b64u($i);
    return ($cek, $ecek);
  }
  elsif ($alg =~ /^PBES2-HS(512|384|256)\+A(128|192|256)KW$/) {
    my $len = looks_like_number($hdr->{p2s}) && $hdr->{p2s} >= 8 && $hdr->{p2s} <= 9999 ? $hdr->{p2s} : 16;
    my $salt = random_bytes($len);
    # RFC 7518 section 4.8.1.2 requires a JSON integer. CryptX takes a signed int.
    my $iter = defined $hdr->{p2c} ? $hdr->{p2c} : 5000;
    croak "JWE: invalid p2c" unless looks_like_number($iter) && $iter >= 1
                                && $iter <= 0x7fffffff && $iter == int($iter);
    $iter = int($iter);
    $ecek = pbes2_key_wrap(_prepare_oct_key($key), $cek, $alg, $salt, $iter);
    $out->{p2s} = encode_b64u($salt);
    $out->{p2c} = $iter;
    return ($cek, $ecek);
  }
  elsif ($alg =~ /\A$RSA_JWE_ALG\z/) {
    $key = _prepare_rsa_key($key);
    $ecek = rsa_key_wrap($key, $cek, $alg);
    return ($cek, $ecek);
  }
  elsif ($alg =~ /^ECDH-ES\+A(128|192|256)KW$/) {
    $key = _prepare_ecdh_key($key);
    ($ecek, my $epk) = ecdhaes_key_wrap($key, $cek, $alg, $hdr->{apu}, $hdr->{apv});
    $out->{epk} = _normalize_ec_jwk(decode_json($epk)); # RFC 7518 section 4.6.1.1
    return ($cek, $ecek);
  }
  croak "JWE: unknown alg '$alg'";
}

sub _enc_cek_len {
  my ($enc) = @_; # returns CEK length in bytes
  $enc = '' unless defined $enc;
  return $1/8   if $enc =~ /\AA(128|192|256)GCM\z/;
  return 2*$1/8 if $enc =~ /\AA(128|192|256)CBC-HS(256|384|512)\z/ && $2 == 2*$1;
  croak "JWE: unsupported enc '$enc'";
}

sub _decrypt_jwe_cek {
  my ($ecek, $key, $hdr, $budget) = @_;
  my $alg = $hdr->{alg};
  my $enc = $hdr->{enc};
  my $cek_len = _enc_cek_len($enc);

  if ($alg eq 'dir') {
    return _prepare_oct_key($key);
  }
  elsif ($alg =~ /^A(128|192|256)KW$/) {
    return aes_key_unwrap(_prepare_oct_key($key), $ecek, 'AES', 0);
  }
  elsif ($alg =~ /^A(128|192|256)GCMKW$/) {
    return gcm_key_unwrap(_prepare_oct_key($key), $ecek, decode_b64u($hdr->{tag}), decode_b64u($hdr->{iv}));
  }
  elsif ($alg =~ /^PBES2-HS(512|384|256)\+A(128|192|256)KW$/) {
    # RFC 7518 section 4.8.1. Older Crypt::JWT versions also emitted quoted integer counts.
    my ($p2c, $p2s) = @$hdr{qw(p2c p2s)};
    croak "JWE: invalid p2c" unless defined $p2c && !ref($p2c) && $p2c =~ /\A[0-9]+\z/
                                && $p2c >= 1 && $p2c <= $MAX_PBES2_ITER
                                && $p2c <= 0x7fffffff && $p2c == int($p2c);
    croak "JWE: invalid p2s" unless _is_json_string($p2s) && $p2s =~ /\A[A-Za-z0-9_-]+\z/;
    my $salt = decode_b64u($p2s);
    croak "JWE: invalid p2s" unless defined $salt && length($salt) >= 8 && encode_b64u($salt) eq $p2s;
    croak "JWE: PBES2 iteration budget exceeded" if $budget && ($$budget -= $p2c) < 0;
    return pbes2_key_unwrap(_prepare_oct_key($key), $ecek, $alg, $salt, $p2c);
  }
  elsif ($alg =~ /\A$RSA_JWE_ALG\z/) {
    $key = _prepare_rsa_key($key);
    return rsa_key_unwrap($key, $ecek, $alg) if $alg ne 'RSA1_5';
    # RFC 7516 sec 11.5: on any RSA1_5 failure go on with a random CEK (no padding oracle)
    croak "rsa_key_unwrap: no private key" unless $key->is_private;
    my $random_cek = random_bytes($cek_len);
    my $cek = eval { local $SIG{__DIE__}; rsa_key_unwrap($key, $ecek, $alg) };
    return defined $cek && length($cek) == $cek_len ? $cek : $random_cek;
  }
  elsif ($alg =~ /^ECDH-ES\+A(128|192|256)KW$/) {
    $key = _prepare_ecdh_key($key);
    return ecdhaes_key_unwrap($key, $ecek, $alg, _normalize_ec_jwk($hdr->{epk}), $hdr->{apu}, $hdr->{apv});
  }
  elsif ($alg eq 'ECDH-ES') {
    $key = _prepare_ecdh_key($key);
    return ecdh_key_unwrap($key, $enc, _normalize_ec_jwk($hdr->{epk}), $hdr->{apu}, $hdr->{apv});
  }
  croak "JWE: unknown alg '$alg'";
}

sub _encrypt_jwe_payload {
  my ($cek, $enc, $b64u_header, $b64u_aad, $payload) = @_;
  my $aad = defined $b64u_aad ? "$b64u_header.$b64u_aad" : $b64u_header;
  if ($enc =~ /^A(128|192|256)GCM$/) {
    # https://tools.ietf.org/html/rfc7518#section-5.3
    my $len1 = $1/8;
    my $len2 = length($cek);
    croak "JWE: wrong AES key length ($len1 vs. $len2) for $enc" unless $len1 == $len2;
    my $iv = random_bytes(12); # for AESGCM always 12 (96 bits)
    my ($ct, $tag) = gcm_encrypt_authenticate('AES', $cek, $iv, $aad, $payload);
    return ($ct, $iv, $tag);
  }
  elsif ($enc =~ /^A(128|192|256)CBC-HS(256|384|512)$/) {
    # https://tools.ietf.org/html/rfc7518#section-5.2
    my ($size, $hash) = ($1/8, "SHA$2");
    my $key_len = length($cek) / 2;
    my $mac_key = substr($cek, 0, $key_len);
    my $aes_key = substr($cek, $key_len, $key_len);
    croak "JWE: wrong AES key length ($key_len vs. $size)" unless $key_len == $size;
    my $iv = random_bytes(16); # for AES always 16
    my $m = Crypt::Mode::CBC->new('AES');
    my $ct = $m->encrypt($payload, $aes_key, $iv);
    my $aad_len = length($aad);
    # RFC 7518 5.2.2.1: AL = AAD length in bits as 64-bit big-endian.
    # Split aad_len*8 into two 32-bit halves; both intermediate values
    # stay within 32-bit range, so this is safe on 32-bit Perl too.
    my $al_hi = $aad_len >> 29;
    my $al_lo = ($aad_len & 0x1FFFFFFF) << 3;
    my $mac_input = $aad . $iv . $ct . pack('N2', $al_hi, $al_lo);
    my $mac = hmac($hash, $mac_key, $mac_input);
    my $sig_len = length($mac) / 2;
    my $sig = substr($mac, 0, $sig_len);
    return ($ct, $iv, $sig);
  }
  croak "JWE: unsupported enc '$enc'";
}

sub _decrypt_jwe_payload {
  my ($cek, $enc, $aad, $ct, $iv, $tag) = @_;
  if ($enc =~ /^A(128|192|256)GCM$/) {
    # https://tools.ietf.org/html/rfc7518#section-5.3
    my $len1 = $1/8;
    my $len2 = length($cek);
    croak "JWE: wrong AES key length ($len1 vs. $len2) for $enc" unless $len1 == $len2;
    my $pt = gcm_decrypt_verify('AES', $cek, $iv, $aad, $ct, $tag);
    croak "JWE: tag mismatch" unless defined $pt;
    return $pt;
  }
  elsif ($enc =~ /^A(128|192|256)CBC-HS(256|384|512)$/) {
    # https://tools.ietf.org/html/rfc7518#section-5.2
    my ($size, $hash) = ($1/8, "SHA$2");
    my $key_len = length($cek) / 2;
    my $mac_key = substr($cek, 0, $key_len);
    my $aes_key = substr($cek, $key_len, $key_len);
    croak "JWE: wrong AES key length ($key_len vs. $size)" unless $key_len == $size;
    my $aad_len = length($aad); # AAD == original encoded header
    # RFC 7518 5.2.2.1: AL = AAD length in bits as 64-bit big-endian.
    # Split aad_len*8 into two 32-bit halves; both intermediate values
    # stay within 32-bit range, so this is safe on 32-bit Perl too.
    my $al_hi = $aad_len >> 29;
    my $al_lo = ($aad_len & 0x1FFFFFFF) << 3;
    my $mac_input = $aad . $iv . $ct . pack('N2', $al_hi, $al_lo);
    my $mac = hmac($hash, $mac_key, $mac_input);
    my $sig_len = length($mac) / 2;
    my $sig = substr($mac, 0, $sig_len);
    croak "JWE: tag mismatch" unless slow_eq($sig, $tag);
    my $m = Crypt::Mode::CBC->new('AES');
    my $pt = $m->decrypt($ct, $aes_key, $iv);
    return $pt;
  }
  croak "JWE: unsupported enc '$enc'";
}

sub _check_jwe_headers {
  my ($protected, @unprotected) = @_;
  # RFC 7516 sections 4.1.3 and 4.1.13 require integrity protection.
  for my $header (@unprotected) {
    next unless ref($header) eq 'HASH';
    for my $name (qw(zip crit)) {
      croak "JWE: '$name' must be protected" if exists $header->{$name};
    }
  }
  # No critical JWE extensions are supported.
  croak "JWE: invalid or unsupported 'crit' header" if exists $protected->{crit};
}

sub _encode_jwe {
  my %args = @_;
  my $general = exists $args{recipients};
  my $payload = $args{payload};
  my $enc = $args{enc};
  croak "JWE: missing 'enc'" unless defined $enc;
  croak "JWE: missing 'payload'" unless defined $payload;
  my $protected = _encode_headers($args{extra_headers});
  my $shared = _encode_headers($args{shared_unprotected_headers});
  $protected->{enc} = $enc;
  _add_claims($payload, %args) if ref $payload eq 'HASH';
  $payload = _payload_enc($payload);
  $payload = _payload_zip($payload, $protected, $args{zip}) if $args{zip};

  my ($cek, @recipients);
  for my $recipient (@{ $general ? $args{recipients} : [\%args] }) {
    croak "JWE: missing 'key'" unless $recipient->{key};
    my $key = defined $recipient->{keypass} ? [$recipient->{key}, $recipient->{keypass}] : $recipient->{key};
    my $header = _encode_headers($recipient->{unprotected_headers});
    _check_jwe_headers($protected, $header, $shared);
    # General JWE has only one protected header. Parameters generated by
    # key management (epk, tag, iv, p2s, p2c) belong to each recipient.
    my $params = $general ? $header : $protected;
    $params->{alg} = $recipient->{alg};
    _check_disjoint_headers('JWE', $protected, $header, $shared);
    my $merged = $general ? { %$protected, %$shared, %$header } : $protected;
    my $ecek;
    ($cek, $ecek) = _encrypt_jwe_cek($key, $merged, $params, $cek);
    _check_disjoint_headers('JWE', $protected, $header, $shared);
    my $entry = {};
    $entry->{encrypted_key} = encode_b64u($ecek) if length $ecek;
    $entry->{header} = $header if keys %$header;
    push @recipients, $entry;
  }

  my $encoded = encode_b64u(encode_json($protected));
  my $aad = defined $args{aad} && length $args{aad} ? encode_b64u($args{aad}) : undef;
  my ($ct, $iv, $tag) = _encrypt_jwe_payload($cek, $enc, $encoded, $aad, $payload);
  if ($args{serialization} eq 'compact') {
    return join '.', $encoded, ($recipients[0]{encrypted_key} || ''), map { encode_b64u($_) } ($iv, $ct, $tag);
  }
  my $token = $general ? { recipients => \@recipients } : $recipients[0];
  $token->{protected} = $encoded;
  $token->{unprotected} = $shared if keys %$shared;
  $token->{aad} = $aad if defined $aad;
  $token->{iv} = encode_b64u($iv);
  $token->{ciphertext} = encode_b64u($ct);
  $token->{tag} = encode_b64u($tag);
  return encode_json($token);
}

sub _decrypt_recipient {
  my ($header, $encrypted_key, $aad, $ct, $iv, $tag, $args, $budget) = @_;
  my $alg = $header->{alg};
  my $enc = $header->{enc};
  _check_accepted('alg', $alg, $args->{accepted_alg});
  _check_accepted('enc', $enc, $args->{accepted_enc});
  my $key = _resolve_key('JWE', $header, undef, $args);
  # A direct key's JWK alg designates the content encryption algorithm.
  _check_jwk_constraints($key, $alg eq 'dir' ? $enc : $alg, 'JWE');
  my $ecek = decode_b64u($encrypted_key);
  croak "JWE: invalid ecek part" if $encrypted_key && !$ecek;
  if ($budget && $alg =~ /GCMKW\z/) {
    _check_b64u($_, $header->{$_}) for qw(iv tag);
    croak "JWE: invalid key wrap iv or tag" unless length($header->{iv}) == 16 && length($header->{tag}) == 22;
  }
  my $cek = _decrypt_jwe_cek($ecek, $key, $header, $budget);
  croak "JWE: key unwrap failed" if $budget && !defined $cek;
  return _decrypt_jwe_payload($cek, $enc, $aad, $ct, $iv, $tag);
}

sub _decode_jwe {
  my ($token, %args) = @_;
  croak "JWE: detached and unencoded payloads require JWS" if exists $args{detached_payload} || $args{unencoded_payload};
  my $general = exists $token->{recipients};
  my $entries = $general ? $token->{recipients} : [$token];
  if ($general) {
    for my $name (qw(iv ciphertext tag protected aad)) {
      next if ($name eq 'protected' || $name eq 'aad') && !exists $token->{$name};
      _check_b64u($name, $token->{$name});
      croak "JWE: empty '$name'" unless $name eq 'ciphertext' || length $token->{$name};
    }
    $token->{protected} = '' unless exists $token->{protected};
    $token->{unprotected} = {} unless exists $token->{unprotected};
    croak "JWE: invalid 'unprotected'" unless ref($token->{unprotected}) eq 'HASH';
  }
  my $protected = _b64u_to_hash($token->{protected});
  my $shared = $token->{unprotected};
  my $ct  = decode_b64u($token->{ciphertext});
  my $iv  = decode_b64u($token->{iv});
  my $tag = decode_b64u($token->{tag});
  croak "JWE: invalid header part" unless $protected;
  croak "JWE: invalid ct part" unless defined $ct;
  croak "JWE: invalid iv part" if $token->{iv} && !$iv;
  croak "JWE: invalid tag part" if $token->{tag} && !$tag;
  my $aad = $token->{protected};
  $aad .= ".$token->{aad}" if defined $token->{aad};

  my (@candidates, $enc);
  for my $entry (@$entries) {
    my $recipient = exists $entry->{header} ? $entry->{header} : {};
    croak "JWE: invalid 'header'" unless ref($recipient) eq 'HASH';
    _check_disjoint_headers('JWE', $protected, $recipient, $shared);
    _check_jwe_headers($protected, $recipient, $shared);
    my $header = { %$shared, %$recipient, %$protected };
    croak "JWE: missing header 'alg'" unless $header->{alg};
    croak "JWE: missing header 'enc'" unless $header->{enc};
    my $encrypted_key = exists $entry->{encrypted_key} ? $entry->{encrypted_key} : '';
    if ($general) {
      croak "JWE: invalid 'alg' or 'enc'" unless _is_json_string($header->{alg}) && _is_json_string($header->{enc});
      croak "JWE: invalid 'kid'" if exists $header->{kid} && !_is_json_string($header->{kid});
      croak "JWE: inconsistent 'enc'" if defined($enc) && $enc ne $header->{enc};
      $enc = $header->{enc};
      _check_b64u('encrypted_key', $encrypted_key);
      my $direct = $header->{alg} eq 'dir' || $header->{alg} eq 'ECDH-ES';
      croak "JWE: '$header->{alg}' requires a single recipient" if $direct && @$entries > 1;
      croak "JWE: unexpected encrypted_key" if $direct && length $encrypted_key;
      croak "JWE: missing encrypted_key" if !$direct && !length $encrypted_key;
    }
    push @candidates, [$header, $encrypted_key];
  }

  # Validate the trusted key set once, outside per-recipient error handling.
  $args{kid_keys} = _index_kid_keys($args{kid_keys}) if exists $args{kid_keys} && !exists $args{key};
  my ($header, $payload);
  if ($general) {
    my $len = _enc_cek_len($enc);
    my $gcm = $enc =~ /GCM\z/;
    croak "JWE: invalid iv or tag length" unless length($iv) == ($gcm ? 12 : 16)
                                          && length($tag) == ($gcm ? 16 : $len / 2);
    my $budget = $MAX_PBES2_ITER;
    for my $candidate (@candidates) {
      # A successful unwrap alone does not authenticate the ciphertext.
      # Do not expose recipient-specific cryptographic errors.
      my $ok = eval {
        my $alg = $candidate->[0]{alg};
        croak "JWE: unsupported alg" unless $alg =~ /\A$JWE_ALG\z/;
        $payload = _decrypt_recipient(@$candidate, $aad, $ct, $iv, $tag, \%args, \$budget);
        _verify_header($candidate->[0], %args);
        1;
      };
      next unless $ok;
      $header = $candidate->[0];
      last;
    }
    croak "JWE: no matching recipient or authentication failed" unless $header;
  }
  else {
    $header = $candidates[0][0];
    $payload = _decrypt_recipient(@{$candidates[0]}, $aad, $ct, $iv, $tag, \%args);
  }
  $payload = _payload_unzip($payload, $header->{zip}) if $header->{zip};
  $payload = _payload_dec($payload, $args{decode_payload});
  _verify_claims($payload, %args);
  _verify_header($header, %args) unless $general;
  return ($header, $payload);
}

sub _sign_jws {
  my ($b64u_header, $signing_payload, $alg, $key) = @_;
  return '' if $alg eq 'none'; # no integrity
  my $sig;
  my $data = "$b64u_header.$signing_payload";
  if ($alg =~ /^HS(256|384|512)$/) { # HMAC integrity
    $key = _prepare_oct_key($key);
    croak "JWS: HMAC key shorter than minimum ($MIN_HMAC_KEY_LEN bytes)" if length($key) < $MIN_HMAC_KEY_LEN;
    $sig = hmac("SHA$1", $key, $data);
  }
  elsif ($alg =~ /^RS(256|384|512)/) { # RSA+PKCS1-V1_5 signatures
    my $pk = _prepare_rsa_key($key);
    $sig  = $pk->sign_message($data, "SHA$1", 'v1.5');
  }
  elsif ($alg =~ /^PS(256|384|512)/) { # RSA+PSS signatures
    my $hash = "SHA$1";
    my $hashlen = $1/8;
    my $pk = _prepare_rsa_key($key);
    $sig  = $pk->sign_message($data, $hash, 'pss', $hashlen);
  }
  elsif ($alg =~ /^ES(256|256K|384|512)$/) { # ECDSA signatures
    my $hash = {ES256 => 'SHA256', ES256K => 'SHA256', ES384 => 'SHA384', ES512 => 'SHA512'}->{$alg};
    my $pk = _prepare_ecc_key($key);
    $sig  = $pk->sign_message_rfc7518($data, $hash);
  }
  elsif ($alg =~ /^(EdDSA|Ed25519|Ed448)$/) { # Ed25519/Ed448 signatures
    my $pk = _prepare_eddsa_key($key, $alg);
    $sig  = $pk->sign_message($data);
  }
  return encode_b64u($sig);
}

sub _verify_jws {
  my ($b64u_header, $signing_payload, $b64u_sig, $alg, $key) = @_;
  my $sig = decode_b64u($b64u_sig);
  croak "JWS: invalid sig part" if $b64u_sig && !$sig;
  my $data = "$b64u_header.$signing_payload";

  if ($alg eq 'none' ) { # no integrity
    return 1;
  }
  elsif ($alg =~ /^HS(256|384|512)$/) { # HMAC integrity
    $key = _prepare_oct_key($key);
    croak "JWS: HMAC key shorter than minimum ($MIN_HMAC_KEY_LEN bytes)" if length($key) < $MIN_HMAC_KEY_LEN;
    return 1 if slow_eq($sig, hmac("SHA$1", $key, $data));
  }
  elsif ($alg =~ /^RS(256|384|512)/) { # RSA+PKCS1-V1_5 signatures
    my $hash = "SHA$1";
    my $pk = _prepare_rsa_key($key);
    return 1 if $pk->verify_message($sig, $data, $hash, 'v1.5');
  }
  elsif ($alg =~ /^PS(256|384|512)/) { # RSA+PSS signatures
    my $hash = "SHA$1";
    my $hashlen = $1/8;
    my $pk = _prepare_rsa_key($key);
    return 1 if $pk->verify_message($sig, $data, $hash, 'pss', $hashlen);
  }
  elsif ($alg =~ /^ES(256|256K|384|512)$/) { # ECDSA signatures
    my $hash = {ES256 => 'SHA256', ES256K => 'SHA256', ES384 => 'SHA384', ES512 => 'SHA512'}->{$alg};
    my $pk = _prepare_ecc_key($key);
    return 1 if $pk->verify_message_rfc7518($sig, $data, $hash);
  }
  elsif ($alg =~ /^(EdDSA|Ed25519|Ed448)$/) { # Ed25519/Ed448 signatures
    my $pk = _prepare_eddsa_key($key, $alg);
    return 1 if $pk->verify_message($sig, $data);
  }
  return 0;
}

sub _check_jws_headers {
  my ($protected, $unprotected, $unencoded) = @_;
  for my $name (qw(b64 crit)) {
    croak "JWS: '$name' must be protected" if ref($unprotected) eq 'HASH' && exists $unprotected->{$name};
  }
  if (exists $protected->{b64}) {
    croak "JWS: 'b64' must be a JSON boolean" unless JSON::is_bool($protected->{b64});
  }
  # RFC 7515 section 4.1.11: validate the list even for signatures that
  # the application does not require. Extension support is checked separately.
  my %critical;
  if (exists $protected->{crit}) {
    my $crit = $protected->{crit};
    croak "JWS: invalid 'crit' header" unless ref($crit) eq 'ARRAY' && @$crit;
    for my $name (@$crit) {
      croak "JWS: invalid 'crit' header"
        unless _is_json_string($name) && length($name) && !exists $critical{$name}
            && $name !~ /\A(?:alg|jku|jwk|kid|x5u|x5c|x5t|x5t#S256|typ|cty|crit)\z/
            && (exists $protected->{$name} || exists $unprotected->{$name});
      $critical{$name} = 1;
    }
  }
  # RFC 7797 sections 6 and 7. Only opt-in standalone JWS can use b64=false.
  if ($unencoded) {
    croak "JWS: unencoded_payload requires b64=false" unless exists $protected->{b64} && !$protected->{b64};
    croak "JWS: b64=false requires 'b64' in 'crit'" unless $critical{b64};
    for my $h ($protected, $unprotected) {
      croak "JWS: JWTs cannot use b64=false" if ref($h) eq 'HASH' && defined $h->{typ}
                                               && _normalize_typ($h->{typ}) eq 'application/jwt';
    }
  }
  elsif (exists $protected->{b64} && !$protected->{b64}) {
    croak "JWS: b64=false requires unencoded_payload";
  }
}

# RFC 7515 section 5.2, steps 5 and 9: check support per signature.
sub _check_jws_crit {
  my ($protected) = @_;
  return unless exists $protected->{crit};
  croak "JWS: unsupported 'crit' header" if grep { $_ ne 'b64' } @{$protected->{crit}};
}

# RFC 7797 section 5.3. The JSON string and the signed UTF-8 octets
# represent the same characters, including any escaped by the JSON encoder.
sub _check_jws_text {
  my ($text) = @_;
  croak "JWS: invalid Unicode in unencoded payload"
    if $text =~ /[^\x00-\x{10ffff}]/ || $text =~ /[\p{Cs}\p{Cn}]/;
}

sub _encode_jws {
  my %args = @_;
  my $general = exists $args{signatures};
  my $compact = $args{serialization} eq 'compact';
  my $payload = $args{payload};
  croak "JWS: missing 'payload'" unless defined $payload;

  # All signatures cover the same bytes, including any generated claims.
  _add_claims($payload, %args) if ref $payload eq 'HASH';
  $payload = _payload_enc($payload);
  my $common = {};
  $payload = _payload_zip($payload, $common, $args{zip}) if $args{zip};
  my $unencoded = $args{unencoded_payload};
  my $signing_payload = $unencoded ? $payload : encode_b64u($payload);
  my $part = $args{detached} ? '' : $signing_payload;
  if ($unencoded && !$args{detached}) {
    if (!$compact) {
      croak "JWS: unencoded $args{serialization} payload must be UTF-8" unless utf8::decode($part);
      _check_jws_text($part);
    }
    else {
      croak "JWS: unencoded compact payload must be printable ASCII without periods"
        if $part =~ /[^\x20-\x2D\x2F-\x7E]/;
    }
  }

  my @signatures;
  for my $signer (@{ $general ? $args{signatures} : [\%args] }) {
    my $alg = $signer->{alg};
    croak "JWS: alg 'none' not allowed" if $alg eq 'none' && ($general || !$args{allow_none});
    croak "JWS: missing 'key'" if !$signer->{key} && $alg ne 'none';
    my $protected = _encode_headers($signer->{extra_headers});
    my $header = _encode_headers($signer->{unprotected_headers});
    $protected->{alg} = $alg;
    croak "JWS: use 'zip' for the shared payload" if $general && exists $protected->{zip};
    $protected->{zip} = $common->{zip} if $args{zip};
    if ($unencoded) {
      $protected->{b64} = JSON::false unless exists $protected->{b64};
      $protected->{crit} = ['b64'] unless exists $protected->{crit};
    }
    _check_jws_headers($protected, $header, $unencoded);
    _check_jws_crit($protected);
    _check_disjoint_headers('JWS', $protected, $header);
    my $encoded = encode_b64u(encode_json($protected));
    my $key = defined $signer->{keypass} ? [$signer->{key}, $signer->{keypass}] : $signer->{key};
    my $sig = _sign_jws($encoded, $signing_payload, $alg, $key);
    return "$encoded.$part.$sig" if $compact;
    my $entry = { protected => $encoded, signature => $sig };
    $entry->{header} = $header if keys %$header;
    push @signatures, $entry;
  }
  my $token = $general ? { signatures => \@signatures } : $signatures[0];
  $token->{payload} = $part unless $args{detached};
  return encode_json($token);
}

sub _verify_jws_entry {
  my ($entry, $protected, $header, $part, $args) = @_;
  my $alg = $header->{alg};
  croak "JWS: missing header 'alg'" unless $alg;
  _check_accepted('alg', $alg, $args->{accepted_alg});
  if ($alg eq 'none') {
    croak "JWS: alg 'none' not allowed" unless $args->{allow_none};
    croak "JWS: alg 'none' expects no signature" if length($entry->{signature});
    return;
  }
  croak "JWS: unsupported alg '$alg'" unless $alg =~ /\A$JWS_ALG\z/;
  my $key = _resolve_key('JWS', $header, $protected, $args);
  _check_jwk_constraints($key, $alg, 'JWS');
  croak "JWS: invalid signature" unless _verify_jws($entry->{protected}, $part, $entry->{signature}, $alg, $key);
}

sub _decode_jws {
  my ($token, %args) = @_;
  my $general = exists $token->{signatures};
  my $entries = $general ? $token->{signatures} : [$token];
  my $policy = exists $args{verify_signatures} ? $args{verify_signatures} : 'any';
  my %required;
  if ($general) {
    croak "JWS: ignore_signature is incompatible with General JSON" if $args{ignore_signature};
    if (ref($policy) eq 'ARRAY') {
      croak "JWS: required signers need 'kid_keys' without an overriding 'key'"
        unless exists $args{kid_keys} && !exists $args{key};
      croak "JWS: empty verify_signatures list" unless @$policy;
      for my $kid (@$policy) {
        croak "JWS: invalid or duplicate required key ID" if !defined($kid) || ref($kid) || $required{$kid}++;
      }
      $policy = 'required';
    }
    elsif (!defined($policy) || ref($policy) || $policy !~ /\A(?:any|all)\z/) {
      croak "JWS: verify_signatures must be 'any', 'all' or an array of key IDs";
    }
  }

  my $part = $token->{payload};
  my $unencoded = $args{unencoded_payload};
  my $detached = exists $args{detached_payload};
  my $payload;
  if ($detached) {
    $payload = $args{detached_payload};
    croak "JWS: detached_payload must be an octet string" unless defined $payload && !ref($payload);
    $payload = _payload_enc($payload);
    $part = $unencoded ? $payload : encode_b64u($payload);
  }

  # Check the whole envelope before short-circuiting 'any'. RFC 7797
  # section 3 requires the same effective b64 for every signature.
  my (@candidates, $zip);
  for my $entry (@$entries) {
    if ($general) {
      _prepare_json_headers('JWS', $entry, 'header');
      _check_b64u('protected', $entry->{protected});
      croak "JWS: invalid 'signature'" unless _is_json_string($entry->{signature});
    }
    my $protected = _b64u_to_hash($entry->{protected});
    croak "JWS: invalid header part" unless $protected;
    my $unprotected = $entry->{header};
    _check_disjoint_headers('JWS', $protected, $unprotected);
    _check_jws_headers($protected, $unprotected, $unencoded);
    _check_jws_crit($protected) unless $general;
    my $header = { %$unprotected, %$protected };
    if ($general) {
      croak "JWS: missing or invalid 'alg'" unless _is_json_string($header->{alg}) && length $header->{alg};
      croak "JWS: invalid 'kid'" if exists $header->{kid} && !_is_json_string($header->{kid});
      croak "JWS: inconsistent 'zip'" if @candidates && ($zip || '') ne ($protected->{zip} || '');
    }
    $zip = $protected->{zip};
    push @candidates, [$entry, $protected, $header];
  }

  if (exists $args{kid_keys} && !exists $args{key} && !$args{ignore_signature}
      && ($general || ($candidates[0][2]{alg} || '') ne 'none')) {
    $args{kid_keys} = _index_kid_keys($args{kid_keys});
  }
  my @verified;
  for my $candidate (@candidates) {
    my ($entry, $protected, $header) = @$candidate;
    if (!$general) {
      _verify_jws_entry(@$candidate, $part, \%args) unless $args{ignore_signature};
    }
    else {
      my $kid = $header->{kid};
      next if $policy eq 'required' && (!defined($kid) || !exists $required{$kid});
      my $valid = eval {
        _check_jws_crit($protected);
        croak "JWS: alg 'none' not allowed" if $header->{alg} eq 'none';
        _check_b64u('signature', $entry->{signature});
        _verify_jws_entry(@$candidate, $part, \%args);
        _verify_header($header, %args);
        1;
      };
      croak "JWS: signature verification failed" if !$valid && $policy eq 'all';
      next unless $valid;
      delete $required{$kid} if $policy eq 'required';
    }
    push @verified, $header;
    last if $policy eq 'any' || ($policy eq 'required' && !%required);
  }
  croak "JWS: required signatures missing or invalid" if %required;
  croak "JWS: no matching valid signature" unless @verified;

  $payload = $unencoded ? $part : decode_b64u($part) unless $detached;
  croak "JWS: invalid payload part" unless defined $payload;
  $payload = _payload_unzip($payload, $zip) if $zip;
  # Standalone JWS callers need the original octets unless they request JSON.
  $args{decode_payload} = 0 if ($unencoded || $detached) && !defined $args{decode_payload};
  $payload = _payload_dec($payload, $args{decode_payload});
  _verify_claims($payload, %args);
  _verify_header($verified[0], %args) unless $general;
  return ($policy eq 'any' ? $verified[0] : \@verified, $payload);
}

sub _check_general_args {
  my ($args) = @_;
  my $jws = exists $args->{signatures};
  croak "JWT: General JSON requires either 'signatures' or 'recipients'"
    if $jws == exists $args->{recipients};
  my $name = $jws ? 'signatures' : 'recipients';
  my $entries = $args->{$name};
  _check_entries($name, $entries);
  my @per_entry = qw(alg key keypass unprotected_headers);
  push @per_entry, 'extra_headers' if $jws;
  for my $arg (@per_entry) {
    croak "JWT: specify '$arg' inside '$name'" if exists $args->{$arg};
  }
  if ($jws) {
    croak "JWS: enc, aad and shared_unprotected_headers require JWE"
      if grep { exists $args->{$_} } qw(enc aad shared_unprotected_headers);
  }
  my %allowed = map { $_ => 1 } @per_entry;
  for my $entry (@$entries) {
    for my $arg (keys %$entry) {
      croak "JWT: unexpected '$arg' inside '$name'" unless $allowed{$arg};
    }
    my $alg = $entry->{alg};
    croak "JWT: missing 'alg' in '$name'" unless defined $alg && !ref($alg);
    croak "JWT: unexpected alg '$alg' in '$name'"
      unless $jws ? $alg =~ /\A$JWS_ALG\z/ : $alg =~ /\A$JWE_ALG\z/;
    croak "JWE: '$alg' requires a single recipient"
      if !$jws && @$entries > 1 && ($alg eq 'dir' || $alg eq 'ECDH-ES');
  }
}

sub encode_jwt {
  my %args = @_;
  croak "JWS: use 'detached' to encode a detached payload" if exists $args{detached_payload};
  $args{serialization} ||= 'compact';
  my $ser = $args{serialization};
  if ($ser eq 'general') {
    _check_general_args(\%args);
    return _encode_jws(%args) if exists $args{signatures};
  }
  else {
    croak "JWT: 'signatures' and 'recipients' require general serialization"
      if exists $args{signatures} || exists $args{recipients};
    croak "JWT: missing 'alg'" unless $args{alg};
    my $jws = $args{alg} eq 'none' || $args{alg} =~ /\A$JWS_ALG\z/;
    croak "JWT: unexpected alg '$args{alg}'" unless $jws || $args{alg} =~ /\A$JWE_ALG\z/;
    if ($ser eq 'compact') {
      my @invalid = $jws ? 'unprotected_headers' : qw(unprotected_headers shared_unprotected_headers aad);
      for my $name (@invalid) {
        croak "JWT: cannot use '$name' with compact serialization" if defined $args{$name};
      }
    }
    elsif ($ser ne 'flattened') {
      my $what = $jws ? 'JWS' : 'JWE';
      croak "JWT: unsupported $what serialization '$ser'";
    }
    return _encode_jws(%args) if $jws;
  }
  croak "JWE: detached and unencoded payloads require JWS" if $args{detached} || $args{unencoded_payload};
  return _encode_jwe(%args);
}

sub _decode_json {
  my ($token, %args) = @_;
  my $jws = exists $token->{signatures};
  my $jwe = exists $token->{recipients};
  my $general = ($args{serialization} || '') eq 'general' || exists $args{verify_signatures};
  if ($jws || $jwe) {
    croak "JWT: General JSON requires explicit opt-in" unless $general;
    croak "JWT: ambiguous General JSON serialization" if $jws && $jwe;
    my @invalid = $jws ? qw(protected header signature ciphertext encrypted_key iv tag aad unprotected)
                       : qw(header encrypted_key signature payload);
    croak "JWT: mixed General and flattened JSON members" if grep { exists $token->{$_} } @invalid;
    my $name = $jws ? 'signatures' : 'recipients';
    _check_entries($name, $token->{$name});
  }
  elsif ($general) {
    croak "JWT: expected General JSON serialization";
  }

  if ($jws || exists $token->{payload} || exists $token->{signature}) {
    unless ($jws) {
      _prepare_json_headers('JWS', $token, 'header');
      croak "JWS: invalid 'signature'" if !$args{ignore_signature} && (!defined $token->{signature} || ref $token->{signature});
    }
    if (exists $token->{payload}) {
      croak "JWS: detached_payload conflicts with inline payload" if exists $args{detached_payload};
      croak "JWS: invalid 'payload'" unless _is_json_string($token->{payload});
      if ($args{unencoded_payload}) {
        _check_jws_text($token->{payload});
        utf8::encode($token->{payload});
      }
      elsif ($jws) {
        _check_b64u('payload', $token->{payload});
      }
    }
    elsif (!exists $args{detached_payload}) {
      croak "JWS: missing detached_payload";
    }
    return _decode_jws($token, %args);
  }
  if ($jwe || defined $token->{ciphertext}) {
    croak "JWE: verify_signatures requires General JWS" if exists $args{verify_signatures};
    _prepare_json_headers('JWE', $token, 'header', 'unprotected') unless $jwe;
    return _decode_jwe($token, %args);
  }
  croak "JWT: unsupported JWS/JWT JSON Serialization";
}

sub decode_jwt {
  my %args = @_;
  my ($header, $payload);
  croak "JWT: missing token" unless $args{token};
  croak "JWS: use 'detached_payload' to decode a detached payload" if exists $args{detached};
  my $token_re = $args{tolerate_padding} ? $TOKEN_RE_PADDING : $TOKEN_RE_STRICT;
  $token_re = $JWS_UNENCODED_RE if $args{unencoded_payload};
  if ($args{token} =~ $token_re) {
    croak "JWT: expected General JSON serialization"
      if ($args{serialization} || '') eq 'general' || exists $args{verify_signatures};
    if (defined($5) && length($5) > 0) {
      ($header, $payload) = _decode_jwe({ protected => $1, encrypted_key => $2, iv => $3,
                                         ciphertext => $4, tag => $5, header => {}, unprotected => {} }, %args);
    }
    else {
      my ($protected, $part, $sig) = ($1, $2, $3);
      croak "JWS: detached_payload requires an empty payload segment"
        if exists $args{detached_payload} && $args{token} !~ /\A[^.]+\.\./;
      if ($args{unencoded_payload} && !$args{tolerate_padding}) {
        $protected =~ s/=+\z//;
        $sig =~ s/=+\z//;
      }
      ($header, $payload) = _decode_jws({ protected => $protected, payload => $part,
                                         signature => $sig, header => {} }, %args);
    }
  }
  elsif ($args{token} =~ /^\s*\{.*?\}\s*$/s) {
    ($header, $payload) = _decode_json(decode_json($args{token}), %args);
  }
  else {
    croak "JWT: invalid token format";
  }
  return ($header, $payload) if $args{decode_header};
  return $payload;
}

1;

#### URLs
# https://metacpan.org/pod/JSON::WebToken
# https://metacpan.org/pod/Mojo::JWT
# https://bitbucket.org/b_c/jose4j/wiki/JWE%20Examples
# https://bitbucket.org/b_c/jose4j/wiki/JWS%20Examples
# https://github.com/dvsekhvalnov/jose-jwt/tree/master/JWT/jwe
# https://github.com/progrium/ruby-jwt
# https://github.com/jpadilla/pyjwt/

=pod

=head1 NAME

Crypt::JWT - JSON Web Token (JWT, JWS, JWE) as defined by RFC7519, RFC7515, RFC7516

=head1 SYNOPSIS

   # encoding
   use Crypt::JWT qw(encode_jwt);
   my $jws_token = encode_jwt(payload=>$data, alg=>'HS256', key=>'secret');
   my $jwe_token = encode_jwt(payload=>$data, alg=>'PBES2-HS256+A128KW', enc=>'A128GCM', key=>'secret');

   # decoding
   use Crypt::JWT qw(decode_jwt);
   my $data1 = decode_jwt(token=>$jws_token, key=>'secret');
   my $data2 = decode_jwt(token=>$jwe_token, key=>'secret');

=head1 DESCRIPTION

Implements B<JSON Web Token (JWT)> - L<https://tools.ietf.org/html/rfc7519>.
The implementation covers not only B<JSON Web Signature (JWS)> - L<https://tools.ietf.org/html/rfc7515>,
but also B<JSON Web Encryption (JWE)> - L<https://tools.ietf.org/html/rfc7516>.

The module implements all algorithms defined in L<https://tools.ietf.org/html/rfc7518> - B<JSON Web Algorithms (JWA)>.

This module supports compact, flattened JSON and General JSON serialization
for JWS and JWE. General JSON supports multiple signatures on one payload
or multiple recipients of one encrypted message. JWTs as defined by
L<RFC 7519 section 3|https://www.rfc-editor.org/rfc/rfc7519.html#section-3>
use compact serialization.

For each JSON signature or recipient, a header parameter name may appear in only one
of C<protected>, C<header> or (for JWE) C<unprotected>. Both C<encode_jwt>
and C<decode_jwt> reject duplicate names even when the values are identical.

JWTs require base64url-encoded payloads as specified in
L<RFC 7797 section 7|https://www.rfc-editor.org/rfc/rfc7797.html#section-7>.
For standalone JWS, C<encode_jwt> and C<decode_jwt> also support detached
and unencoded payloads. Both functions reject C<b64=false> by default.
The only supported JWS critical extension is C<b64>. Both C<b64> and
C<crit> must be protected.

For JWE, both functions reject C<crit> because Crypt::JWT supports no critical
JWE extensions. The C<zip> parameter must be in the protected header.

=head1 EXPORT

Nothing is exported by default.

You can export selected functions:

  use Crypt::JWT qw(decode_jwt encode_jwt);

Or all of them at once:

  use Crypt::JWT ':all';

=head1 FUNCTIONS

=head2 decode_jwt

 my $data              = decode_jwt(%named_args);
 my ($header, $data)   = decode_jwt(%named_args, decode_header=>1);

Returns the decoded payload (in scalar context) or the decoded header
followed by the decoded payload (when C<decode_header =E<gt> 1>). Croaks
on any verification, decryption, or claim-check failure.

L<RFC 7519 sections 4.1.4-4.1.6|https://www.rfc-editor.org/rfc/rfc7519.html#section-4.1.4>
require JSON numbers for C<exp>, C<nbf> and C<iat>. For backward compatibility,
C<decode_jwt> also accepts quoted non-negative decimal timestamps such as
C<"1700000000"> and C<"1700000000.5">. It treats JSON C<null> as an absent
claim, so validation succeeds for an optional timestamp and fails for a
required one.

Named arguments:

=over

=item token

Mandatory. The serialized JWS or JWE token as a string. By default, compact
(C<.>-separated, 3 segments for JWS / 5 for JWE) and flattened JSON
serializations are accepted. To require General JSON, pass
C<serialization =E<gt> 'general'>. To require General JWS specifically,
pass L</verify_signatures>. Either option rejects compact and flattened input.

JSON JWS and JWE can omit C<protected> when the unprotected headers
supply the required parameters. A JSON JWS can carry C<alg> in C<header>
even when C<protected> is present. Use L</accepted_alg> to restrict the
algorithms you accept. The JWE C<zip> parameter must appear in C<protected>.

 ### JWS compact (3 segments)
 $t = "eyJhbGciOiJIUzI1NiJ9.dGVzdA.ujBihtLSr66CEWqN74SpLUkv28lra_CeHnxLmLNp4Jo";
 my $data = decode_jwt(token=>$t, key=>$k);

 ### JWE compact (5 segments)
 $t = "eyJlbmMiOiJBMTI4R0NNIiwiYWxnIjoiQTEyOEtXIn0.UusxEbzhGkORxTRq0xkFKhvzPrXb9smw.VGfOuq0Fxt6TsdqLZUpnxw.JajIQQ.pkKZ7MHS0XjyGmRsqgom6w";
 my $data = decode_jwt(token=>$t, key=>$k);

=item key

A key used for token decryption (JWE) or token signature validation (JWS).
The value depends on the C<alg> token header value.

B<Since: 0.038> B<SECURITY:> how the C<key> argument is shaped matters.

=over

=item *

A bare scalar (e.g. C<'secret'>) is always interpreted as a raw octet
string (HMAC secret, AES key, etc.).

=item *

PEM, DER, and JWK-JSON key material B<must> be passed as a SCALAR ref
(C<\$pem>) or as an appropriate key object - never as a bare string.

=item *

If a public-key string is mistakenly passed as a bare scalar and
C<accepted_alg> is not set, an attacker who flips the token's C<alg> to
C<HS*> can forge a signature using the public-key bytes as the HMAC
secret (the so-called "alg confusion" attack).

=item *

For defense in depth, B<always> pin the algorithm with C<accepted_alg>.

=back

Overview of supported keys:

 JWS alg header      key value
 ------------------  ----------------------------------
 none                no key required
 HS256               string (raw octets) of any length (or perl HASH ref with JWK, kty=>'oct')
 HS384               same as HS256
 HS512               same as HS256
 RS256               public RSA key, perl HASH ref with JWK key structure,
                     a reference to SCALAR string with PEM or DER or JSON/JWK data,
                     object: Crypt::PK::RSA, Crypt::OpenSSL::RSA, Crypt::X509 or Crypt::OpenSSL::X509
 RS384               public RSA key, see RS256
 RS512               public RSA key, see RS256
 PS256               public RSA key, see RS256
 PS384               public RSA key, see RS256
 PS512               public RSA key, see RS256
 ES256               public ECC key, perl HASH ref with JWK key structure,
                     a reference to SCALAR string with PEM or DER or JSON/JWK data,
                     an instance of Crypt::PK::ECC
 ES256K              public ECC key, see ES256
 ES384               public ECC key, see ES256
 ES512               public ECC key, see ES256
 Ed25519             public Ed25519 key
 Ed448               public Ed448 key
 EdDSA               public Ed25519 or Ed448 key

 JWE alg header      key value
 ------------------  ----------------------------------
 dir                 string (raw octets) or perl HASH ref with JWK, kty=>'oct', length depends on 'enc' algorithm
 A128KW              string (raw octets) 16 bytes (or perl HASH ref with JWK, kty=>'oct')
 A192KW              string (raw octets) 24 bytes (or perl HASH ref with JWK, kty=>'oct')
 A256KW              string (raw octets) 32 bytes (or perl HASH ref with JWK, kty=>'oct')
 A128GCMKW           string (raw octets) 16 bytes (or perl HASH ref with JWK, kty=>'oct')
 A192GCMKW           string (raw octets) 24 bytes (or perl HASH ref with JWK, kty=>'oct')
 A256GCMKW           string (raw octets) 32 bytes (or perl HASH ref with JWK, kty=>'oct')
 PBES2-HS256+A128KW  string (raw octets) of any length (or perl HASH ref with JWK, kty=>'oct')
 PBES2-HS384+A192KW  string (raw octets) of any length (or perl HASH ref with JWK, kty=>'oct')
 PBES2-HS512+A256KW  string (raw octets) of any length (or perl HASH ref with JWK, kty=>'oct')
 RSA-OAEP            private RSA key, perl HASH ref with JWK key structure,
                     a reference to SCALAR string with PEM or DER or JSON/JWK data,
                     an instance of Crypt::PK::RSA or Crypt::OpenSSL::RSA
 RSA-OAEP-256        private RSA key, see RSA-OAEP
 RSA-OAEP-384        private RSA key, see RSA-OAEP
 RSA-OAEP-512        private RSA key, see RSA-OAEP
 RSA1_5              private RSA key, see RSA-OAEP
 ECDH-ES             private ECC, X25519 or X448 key, perl HASH ref with JWK key structure,
                     a reference to SCALAR string with PEM or DER or JSON/JWK data,
                     an instance of Crypt::PK::ECC, Crypt::PK::X25519 or Crypt::PK::X448
 ECDH-ES+A128KW      private key, see ECDH-ES
 ECDH-ES+A192KW      private key, see ECDH-ES
 ECDH-ES+A256KW      private key, see ECDH-ES

Example using the key from C<jwk> token header:

 my $data = decode_jwt(token=>$t, key_from_jwk_header=>1);
 my ($header, $data) = decode_jwt(token=>$t, decode_header=>1, key_from_jwk_header=>1);

Examples with raw octet keys:

 #string
 my $data = decode_jwt(token=>$t, key=>'secretkey');
 #binary key
 my $data = decode_jwt(token=>$t, key=>pack("H*", "788A6E38F36B7596EF6A669E94"));
 #perl HASH ref with JWK structure (key type 'oct')
 my $data = decode_jwt(token=>$t, key=>{kty=>'oct', k=>"GawgguFyGrWKav7AX4VKUg"});

Examples with RSA keys:

 my $pem_key_string = <<'EOF';
 -----BEGIN PRIVATE KEY-----
 MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQCoVm/Sl5r+Ofky
 jioRSZK26GW6WyjyfWKddsSi13/NOtCn0rRErSF/u3QrgGMpWFqKohqbi1VVC+SZ
 ...
 8c1vm2YFafgdkSk9Qd1oU2Fv1aOQy4VovOFzJ3CcR+2r7cbRfcpLGnintHtp9yek
 02p+d5g4OChfFNDhDtnIqjvY
 -----END PRIVATE KEY-----
 EOF

 my $jwk_key_json_string = '{"kty":"RSA","n":"0vx7agoebG...L6tSoc_BJECP","e":"AQAB"}';

 #a reference to SCALAR string with PEM or DER or JSON/JWK data,
 my $data = decode_jwt(token=>$t, key=>\$pem_key_string);
 my $data = decode_jwt(token=>$t, key=>\$der_key_string);
 my $data = decode_jwt(token=>$t, key=>\$jwk_key_json_string);

 #instance of Crypt::PK::RSA
 my $data = decode_jwt(token=>$t, key=>Crypt::PK::RSA->new('keyfile.pem'));
 my $data = decode_jwt(token=>$t, key=>Crypt::PK::RSA->new(\$pem_key_string));

 #instance of Crypt::OpenSSL::RSA
 my $data = decode_jwt(token=>$t, key=>Crypt::OpenSSL::RSA->new_private_key($pem_key_string));

 #instance of Crypt::X509 (public key only)
 my $data = decode_jwt(token=>$t, key=>Crypt::X509->new(cert=>$cert));

 #instance of Crypt::OpenSSL::X509 (public key only)
 my $data = decode_jwt(token=>$t, key=>Crypt::OpenSSL::X509->new_from_file('cert.pem'));
 my $data = decode_jwt(token=>$t, key=>Crypt::OpenSSL::X509->new_from_string($cert));

 #perl HASH ref with JWK structure (key type 'RSA')
 my $rsa_priv = {
   kty => "RSA",
   n   => "0vx7agoebGcQSuuPiLJXZpt...eZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
   e   => "AQAB",
   d   => "X4cTteJY_gn4FYPsXB8rdXi...FLN5EEaG6RoVH-HLKD9Mdx5ooGURknhnrRwUkC7h5fJLMWbFAKLWY2v7B6NqSzUvx0_YSf",
   p   => "83i-7IvMGXoMXCskv73TKr8...Z27zvoj6pbUQyLPBQxtPnwD20-60eTmD2ujMt5PoMrm8RmNhVWtjjMmMjOpSicFHjXOuVI",
   q   => "3dfOR9cuYq-0S-mkFLzgItg...q3hWeMuG0ouqnb3obLyuqjVZQ1dIrdgTnCdYzBcOW5r37AFXjift_NGiovonzhKpoVVS78",
   dp  => "G4sPXkc6Ya9y8oJW9_ILj4...zi_H7TkS8x5SdX3oE0oiYwxIiemTAu0UOa5pgFGyJ4c8t2VF40XRugKTP8akhFo5tA77Qe",
   dq  => "s9lAH9fggBsoFR8Oac2R_E...T2kGOhvIllTE1efA6huUvMfBcpn8lqW6vzzYY5SSF7pMd_agI3G8IbpBUb0JiraRNUfLhc",
   qi  => "GyM_p6JrXySiz1toFgKbWV...4ypu9bMWx3QJBfm0FoYzUIZEVEcOqwmRN81oDAaaBk0KWGDjJHDdDmFW3AN7I-pux_mHZG",
 };
 my $data = decode_jwt(token=>$t, key=>$rsa_priv);

Examples with ECC keys:

 my $pem_key_string = <<'EOF';
 -----BEGIN EC PRIVATE KEY-----
 MHcCAQEEIBG1c3z52T8XwMsahGVdOZWgKCQJfv+l7djuJjgetdbDoAoGCCqGSM49
 AwEHoUQDQgAEoBUyo8CQAFPeYPvv78ylh5MwFZjTCLQeb042TjiMJxG+9DLFmRSM
 lBQ9T/RsLLc+PmpB1+7yPAR+oR5gZn3kJQ==
 -----END EC PRIVATE KEY-----
 EOF

 my $jwk_key_json_string = '{"kty":"EC","crv":"P-256","x":"MKB..7D4","y":"4Et..FyM"}';

 #a reference to SCALAR string with PEM or DER or JSON/JWK data,
 my $data = decode_jwt(token=>$t, key=>\$pem_key_string);
 my $data = decode_jwt(token=>$t, key=>\$der_key_string);
 my $data = decode_jwt(token=>$t, key=>\$jwk_key_json_string);

 #instance of Crypt::PK::ECC
 my $data = decode_jwt(token=>$t, key=>Crypt::PK::ECC->new('keyfile.pem'));
 my $data = decode_jwt(token=>$t, key=>Crypt::PK::ECC->new(\$pem_key_string));

 #perl HASH ref with JWK structure (key type 'EC')
 my $ecc_priv = {
   kty => "EC",
   crv => "P-256",
   x   => "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4",
   y   => "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM",
   d   => "870MB6gfuTJ4HtUnUvYMyJpr5eUZNP4Bk43bVdj3eAE",
 };
 my $data = decode_jwt(token=>$t, key=>$ecc_priv);

=item keypass

Optional. When the C<key> parameter is an encrypted private RSA or ECC
key (PEM/DER), this parameter holds the password used to decrypt it.

=item kid_keys

This parameter can be either a JWK Set JSON string (see RFC7517) or a perl HASH ref with JWK Set structure like this:

  my $keylist = {
    keys => [
      { kid=>"key1", kty=>"oct", k=>"GawgguFyGrWKav7AX4VKUg" },
      { kid=>"key2", kty=>"oct", k=>"ulxLGy4XqhbpkR5ObGh1gX" },
    ]
  };
  my $payload = decode_jwt(token=>$t, kid_keys=>$keylist);

You can use L<Crypt::PK::RSA/"export_key_jwk"> to generate a JWK for RSA:

  my $pubkey = Crypt::PK::RSA->new('rs256-4096-public.pem');
  my $jwk_hash = $pubkey->export_key_jwk('public', 1);
  $jwk_hash->{kid} = 'key1';
  my $keylist = {
    keys => [
      $jwk_hash,
    ]
  };

The structure described above is used e.g. by L<https://www.googleapis.com/oauth2/v2/certs>

  use Mojo::UserAgent;
  my $ua = Mojo::UserAgent->new;
  my $google_keys = $ua->get('https://www.googleapis.com/oauth2/v2/certs')->result->json;
  my $payload = decode_jwt(token => $t, kid_keys => $google_keys);

B<Since: 0.019> An alternative structure (used e.g. by L<https://www.googleapis.com/oauth2/v1/certs>) is also accepted:

  use LWP::Simple;
  my $google_certs = get('https://www.googleapis.com/oauth2/v1/certs');
  my $payload = decode_jwt(token => $t, kid_keys => $google_certs);

When the token header contains a C<kid> item, the corresponding key is looked up in the C<kid_keys> list and used for token
decoding (you do not need to pass the explicit key via the C<key> parameter). Add a C<kid> header on the encode side via L</extra_headers>.

For JSON JWE, C<kid_keys> lookup uses the combined JOSE header. The C<kid> and C<alg> parameters
can each appear in C<protected>, C<header> (per-recipient) or C<unprotected> (shared).

B<INCOMPATIBLE CHANGE Since: 0.023> When C<kid_keys> is specified, decoding croaks if the token header does not contain a C<kid> value or
if the C<kid> was not found in C<kid_keys>. In General JSON, lookup applies
separately to each signature or recipient. A missing key makes that entry
unavailable. The key set itself must still pass all validation checks.

=item verify_signatures

B<Since: 0.040> Require General JWS JSON serialization and choose a verification
policy (L<RFC 7515 section 5.2|https://www.rfc-editor.org/rfc/rfc7515.html#section-5.2>).

=over

=item C<'any'>

Accept the first signature that verifies with an allowed algorithm, a
matching key and the requested header checks. This is the default for
General JWS when C<serialization =E<gt> 'general'> is set.

=item C<'all'>

Every supplied signature must verify. Since a signature can be removed
without invalidating the others, this does not establish who must sign.

=item Array reference of required key IDs

Require at least one valid signature for each listed key ID. Supply a
nonempty list of unique IDs and a trusted C<kid_keys> mapping. Use distinct
keys for independent signers. An explicit C<key> cannot override this lookup.
Other signatures need not verify.

=back

 my ($headers, $payload) = decode_jwt(
   token => $jws, kid_keys => $trusted_keys, accepted_alg => ['RS256', 'ES256'],
   verify_signatures => ['alice', 'bob'], decode_header => 1,
 );

General JWS checks the structure and header consistency of all entries
before applying the policy. A malformed C<crit> list rejects the entire
message. A well-formed list containing an unsupported critical extension
disqualifies only that signature. C<none> never counts as a valid signature and
C<ignore_signature> is unavailable. Payload decoding and claim checks run
once after the signature policy succeeds.

=item key_from_jwk_header

B<Since: 0.023>

C<1> - use C<jwk> header value for validating JWS signature if neither C<key> nor C<kid_keys> specified, B<BEWARE: DANGEROUS, INSECURE.>

C<0> (default) - ignore C<jwk> header value when validating JWS signature

The protected C<jwk> header must contain an RSA, ECDSA, Ed25519 or Ed448 public key.
B<Since: 0.040> an embedded C<OKP> key can verify C<Ed25519> or C<Ed448>
signatures when C<crv> matches the algorithm. For C<EdDSA>, C<crv> selects
either Ed25519 or Ed448.

The sender supplies the embedded key. Verify that the key belongs to the
expected signer before trusting the claims (L<RFC 7515 section 10.3|https://www.rfc-editor.org/rfc/rfc7515.html#section-10.3>).

=item allow_none

C<1> - accept JWS tokens with C<none> 'alg' header value (which means that token has no signature), B<BEWARE: DANGEROUS, INSECURE.>

C<0> (default) - do not allow JWS with C<none> 'alg' header value

=item ignore_signature

C<1> - do not check signature on JWS tokens, B<BEWARE: DANGEROUS, INSECURE.>

C<0> (default) - check signature on JWS tokens

=item accepted_alg

B<Since: 0.038> B<SECURITY:> strongly recommended. Pinning C<accepted_alg> to
the algorithm (or family) you actually expect prevents "alg confusion"
attacks where a forged token swaps the C<alg> header to a different family
- see the SECURITY note under C<key>.

Accepted value types:

=over

=item *

C<undef> (default) - accept all C<alg> algorithms except C<none> (for accepting C<none> use C<allow_none>)

=item *

Scalar string - the single accepted C<alg> name

=item *

ARRAY ref - list of accepted C<alg> names

=item *

C<Regexp> - the C<alg> value must match this regexp

=back

Example:

  my $payload = decode_jwt(token=>$t, key=>$k, accepted_alg=>'HS256');
  my $payload = decode_jwt(token=>$t, key=>$k, accepted_alg=>['HS256','HS384']);
  my $payload = decode_jwt(token=>$t, key=>$k, accepted_alg=>qr/^HS(256|384|512)$/);

B<INCOMPATIBLE CHANGE Since: 0.038> Any other argument type (HASH ref,
CODE ref, GLOB ref, etc.) now croaks at decode time; previously such typos
silently became no-ops on the JWE side.

=item accepted_enc

JWE only. Restricts which content-encryption algorithms are accepted.

Accepted value types (same shape as L</accepted_alg>):

=over

=item *

C<undef> (default) - accept all C<enc> algorithms

=item *

Scalar string - the single accepted C<enc> name

=item *

ARRAY ref - list of accepted C<enc> names

=item *

C<Regexp> - the C<enc> value must match this regexp

=back

Example:

  my $payload = decode_jwt(token=>$t, key=>$k, accepted_enc=>'A192GCM');
  my $payload = decode_jwt(token=>$t, key=>$k, accepted_enc=>['A192GCM','A256GCM']);
  my $payload = decode_jwt(token=>$t, key=>$k, accepted_enc=>qr/^A(128|192|256)GCM$/);

=item detached_payload

B<Since: 0.040> Supply the exact external payload octets for a detached JWS
(L<RFC 7515 Appendix F|https://www.rfc-editor.org/rfc/rfc7515.html#appendix-F>).
Pass the original bytes even when the signature uses base64url encoding.
The compact middle segment must be empty. A JSON JWS must omit
C<payload> entirely. An empty external string is valid.

 my $bytes = decode_jwt(token => $jws, key => $key, accepted_alg => 'HS256',
                        detached_payload => $content);

=item unencoded_payload

B<Since: 0.040> Set to C<1> to require a standalone JWS with protected
C<b64=false> and C<crit=["b64"]>. The default rejects this encoding.
Use the same setting as the signer, independently of whether the payload
is detached. Do not enable this option for JWTs.

 my $bytes = decode_jwt(token => $jws, key => $key, accepted_alg => 'HS256',
                        unencoded_payload => 1, detached_payload => $content);

=item decode_payload

C<0> - do not decode payload, return it as a raw string (octets).

C<1> - decode payload from JSON string, return it as perl hash ref (or array ref) - decode_json failure means fatal error (croak).

C<undef> (default) - if possible decode payload from JSON string, if decode_json fails return payload as a raw string (octets).
With C<detached_payload> or C<unencoded_payload =E<gt> 1>, the default is
to return octets. Set C<decode_payload =E<gt> 1> to parse JSON explicitly.

=item decode_header

C<0> (default) - C<decode_jwt> returns just the decoded payload (scalar
context).

C<1> - C<decode_jwt> returns C<($header, $payload)>; useful when you need
to inspect the JWT header (e.g. C<alg>, C<kid>, C<typ>).

 my $payload            = decode_jwt(token=>$t, key=>$k);
 my ($header, $payload) = decode_jwt(token=>$t, key=>$k, decode_header=>1);

For General JWS, C<any> returns the first successful signature's merged
header. C<all> and required key IDs return an array reference of verified
headers in message order, one per required ID when a list is supplied.
For General JWE, the header combines the shared headers with those of the
first recipient whose key authenticates and decrypts the message.
Unprotected fields, including recipient C<kid> values, are hints and do
not prove identity.

=item verify_iss

B<INCOMPATIBLE CHANGE Since: 0.024> If C<verify_iss> is specified and the
C<iss> (Issuer) claim is completely missing, verification fails.

C<CODE ref> - subroutine (with 'iss' claim value passed as argument) should return C<true> otherwise verification fails

C<Regexp ref> - 'iss' claim value has to match given regexp otherwise verification fails

C<Scalar> - 'iss' claim value has to be equal to given string. B<Since: 0.029>

C<undef> (default) - do not verify 'iss' claim

=item verify_aud

B<INCOMPATIBLE CHANGE Since: 0.024> If C<verify_aud> is specified and the
C<aud> (Audience) claim is completely missing, verification fails.

C<CODE ref> - subroutine (with 'aud' claim value passed as argument) should return C<true> otherwise verification fails

C<Regexp ref> - 'aud' claim value has to match given regexp otherwise verification fails

C<Scalar> - 'aud' claim value has to be equal to given string. B<Since: 0.029>

C<undef> (default) - do not verify 'aud' claim

B<Since: 0.036> The C<aud> claim may also be an array of strings. The
check succeeds if at least one array element matches; the configured check
(CODE, Regexp, Scalar) is applied individually to each element.

=item verify_sub

B<INCOMPATIBLE CHANGE Since: 0.024> If C<verify_sub> is specified and the
C<sub> (Subject) claim is completely missing, verification fails.

C<CODE ref> - subroutine (with 'sub' claim value passed as argument) should return C<true> otherwise verification fails

C<Regexp ref> - 'sub' claim value has to match given regexp otherwise verification fails

C<Scalar> - 'sub' claim value has to be equal to given string. B<Since: 0.029>

C<undef> (default) - do not verify 'sub' claim

=item verify_jti

B<INCOMPATIBLE CHANGE Since: 0.024> If C<verify_jti> is specified and the
C<jti> (JWT ID) claim is completely missing, verification fails.

C<CODE ref> - subroutine (with 'jti' claim value passed as argument) should return C<true> otherwise verification fails

C<Regexp ref> - 'jti' claim value has to match given regexp otherwise verification fails

C<Scalar> - 'jti' claim value has to be equal to given string. B<Since: 0.029>

C<undef> (default) - do not verify 'jti' claim

=item verify_claims

B<Since: 0.039> HASH ref with checks of other claims (e.g. C<nonce>, C<azp>):

 verify_claims => { nonce => $expected, azp => qr/^client/, amr => sub { ... } }

Each check (CODE ref, Regexp ref or Scalar) works like C<verify_jti>; if
the claim is missing or the check is C<undef>, verification fails. Claims
having their own C<verify_XXX> option are not allowed here.

=item verify_iat

B<NOTE:> C<verify_iat> is asymmetric with C<verify_nbf>/C<verify_exp>.
Omitting the key entirely (the true default) means "no iat check".
Passing C<verify_iat =E<gt> undef> is B<not> the same as omitting it - it
explicitly enables the present-but-must-be-valid check below.

C<undef> - "validate-if-present" mode: if the payload contains an 'iat'
claim it must not be in the future (modulo C<leeway>), otherwise
verification croaks; if 'iat' is absent, no error is raised. Useful when
you want to honor an issuer's 'iat' when they provide one but not insist
on it being there.

C<0> - ignore 'iat' claim (same as omitting the key)

C<1> - require valid 'iat' claim: payload must contain 'iat' and it must
not be in the future (modulo C<leeway>); croaks otherwise.

If the C<verify_iat> key is not passed at all, no iat check is performed
regardless of whether the payload contains an 'iat' claim.

=item verify_nbf

C<undef> (default) - Not Before 'nbf' claim must be valid if present

C<0> - ignore 'nbf' claim

C<1> - require valid 'nbf' claim

=item verify_exp

C<undef> (default) - Expiration Time 'exp' claim must be valid if present

C<0> - ignore 'exp' claim

C<1> - require valid 'exp' claim

=item leeway

Tolerance in seconds related to C<verify_exp>, C<verify_nbf> and C<verify_iat>. Default is C<0>.

=item ignore_claims

C<1> - do not check claims (iat, exp, nbf, iss, aud, sub, jti, verify_claims), B<BEWARE: DANGEROUS, INSECURE.>

C<0> (default) - check claims

=item verify_typ

B<Since: 0.036>

C<CODE ref> - the subroutine receives the original C<typ> value and must return a true value.

C<Regexp ref> - the original C<typ> value must match the regular expression.

C<Scalar> - C<typ> must be a JSON string. Since 0.040, C<decode_jwt> lowercases
both strings for comparison and adds C<application/> to each value that has
no slash. For example, C<verify_typ =E<gt> 'JWT'> accepts C<jwt> and
C<application/JWT>. Use C<verify_typ =E<gt> qr/\AJWT\z/> for an exact match.

C<undef> (default) - do not verify 'typ' header parameter

=item tolerate_padding

B<Since: 0.037> (semantics clarified B<Since: 0.038>). Both modes accept tokens whose segments include trailing C<=> Base64 padding
characters (which are not produced by spec-compliant encoders); they differ
only in what gets fed to the signature check.

C<0> (default) - strip C<=> padding from each segment B<before> computing
the signature input. Compatible with the strict RFC 7515 producer (no
padding signed). If the producer signed the I<padded> form, signature
verification will fail in this mode.

C<1> - keep C<=> padding as part of the signature input. Required to verify
tokens produced by libraries (some Java implementations) that include
padding in the bytes that were signed.

=back

=head2 encode_jwt

 my $token = encode_jwt(%named_args);

Returns the serialized token as a string. The default is compact serialization
with three or five C<.>-separated segments. C<flattened> and C<general>
produce a JSON object.
Croaks on bad arguments or unsupported algorithm combinations.

Named arguments:

=over

=item payload

Mandatory. Accepts a string (raw bytes), a HASH ref, or an ARRAY ref.
HASH ref and ARRAY ref payloads are serialized as JSON strings; string
payloads are passed through verbatim.

 my $token = encode_jwt(payload=>"any raw data",  key=>$k, alg=>'HS256');
 my $token = encode_jwt(payload=>{a=>1, b=>2},    key=>$k, alg=>'HS256');
 my $token = encode_jwt(payload=>[11,22,33,44],   key=>$k, alg=>'HS256');

=item detached

B<Since: 0.040> Set to C<1> to sign the full JWS payload and omit it from the
result. Compact serialization produces C<header..signature>. JSON serialization
omits the C<payload> member. The signing input still uses base64url by default.
Send the exact payload bytes separately, after any serialization or compression.

 my $jws = encode_jwt(alg => 'HS256', key => $key, payload => $content,
                      detached => 1);

=item unencoded_payload

B<Since: 0.040> Set to C<1> for a standalone JWS that signs the payload
octets directly (L<RFC 7797|https://www.rfc-editor.org/rfc/rfc7797.html>).
This adds C<b64=false> and C<crit=["b64"]> to the protected header.
JWTs cannot use this option.

An inline compact payload may contain printable ASCII, including spaces,
except for a period. An inline JSON payload must be valid UTF-8
representing assigned Unicode characters. Use C<detached =E<gt> 1> for
arbitrary bytes, including binary data and periods.

 my $jws = encode_jwt(alg => 'HS256', key => $key, payload => $content,
                      unencoded_payload => 1, detached => 1);

=item alg

The 'alg' header value is mandatory for both JWE and JWS tokens.

Supported JWE 'alg' algorithms:

 dir
 A128KW
 A192KW
 A256KW
 A128GCMKW
 A192GCMKW
 A256GCMKW
 PBES2-HS256+A128KW
 PBES2-HS384+A192KW
 PBES2-HS512+A256KW
 RSA-OAEP
 RSA-OAEP-256
 RSA-OAEP-384
 RSA-OAEP-512
 RSA1_5
 ECDH-ES+A128KW
 ECDH-ES+A192KW
 ECDH-ES+A256KW
 ECDH-ES

B<Since: 0.040> All four ECDH-ES algorithms accept X448 keys
(C<kty=OKP>, C<crv=X448>) as specified in RFC 8037 section 3.2.

Supported JWS algorithms:

 none   ...  no integrity (NOTE: disabled by default)
 HS256  ...  HMAC+SHA256 integrity
 HS384  ...  HMAC+SHA384 integrity
 HS512  ...  HMAC+SHA512 integrity
 RS256  ...  RSA+PKCS1-V1_5 + SHA256 signature
 RS384  ...  RSA+PKCS1-V1_5 + SHA384 signature
 RS512  ...  RSA+PKCS1-V1_5 + SHA512 signature
 PS256  ...  RSA+PSS + SHA256 signature
 PS384  ...  RSA+PSS + SHA384 signature
 PS512  ...  RSA+PSS + SHA512 signature
 ES256  ...  ECDSA + SHA256 signature
 ES256K ...  ECDSA + SHA256 signature
 ES384  ...  ECDSA + SHA384 signature
 ES512  ...  ECDSA + SHA512 signature
 Ed25519 ... Ed25519 signature (RFC 9864)
 Ed448  ...  Ed448 signature (RFC 9864)
 EdDSA  ...  Ed25519 or Ed448 signature (deprecated by RFC 9864, still supported)

B<Since: 0.039> C<Ed25519> and C<Ed448>; C<EdDSA> with Ed448 keys.

B<Since: 0.040> C<encode_jwt> uses C<secp256k1> for the curve name in
C<epk> and C<jwk> headers (L<RFC 8812 section 3.1|https://www.rfc-editor.org/rfc/rfc8812.html#section-3.1>).
C<decode_jwt> also accepts the legacy name C<P-256K> and preserves the
original spelling when C<decode_header> is enabled.

=item enc

The 'enc' header is mandatory for JWE tokens.

Supported 'enc' algorithms:

 A128GCM
 A192GCM
 A256GCM
 A128CBC-HS256
 A192CBC-HS384
 A256CBC-HS512

=item key

A key used for token encryption (JWE) or token signing (JWS). The value depends on C<alg> token header value.

 JWS alg header      key value
 ------------------  ----------------------------------
 none                no key required
 HS256               string (raw octets) of any length (or perl HASH ref with JWK, kty=>'oct')
 HS384               same as HS256
 HS512               same as HS256
 RS256               private RSA key, perl HASH ref with JWK key structure,
                     a reference to SCALAR string with PEM or DER or JSON/JWK data,
                     object: Crypt::PK::RSA, Crypt::OpenSSL::RSA, Crypt::X509 or Crypt::OpenSSL::X509
 RS384               private RSA key, see RS256
 RS512               private RSA key, see RS256
 PS256               private RSA key, see RS256
 PS384               private RSA key, see RS256
 PS512               private RSA key, see RS256
 ES256               private ECC key, perl HASH ref with JWK key structure,
                     a reference to SCALAR string with PEM or DER or JSON/JWK data,
                     an instance of Crypt::PK::ECC
 ES256K              private ECC key, see ES256
 ES384               private ECC key, see ES256
 ES512               private ECC key, see ES256
 Ed25519             private Ed25519 key
 Ed448               private Ed448 key
 EdDSA               private Ed25519 or Ed448 key

 JWE alg header      key value
 ------------------  ----------------------------------
 dir                 string (raw octets) or perl HASH ref with JWK, kty=>'oct', length depends on 'enc' algorithm
 A128KW              string (raw octets) 16 bytes (or perl HASH ref with JWK, kty=>'oct')
 A192KW              string (raw octets) 24 bytes (or perl HASH ref with JWK, kty=>'oct')
 A256KW              string (raw octets) 32 bytes (or perl HASH ref with JWK, kty=>'oct')
 A128GCMKW           string (raw octets) 16 bytes (or perl HASH ref with JWK, kty=>'oct')
 A192GCMKW           string (raw octets) 24 bytes (or perl HASH ref with JWK, kty=>'oct')
 A256GCMKW           string (raw octets) 32 bytes (or perl HASH ref with JWK, kty=>'oct')
 PBES2-HS256+A128KW  string (raw octets) of any length (or perl HASH ref with JWK, kty=>'oct')
 PBES2-HS384+A192KW  string (raw octets) of any length (or perl HASH ref with JWK, kty=>'oct')
 PBES2-HS512+A256KW  string (raw octets) of any length (or perl HASH ref with JWK, kty=>'oct')
 RSA-OAEP            public RSA key, perl HASH ref with JWK key structure,
                     a reference to SCALAR string with PEM or DER or JSON/JWK data,
                     an instance of Crypt::PK::RSA or Crypt::OpenSSL::RSA
 RSA-OAEP-256        public RSA key, see RSA-OAEP
 RSA-OAEP-384        public RSA key, see RSA-OAEP
 RSA-OAEP-512        public RSA key, see RSA-OAEP
 RSA1_5              public RSA key, see RSA-OAEP
 ECDH-ES             public ECC, X25519 or X448 key, perl HASH ref with JWK key structure,
                     a reference to SCALAR string with PEM or DER or JSON/JWK data,
                     an instance of Crypt::PK::ECC, Crypt::PK::X25519 or Crypt::PK::X448
 ECDH-ES+A128KW      public key, see ECDH-ES
 ECDH-ES+A192KW      public key, see ECDH-ES
 ECDH-ES+A256KW      public key, see ECDH-ES

=item keypass

Optional. When the C<key> parameter is an encrypted private RSA or ECC
key (PEM/DER), this parameter holds the password used to decrypt it.

=item allow_none

C<1> - allow JWS with C<none> 'alg' header value (which means that token has no signature), B<BEWARE: DANGEROUS, INSECURE.>

C<0> (default) - do not allow JWS with C<none> 'alg' header value

=item extra_headers

This optional parameter may contain a HASH ref with items that will be added to JWT header.

If you want to use PBES2-based 'alg' like C<PBES2-HS512+A256KW> you can set PBES2 salt len (p2s) in bytes and
iteration count (p2c) via C<extra_headers> like this:

 my $token = encode_jwt(payload=>$p, key=>$k, alg=>'PBES2-HS512+A256KW', extra_headers=>{p2c=>8000, p2s=>32});
 #NOTE: handling of p2s header is a special case, in the end it is replaced with the generated salt

C<p2c> must be a positive integer and defaults to 5000. C<encode_jwt> writes it
as a JSON number even when supplied as a numeric string.
C<decode_jwt> also accepts legacy counts written as decimal digit strings.
The C<p2s> header must be a base64url string that decodes to at least eight bytes.

You can also use this to specify a C<kid> value (see L</kid_keys>):

 my $token = encode_jwt(payload=>$p, key=>$k, alg=>'RS256', extra_headers=>{kid=>'key1'});

=item unprotected_headers

A HASH ref with additional integrity-unprotected headers (JWS and JWE).
C<encode_jwt> omits C<header> for an empty hash.
Not available for C<compact> serialization.

=item shared_unprotected_headers

A HASH ref with additional integrity-unprotected headers (JWE only).
C<encode_jwt> omits C<unprotected> for an empty hash.
Not available for C<compact> serialization.

=item aad

Additional Authenticated Data is a scalar of arbitrary bytes for JSON JWE.
It is authenticated but not encrypted. C<encode_jwt> omits C<aad> for an empty string.

=item serialization

Choose C<compact> (default), C<flattened> or C<general>. General JSON requires
exactly one of L</signatures> or L</recipients>. Specify C<alg>, C<key> and
optional C<keypass> inside each entry. Even a single entry produces an array.

=item signatures

B<Since: 0.040> An array reference of signing configurations for
L<General JWS JSON serialization|https://www.rfc-editor.org/rfc/rfc7515.html#section-7.2.1>.
Each signer can supply protected C<extra_headers> and C<unprotected_headers>.
The payload, automatic claims, L</zip>, C<detached> and C<unencoded_payload>
are shared. All signatures use the same effective C<b64> value.

 my $jws = encode_jwt(
   serialization => 'general', payload => $data,
   signatures => [
     { alg => 'RS256', key => $rsa_private, extra_headers => { kid => 'alice' } },
     { alg => 'ES256', key => $ec_private,  extra_headers => { kid => 'bob' } },
   ],
 );

=item recipients

B<Since: 0.040> An array reference of recipient configurations for
L<General JWE JSON serialization|https://www.rfc-editor.org/rfc/rfc7516.html#section-7.2.1>.
Each recipient has an independent key and can supply C<unprotected_headers>.
Specify C<enc>, C<extra_headers> (protected), C<shared_unprotected_headers>,
C<zip> and C<aad> at the top level. The payload is encrypted once.
Every recipient can independently recover the same content encryption key.

 my $jwe = encode_jwt(
   serialization => 'general', payload => $data, enc => 'A256GCM',
   recipients => [
     { alg => 'RSA-OAEP-256',   key => $rsa_public, unprotected_headers => { kid => 'alice' } },
     { alg => 'ECDH-ES+A256KW', key => $ec_public,  unprotected_headers => { kid => 'bob' } },
   ],
 );
 my $data = decode_jwt(
   serialization => 'general', token => $jwe, key => $ec_private,
   accepted_alg => 'ECDH-ES+A256KW', accepted_enc => 'A256GCM',
 );

C<dir> and C<ECDH-ES> are supported only for a single recipient.
For multiple recipients, use algorithms that wrap or encrypt a common key.
Recipient headers and the list of recipients are unprotected. Restrict the
allowed algorithms and use trusted keys.

=item zip

Compression is disabled by default (C<undef>). The only supported method
is C<'deflate'>, which sets C<zip> to C<DEF> in the protected header.
For JWE, this follows
L<RFC 7516 section 4.1.3|https://www.rfc-editor.org/rfc/rfc7516.html#section-4.1.3>.

For JWS, C<zip =E<gt> 'deflate'> is a B<proprietary Crypt::JWT extension>.
C<encode_jwt> compresses the payload before signing it. C<decode_jwt>
automatically decompresses it after signature verification. Other JOSE
libraries may reject the JWS or verify the signature and return the
compressed bytes. Omit C<zip> for JWS unless all recipients support this
extension.

 my $jws = encode_jwt(payload => $p, key => $k, alg => 'HS256', zip => 'deflate');
 # Specify a compression level (default 6)
 my $jws9 = encode_jwt(payload => $p, key => $k, alg => 'HS256', zip => ['deflate', 9]);

=item auto_iat

C<1> - set the C<iat> (Issued At) claim to the current time (epoch
seconds since 1970) at the moment of token encoding.

C<0> (default) - do not set the C<iat> claim.

B<NOTE:> takes effect only when the C<payload> argument is a HASH ref;
silently ignored for string/ARRAY-ref payloads. Same applies to
C<relative_exp>, C<relative_nbf> and C<auto_jti>.

=item relative_exp

Set the C<exp> (Expiration Time) claim to current time + C<relative_exp>
value (in seconds). See note under C<auto_iat> about HASH-ref payloads.

=item relative_nbf

Set the C<nbf> (Not Before) claim to current time + C<relative_nbf>
value (in seconds). See note under C<auto_iat> about HASH-ref payloads.

=item auto_jti

B<Since: 0.039>

C<1> - set the C<jti> (JWT ID) claim to a random UUID version 4
(e.g. C<6b442cc8-8889-471f-a94d-33ab0c7a4d21>). A C<jti> value already
present in the payload is overwritten.

C<0> (default) - do not set the C<jti> claim.

See note under C<auto_iat> about HASH-ref payloads.

=back

=head1 SECURITY CONSIDERATIONS

=head2 Configuration knobs

The library exposes four tunable package variables. Set them once at
program startup (typically in a C<BEGIN> block) before any
C<encode_jwt>/C<decode_jwt> call.

=over

=item C<$Crypt::JWT::MAX_PBES2_ITER> (default C<3_000_000>)

Maximum accepted PBES2 C<p2c> (iteration count) on decode. Caps CPU time
spent on PBKDF2 for an attacker-controlled token. For General JWE this
limit also applies to the sum of attempted iterations. B<Since: 0.038>

=item C<$Crypt::JWT::MAX_JOSE_ENTRIES> (default C<64>)

Maximum number of signatures or recipients in one General JSON message
on encode and decode. B<Since: 0.040>

=item C<$Crypt::JWT::MAX_INFLATED_SIZE> (default C<10 * 1024 * 1024>)

Maximum size (in bytes) of a payload after C<zip=DEF> inflation. Caps
memory blow-up from "zip-bomb" tokens. B<Since: 0.038>

=item C<$Crypt::JWT::MIN_HMAC_KEY_LEN> (default C<4>)

Minimum HMAC key length (bytes) for HS256/384/512. See L</Key-strength
minimums> below for the rationale and recommended override values.
B<Since: 0.038>

=item C<$Crypt::JWT::MIN_RSA_BITS> (default C<2048>)

Minimum RSA modulus size (bits). Applies to all RSA-based algorithms
(RS256/384/512, PS256/384/512, RSA-OAEP, RSA-OAEP-256/384/512, RSA1_5).
B<Since: 0.038>

=back

=head2 Key-strength minimums

The library enforces the following minimums; tokens that try to sign or
verify with weaker keys are rejected with a croak. Both knobs are package
variables and can be tuned at startup if a deployer has a stricter or
looser policy.

=over

=item *

B<HMAC keys for HSE<lt>nE<gt>:> minimum length B<4 bytes> (overridable via
C<$Crypt::JWT::MIN_HMAC_KEY_LEN>). Applies to C<encode_jwt> and
C<decode_jwt> on the HS256 / HS384 / HS512 paths. Tokens that try to sign
or verify with a shorter key are rejected with a croak.

B<CAUTION:> this default is intentionally B<much lower> than RFC 7518
section 3.2, which requires the key to be at least the size of the hash
output (32 / 48 / 64 bytes for HS256 / HS384 / HS512). The 4-byte floor is
a backward-compatibility compromise - the library has long accepted short
keys and many existing deployments rely on that - that just blocks the
most trivially weak keys (single characters, two-letter strings) while
leaving the policy decision in the deployer's hands.
Cryptographically, HMAC security is bounded by the entropy of the key:
16 random bytes (128 bits) is the smallest size that gives a comfortable
security margin against brute-force key recovery; below that you start
losing real security.

=item *

B<RSA modulus size:> minimum B<2048 bits> (overridable via
C<$Crypt::JWT::MIN_RSA_BITS>). Applies to RS256/384/512, PS256/384/512,
RSA-OAEP, RSA-OAEP-256/384/512, and RSA1_5 - both signing/encryption and
verification/decryption. RSA keys with smaller moduli are rejected. This
matches RFC 7518 section 3.3: "A key of size 2048 bits or larger MUST be
used with these algorithms".

=back

=head2 RSA1_5 key encryption

B<Since: 0.039> C<decode_jwt> does not reveal C<RSA1_5> padding or key
length errors (RFC 7516 section 11.5, Bleichenbacher attack); such tokens
fail with C<JWE: tag mismatch>. The RSA decryption itself is not
constant-time, so if you do not need C<RSA1_5> exclude it via
C<accepted_alg>.

=head1 SEE ALSO

L<Crypt::Cipher::AES>, L<Crypt::AuthEnc::GCM>, L<Crypt::PK::RSA>, L<Crypt::PK::ECC>, L<Crypt::KeyDerivation>, L<Crypt::KeyWrap>

=head1 LICENSE

This program is free software; you can redistribute it and/or modify it under the same terms as Perl itself.

=head1 COPYRIGHT

Copyright (c) 2015-2026 DCIT, a.s. L<https://www.dcit.cz> / Karel Miko
