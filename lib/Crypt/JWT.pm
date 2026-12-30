package Crypt::JWT;

use strict;
use warnings;

our $VERSION = '0.039_2';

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

# Resource limits
our $MAX_PBES2_ITER     = 3_000_000;         # max accepted PBES2 'p2c' (iteration count)
our $MAX_INFLATED_SIZE  = 10 * 1024 * 1024;  # max accepted size of payload after 'zip' inflation
our $MAX_JOSE_ENTRIES   = 64;                # max signatures or recipients in General JSON

# The 4-byte HMAC minimum preserves backward compatibility. It is below
# the RFC 7518 section 3.2 requirements. See SECURITY CONSIDERATIONS.
our $MIN_HMAC_KEY_LEN   = 4;                 # minimum HMAC key length (bytes) for HS256/HS384/HS512
our $MIN_RSA_BITS       = 2048;              # minimum RSA modulus size (bits) for RS*/PS*/RSA-OAEP*/RSA1_5

my %HMAC_DIGEST = (HS256 => 'SHA256', HS384 => 'SHA384', HS512 => 'SHA512');
my %HMAC_HEADER = map { $_ => encode_b64u(encode_json({alg => $_})) } keys %HMAC_DIGEST;
my %HMAC_HEADER_ALG = reverse %HMAC_HEADER;
my $HMAC_HEADER_LEN = length $HMAC_HEADER{HS256}; # same for HS384 and HS512
my %JWS_ALG = map { $_ => 1 } (keys %HMAC_DIGEST, qw(
  RS256 RS384 RS512 PS256 PS384 PS512
  ES256 ES256K ES384 ES512 EdDSA Ed25519 Ed448
));
my %AES_KW_LEN = (A128KW => 16, A192KW => 24, A256KW => 32,
                  A128GCMKW => 16, A192GCMKW => 24, A256GCMKW => 32);
my %JWE_ALG = map { $_ => 1 } ('dir', 'ECDH-ES', keys %AES_KW_LEN, Crypt::KeyWrap::_wrap_algorithms());
my %EC_CURVE_FOR = (ES256 => 'P-256', ES256K => 'secp256k1', ES384 => 'P-384', ES512 => 'P-521',
                    ES521 => 'P-521'); # ES521 is a legacy JWK alias only

# The default compact pattern is in decode_jwt. This variant retains padding.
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
      my $kty = $k->{kty} || '';
      if ($kty eq 'oct') {
        $has_oct = 1;
      }
      elsif (!$has_asym && $kty =~ /^(?:RSA|EC|OKP)$/) {
        $has_asym = 1;
      }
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

sub _jwk_type_matches {
  my ($kty, $alg) = @_;
  return $alg =~ /\A(?:HS|dir|PBES2-HS|A)/             if $kty eq 'oct';
  return $alg =~ /\A(?:EdDSA|Ed25519|Ed448|ECDH-ES)/   if $kty eq 'OKP';
  return $alg =~ /\A(?:ES|ECDH-ES)/                    if $kty eq 'EC';
  return $alg =~ /\A(?:RS|PS)/                         if $kty eq 'RSA';
  return 0;
}

sub _kid_lookup {
  my ($kid, $index, $alg) = @_;
  return undef unless defined $kid && defined $alg;
  my $found = $index->{$kid};
  return $found if ref($found) eq 'SCALAR';
  return undef unless $found && $found->{kty};
  return $found if _jwk_type_matches($found->{kty}, $alg);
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
    next unless exists $token->{$name};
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
  croak "JWT: invalid 'kid' (expected a JSON string)" if exists $headers->{kid} && !_is_json_string($headers->{kid});
  my $copy = { %$headers };
  $copy->{jwk} = _normalize_ec_jwk($copy->{jwk}) if ref($copy->{jwk}) eq 'HASH';
  return $copy;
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
  my $alg = $header->{alg};
  if ($args->{strict_key_policy}) {
    return $what eq 'JWS' ? _strict_key($key, $alg, 'verify')
                          : _strict_key($key, $alg, 'decrypt', $header->{enc});
  }
  return $key unless ref($key) eq 'HASH';
  $key = _normalize_ec_jwk($key);
  _check_jwk_constraints($key, $alg eq 'dir' ? $header->{enc} : $alg, $what);
  return $key;
}

# RFC 7515 and RFC 7516 section 7.2.1 require disjoint header names.
# The two optional headers are already validated objects, so the existing
# hashes suffice to check all pairs without building a separate name set.
sub _check_disjoint_headers {
  my ($what, $protected, $header, $shared) = @_;
  if ($header) {
    for my $name (keys %$header) {
      croak "$what: duplicate header parameter '$name'" if exists $protected->{$name};
    }
  }
  if ($shared) {
    for my $name (keys %$shared) {
      croak "$what: duplicate header parameter '$name'" if exists $protected->{$name} || ($header && exists $header->{$name});
    }
  }
}

sub _add_claims {
  my ($payload, $args) = @_;
  # "exp"   Expiration Time
  # "nbf"   Not Before
  # "iat"   Issued At
  # "iss"   Issuer
  # "sub"   Subject
  # "aud"   Audience
  # "jti"   JWT ID
  my $now = time;
  $payload->{iat} = $now                       if $args->{auto_iat};
  $payload->{exp} = $now + $args->{relative_exp} if defined $args->{relative_exp};
  $payload->{nbf} = $now + $args->{relative_nbf} if defined $args->{relative_nbf};
  $payload->{jti} = Crypt::Misc::random_v4uuid() if $args->{auto_jti};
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

# Apply the same opt-in policy to each selected signing, verification,
# encryption or decryption key, regardless of serialization.
sub _strict_key {
  my ($key, $alg, $op, $enc) = @_;
  my $what = defined $enc ? 'JWE' : 'JWS';
  # A keypass wraps the original key in an array. Inspect a JWK before
  # CryptX imports it and discards the metadata.
  my $source = ref($key) eq 'ARRAY' ? $key->[0] : $key;
  if (ref($source) eq 'SCALAR' && defined $$source && $$source =~ /\A\s*\{/) {
    $source = eval { decode_json($$source) };
    croak "$what: invalid JWK JSON" unless ref($source) eq 'HASH';
  }
  if (ref($source) eq 'HASH') {
    $key = _normalize_ec_jwk($source);
    my $kty = $key->{kty} || '';
    croak "$what: JWK 'kty' does not match '$alg'" unless _jwk_type_matches($kty, $alg);
    if ($alg =~ /\AECDH-/) {
      croak "JWE: invalid OKP curve for '$alg'" if $kty eq 'OKP' && ($key->{crv} || '') !~ /\AX(?:25519|448)\z/;
      $op = 'deriveKey';
    }
    elsif ($what eq 'JWE' && $alg ne 'dir') {
      $op = $op eq 'encrypt' ? 'wrapKey' : 'unwrapKey';
    }
    _check_jwk_constraints($key, $alg eq 'dir' ? $enc : $alg, $what, $op);
  }

  # Check the imported key even for PEM, DER, key objects and JWKs with
  # no alg field. Reuse it for the actual operation.
  if (exists $EC_CURVE_FOR{$alg}) {
    $key = _prepare_ecc_key($key);
    my $public = _normalize_ec_jwk($key->export_key_jwk('public', 1));
    croak "JWS: $alg requires curve $EC_CURVE_FOR{$alg}" unless $public && $public->{crv} eq $EC_CURVE_FOR{$alg};
  }
  elsif (exists $AES_KW_LEN{$alg}) {
    $key = _prepare_oct_key($key);
    croak "JWE: wrong AES wrapping key length for $alg (expected $AES_KW_LEN{$alg} bytes)"
      unless length($key) == $AES_KW_LEN{$alg};
  }
  return $key;
}

sub _check_jwk_constraints {
  # RFC 7517 sections 4.2-4.4. A specific operation selects strict checks.
  my ($key, $alg, $what, $op) = @_;
  return unless ref $key eq 'HASH';

  if ($op) {
    for my $field (qw(alg use)) {
      croak "$what: JWK '$field' must be a string" if exists $key->{$field} && !_is_json_string($key->{$field});
    }
    croak "$what: JWK 'key_ops' must be an array" if exists $key->{key_ops} && ref($key->{key_ops}) ne 'ARRAY';
  }

  # Preserve family matching for legacy JWS verification only.
  if (defined $key->{alg}) {
    my $jwk_alg = $key->{alg};
    my $ok;
    if (!$op && $what eq 'JWS') {
      # RFC 9864: Ed25519/Ed448 are EdDSA with the curve spelled out
      my $fam_of = sub { $_[0] =~ /^(HS|RS|PS|ES|EdDSA)/ ? $1 : $_[0] =~ /^Ed(25519|448)$/ ? 'EdDSA' : $_[0] };
      $ok = $fam_of->($jwk_alg) eq $fam_of->($alg);
    }
    else {
      $ok = $jwk_alg eq $alg;
    }
    croak "$what: JWK 'alg' ($jwk_alg) does not match token alg ($alg)" unless $ok;
  }

  # 'use' (sec 4.2): 'sig' for JWS, 'enc' for JWE
  my $expected_use = $what eq 'JWS' ? 'sig' : 'enc';
  if (defined $key->{use} && $key->{use} ne $expected_use) {
    croak "$what: JWK 'use' ($key->{use}) does not allow $expected_use op";
  }

  # 'key_ops' (sec 4.3): if present, must include the operation we are about to do
  if (ref $key->{key_ops} eq 'ARRAY') {
    my @want = $op ? ($op) : $what eq 'JWS' ? ('verify') : qw(decrypt unwrapKey deriveKey deriveBits);
    push @want, 'deriveBits' if $op && $op eq 'deriveKey';
    my %ops;
    for my $item (@{$key->{key_ops}}) {
      if ($op) {
        croak "$what: JWK 'key_ops' must contain unique strings" unless _is_json_string($item) && !$ops{$item};
        croak "$what: JWK 'key_ops' conflicts with 'use'" if defined $key->{use} &&
          ($what eq 'JWS' ? $item =~ /\A(?:encrypt|decrypt|wrapKey|unwrapKey|deriveKey|deriveBits)\z/
                           : $item =~ /\A(?:sign|verify)\z/);
      }
      $ops{$item} = 1 if defined $item;
    }
    croak "$what: JWK 'key_ops' does not include any of: @want" unless grep { $ops{$_} } @want;
  }

  # EC self-consistency: an EC JWK's 'alg' implies a specific curve per
  # RFC 7518 sec 3.4. If the JWK's 'crv' disagrees with what the 'alg'
  # demands, the JWK is malformed and we refuse to use it. ES521 is
  # accepted as a historical alias for ES512 (used in some older test
  # vectors and implementations).
  if (($key->{kty} || '') eq 'EC' && defined $key->{alg} && defined $key->{crv}) {
    if (exists $EC_CURVE_FOR{$key->{alg}}) {
      croak "$what: JWK alg/crv mismatch ($key->{alg} requires $EC_CURVE_FOR{$key->{alg}}, got $key->{crv})"
        if $EC_CURVE_FOR{$key->{alg}} ne $key->{crv};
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

# Reject configuration errors before trying any General JSON entries.
# Whether a particular key fits an algorithm is still a per-entry decision.
sub _check_general_options {
  my ($what, $args) = @_;
  for my $arg ($what eq 'JWE' ? qw(accepted_alg accepted_enc) : 'accepted_alg') {
    my $check = $args->{$arg};
    next unless ref $check;
    next if ref($check) eq 'Regexp';
    croak "JWT: $arg must be Regexp, ARRAY ref of names, or Scalar"
      unless ref($check) eq 'ARRAY' && !grep { !defined($_) || ref($_) } @$check;
  }
  my $type = ref $args->{verify_typ};
  croak "JWT: verify_typ must be Regexp, Scalar or CODE" if $type && $type ne 'Regexp' && $type ne 'CODE';
  my $has_key = exists $args->{key} ? defined $args->{key}
              : exists $args->{kid_keys} || ($what eq 'JWS' && $args->{key_from_jwk_header});
  croak "$what: missing key" unless $has_key;
}

# A policy mismatch disqualifies one General JSON entry. Application
# exceptions must propagate, so run these checks outside the crypto eval.
sub _check_accepted {
  my ($what, $value, $check, $general) = @_;
  return 1 unless defined $check;
  my $r = ref $check;
  my $error;
  if    ($r eq 'Regexp') { $error = "does not match" if $value !~ $check }
  elsif ($r eq 'ARRAY')  { $error = "not in" unless grep { $_ eq $value } @$check }
  elsif (!$r)            { $error = "not" if $value ne $check }
  else                   { croak "JWT: accepted_$what must be Regexp, ARRAY ref, or Scalar (got $r)" }
  return 1 unless $error;
  croak "JWT: $what '$value' $error accepted_$what" unless $general;
  return 0;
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
  my ($header, $check, $general) = @_;
  return 1 unless defined $check;
  my $value = $header->{typ};
  my $error;
  if (!exists $header->{typ}) {
    $error = "required but missing";
  }
  elsif (ref $check eq 'Regexp') {
    $error = "re check failed" unless (defined $value ? $value : '') =~ $check;
  }
  elsif (ref $check eq 'CODE') {
    $error = "code check failed" unless $check->($value);
  }
  elsif (!ref $check) {
    $error = "scalar check failed"
      unless _is_json_string($value) && _normalize_typ($value) eq _normalize_typ($check);
  }
  else {
    croak "JWT: verify_typ must be Regexp, Scalar or CODE";
  }
  return 1 unless $error;
  croak "JWT: typ header $error" unless $general;
  return 0;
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
  my ($payload, $args) = @_;

  return if $args->{ignore_claims};

  my $other = $args->{verify_claims}; # { claim_name => check }
  if (defined $other) {
    croak "JWT: verify_claims must be a HASH ref" unless ref $other eq 'HASH';
    for my $claim (sort keys %$other) {
      croak "JWT: verify_claims cannot check '$claim' (use verify_$claim)" if $claim =~ /^(exp|nbf|iat|iss|sub|aud|jti)$/;
      croak "JWT: verify_claims has undefined check for '$claim'" unless defined $other->{$claim};
    }
  }

  if (ref($payload) ne 'HASH') {
    for my $arg (qw(verify_exp verify_nbf verify_iat)) {
      croak "JWT: cannot check $arg (payload not decoded JSON/HASH)" if $args->{$arg};
    }
    # A defined matcher, including '' or '0', always requires a claim.
    for my $arg (qw(verify_iss verify_sub verify_aud verify_jti)) {
      croak "JWT: cannot check $arg (payload not decoded JSON/HASH)" if defined $args->{$arg};
    }
    croak "JWT: cannot check verify_claims (payload not decoded JSON/HASH)" if $other && %$other;
    return; # nothing to check
  }

  my $leeway = $args->{leeway} || 0;
  my $now = time;

  ### exp
  if(defined $payload->{exp}) {
    if (!defined $args->{verify_exp} || $args->{verify_exp}==1) {
      _check_numeric_date($payload, 'exp');
      croak "JWT: exp claim check failed ($payload->{exp}/$leeway vs. $now)" if $payload->{exp} + $leeway <= $now;
    }
  }
  elsif ($args->{verify_exp} && $args->{verify_exp}==1) {
    croak "JWT: exp claim required but missing"
  }

  ### nbf
  if(defined $payload->{nbf}) {
    if (!defined $args->{verify_nbf} || $args->{verify_nbf}==1) {
      _check_numeric_date($payload, 'nbf');
      croak "JWT: nbf claim check failed ($payload->{nbf}/$leeway vs. $now)" if $payload->{nbf} - $leeway > $now;
    }
  }
  elsif ($args->{verify_nbf} && $args->{verify_nbf}==1) {
    croak "JWT: nbf claim required but missing"
  }

  ### iat
  if (exists $args->{verify_iat}) { #default (non existing verify_iat) == no iat check
    if(defined $payload->{iat}) {
      if (!defined $args->{verify_iat} || $args->{verify_iat}==1) {
        _check_numeric_date($payload, 'iat');
        croak "JWT: iat claim check failed ($payload->{iat}/$leeway vs. $now)" if $payload->{iat} - $leeway > $now;
      }
    }
    elsif ($args->{verify_iat} && $args->{verify_iat}==1) {
      croak "JWT: iat claim required but missing"
    }
  }

  ### aud
  if (defined $args->{verify_aud}) {
    my $check = $args->{verify_aud};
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
  _check_claim($payload, 'iss', $args->{verify_iss}, 'verify_iss') if defined $args->{verify_iss};
  _check_claim($payload, 'sub', $args->{verify_sub}, 'verify_sub') if defined $args->{verify_sub};
  _check_claim($payload, 'jti', $args->{verify_jti}, 'verify_jti') if defined $args->{verify_jti};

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

my $payload_encoder = JSON->new->utf8->canonical;
# Backends differ in whether they allow top-level JSON scalars by default.
my $payload_decoder = JSON->new->utf8->allow_nonref;

sub _payload_enc {
  my ($payload, $args) = @_;
  my $type = ref $payload;
  if ($type eq 'HASH' || $type eq 'ARRAY') {
    # Generate claims once, before signing or encrypting the shared payload.
    _add_claims($payload, $args) if $type eq 'HASH' &&
      ($args->{auto_iat} || defined $args->{relative_exp} || defined $args->{relative_nbf} || $args->{auto_jti});
    $payload = $payload_encoder->encode($payload);
  }
  else {
    utf8::downgrade($payload, 1) or croak "JWT: payload cannot contain wide character";
  }
  return $payload;
}

sub _payload_dec {
  my ($payload, $decode_payload) = @_;
  return $payload if defined $decode_payload && $decode_payload == 0;
  my ($decoded, $error);
  {
    # Before Perl 5.14, unwinding a localized $@ can hide the croak below.
    local $@;
    $decoded = eval { $payload_decoder->decode($payload) };
    $error = $@;
  }
  croak "JWT: payload not a valid JSON" if $decode_payload && $error;
  # Explicit JSON decoding maps null to undef. Auto mode preserves its bytes.
  return $decoded if $decode_payload || defined $decoded;
  return $payload;
}

sub _pbes2_iterations {
  my ($p2c, $budget) = @_;
  # RFC 7518 section 4.8.1.2 requires an integer. Older tokens used
  # quoted decimal counts. CryptX takes a signed int.
  croak "JWE: invalid p2c" unless defined $p2c && !ref($p2c) && $p2c =~ /\A[0-9]+\z/
                              && $p2c >= 1 && $p2c <= $MAX_PBES2_ITER && $p2c <= 0x7fffffff;
  $p2c = int($p2c);
  croak "JWE: PBES2 iteration budget exceeded" if $budget && ($$budget -= $p2c) < 0;
  return $p2c;
}

sub _encrypt_jwe_cek {
  my ($key, $hdr, $out, $cek, $budget) = @_;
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
  elsif ($alg =~ /\APBES2-/) {
    my $len = exists $hdr->{p2s} ? $hdr->{p2s} : 16;
    croak "JWE: invalid p2s length" unless defined $len && !ref($len) && $len =~ /\A[0-9]+\z/
                                      && $len >= 8 && $len <= 9999;
    my $iter = _pbes2_iterations(exists $hdr->{p2c} ? $hdr->{p2c} : 5000, $budget);
    my $salt = random_bytes($len);
    $ecek = pbes2_key_wrap(_prepare_oct_key($key), $cek, $alg, $salt, $iter);
    $out->{p2s} = encode_b64u($salt);
    $out->{p2c} = $iter;
    return ($cek, $ecek);
  }
  elsif ($alg =~ /\ARSA/) {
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
  return Crypt::KeyWrap::_cek_len($enc) || croak "JWE: unsupported enc '$enc'";
}

sub _decrypt_jwe_cek {
  my ($ecek, $key, $hdr, $budget) = @_;
  my $alg = $hdr->{alg};
  my $enc = $hdr->{enc};
  my $cek_len = _enc_cek_len($enc);
  croak "JWE: unknown alg '$alg'" unless $JWE_ALG{$alg};

  if ($alg eq 'dir') {
    return _prepare_oct_key($key);
  }
  elsif ($alg =~ /^A(128|192|256)KW$/) {
    return aes_key_unwrap(_prepare_oct_key($key), $ecek, 'AES', 0);
  }
  elsif ($alg =~ /^A(128|192|256)GCMKW$/) {
    return gcm_key_unwrap(_prepare_oct_key($key), $ecek, decode_b64u($hdr->{tag}), decode_b64u($hdr->{iv}));
  }
  elsif ($alg =~ /\APBES2-/) {
    my $p2s = $hdr->{p2s};
    croak "JWE: invalid p2s" unless _is_json_string($p2s) && $p2s =~ /\A[A-Za-z0-9_-]+\z/;
    my $salt = decode_b64u($p2s);
    croak "JWE: invalid p2s" unless defined $salt && length($salt) >= 8 && encode_b64u($salt) eq $p2s;
    my $p2c = _pbes2_iterations($hdr->{p2c}, $budget);
    return pbes2_key_unwrap(_prepare_oct_key($key), $ecek, $alg, $salt, $p2c);
  }
  elsif ($alg =~ /\ARSA/) {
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
  my ($protected, $recipient, $shared) = @_;
  # RFC 7516 sections 4.1.3 and 4.1.13 require integrity protection.
  for my $header ($recipient, $shared) {
    next unless $header;
    croak "JWE: 'zip' must be protected" if exists $header->{zip};
    croak "JWE: 'crit' must be protected" if exists $header->{crit};
  }
  # No critical JWE extensions are supported.
  croak "JWE: invalid or unsupported 'crit' header" if exists $protected->{crit};
}

# Only General JSON needs a recipient list and a shared PBES2 budget.
sub _encrypt_recipients {
  my ($args, $protected, $shared) = @_;
  my ($cek, @recipients);
  my $budget = $MAX_PBES2_ITER;
  for my $recipient (@{$args->{recipients}}) {
    croak "JWE: missing 'key'" unless $recipient->{key};
    my $key = defined $recipient->{keypass} ? [$recipient->{key}, $recipient->{keypass}] : $recipient->{key};
    my $header = _encode_headers($recipient->{unprotected_headers});
    _check_jwe_headers($protected, $header, $shared);
    # Generated parameters (epk, tag, iv, p2s, p2c) belong to each recipient.
    $header->{alg} = $recipient->{alg};
    _check_disjoint_headers('JWE', $protected, $header, $shared);
    my $merged = { %$protected, %$shared, %$header };
    $key = _strict_key($key, $recipient->{alg}, 'encrypt', $protected->{enc}) if $args->{strict_key_policy};
    my $ecek;
    ($cek, $ecek) = _encrypt_jwe_cek($key, $merged, $header, $cek, \$budget);
    _check_disjoint_headers('JWE', $protected, $header, $shared);
    my $entry = { header => $header };
    $entry->{encrypted_key} = encode_b64u($ecek) if length $ecek;
    push @recipients, $entry;
  }
  return ($cek, \@recipients);
}

sub _encode_jwe {
  my ($args) = @_;
  my $payload = $args->{payload};
  my $enc = $args->{enc};
  croak "JWE: missing 'enc'" unless defined $enc;
  croak "JWE: missing 'payload'" unless defined $payload;
  my $protected = _encode_headers($args->{extra_headers});
  my $shared = defined $args->{shared_unprotected_headers}
             ? _encode_headers($args->{shared_unprotected_headers}) : undef;
  $protected->{enc} = $enc;
  $payload = _payload_enc($payload, $args);
  $payload = _payload_zip($payload, $protected, $args->{zip}) if $args->{zip};

  my ($cek, $ecek, $header, $recipients);
  if (exists $args->{recipients}) {
    ($cek, $recipients) = _encrypt_recipients($args, $protected, $shared || {});
  }
  else {
    croak "JWE: missing 'key'" unless $args->{key};
    my $key = defined $args->{keypass} ? [$args->{key}, $args->{keypass}] : $args->{key};
    $header = _encode_headers($args->{unprotected_headers}) if defined $args->{unprotected_headers};
    _check_jwe_headers($protected, $header, $shared);
    $protected->{alg} = $args->{alg};
    _check_disjoint_headers('JWE', $protected, $header, $shared) if $header || $shared;
    $key = _strict_key($key, $args->{alg}, 'encrypt', $enc) if $args->{strict_key_policy};
    ($cek, $ecek) = _encrypt_jwe_cek($key, $protected, $protected);
    # Key management may have added protected parameters.
    _check_disjoint_headers('JWE', $protected, $header, $shared) if $header || $shared;
  }

  my $encoded = encode_b64u(encode_json($protected));
  my $aad = defined $args->{aad} && length $args->{aad} ? encode_b64u($args->{aad}) : undef;
  my ($ct, $iv, $tag) = _encrypt_jwe_payload($cek, $enc, $encoded, $aad, $payload);
  if ($args->{serialization} eq 'compact') {
    return join '.', $encoded, encode_b64u($ecek), encode_b64u($iv), encode_b64u($ct), encode_b64u($tag);
  }
  my $token = { protected => $encoded };
  $token->{recipients} = $recipients if $recipients;
  $token->{encrypted_key} = encode_b64u($ecek) if defined $ecek && length $ecek;
  $token->{header} = $header if $header && keys %$header;
  $token->{unprotected} = $shared if $shared && keys %$shared;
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
  my $key = _resolve_key('JWE', $header, undef, $args);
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

sub _jwe_header {
  my ($protected, $recipient, $shared) = @_;
  my $header = $protected;
  if ($recipient || $shared) {
    _check_disjoint_headers('JWE', $protected, $recipient, $shared);
    $header = { %{$shared || {}}, %{$recipient || {}}, %$protected };
  }
  _check_jwe_headers($protected, $recipient, $shared);
  croak "JWE: missing header 'alg'" unless $header->{alg};
  croak "JWE: missing header 'enc'" unless $header->{enc};
  return $header;
}

sub _decrypt_general_jwe {
  my ($entries, $protected, $shared, $aad, $ct, $iv, $tag, $args) = @_;
  my (@candidates, $enc);
  for my $entry (@$entries) {
    my $recipient = exists $entry->{header} ? $entry->{header} : {};
    croak "JWE: invalid 'header'" unless ref($recipient) eq 'HASH';
    my $header = _jwe_header($protected, $recipient, $shared);
    my $encrypted_key = exists $entry->{encrypted_key} ? $entry->{encrypted_key} : '';
    croak "JWE: invalid 'alg' or 'enc'" unless _is_json_string($header->{alg}) && _is_json_string($header->{enc});
    croak "JWE: invalid 'kid'" if exists $header->{kid} && !_is_json_string($header->{kid});
    croak "JWE: inconsistent 'enc'" if defined($enc) && $enc ne $header->{enc};
    $enc = $header->{enc};
    _check_b64u('encrypted_key', $encrypted_key);
    my $direct = $header->{alg} eq 'dir' || $header->{alg} eq 'ECDH-ES';
    croak "JWE: '$header->{alg}' requires a single recipient" if $direct && @$entries > 1;
    croak "JWE: unexpected encrypted_key" if $direct && length $encrypted_key;
    croak "JWE: missing encrypted_key" if !$direct && !length $encrypted_key;
    push @candidates, [$header, $encrypted_key];
  }

  # Validate the trusted key set once, outside per-recipient error handling.
  my $kid_index;
  if (exists $args->{kid_keys} && !exists $args->{key}) {
    $kid_index = $args->{kid_keys} = _index_kid_keys($args->{kid_keys});
  }
  my ($header, $payload);
  _check_general_options('JWE', $args);
  my $len = _enc_cek_len($enc);
  my $gcm = $enc =~ /GCM\z/;
  croak "JWE: invalid iv or tag length" unless length($iv) == ($gcm ? 12 : 16)
                                        && length($tag) == ($gcm ? 16 : $len / 2);
  my $budget = $MAX_PBES2_ITER;
  croak "JWE: no matching recipient or authentication failed"
    unless _check_accepted('enc', $enc, $args->{accepted_enc}, 1);
  for my $candidate (@candidates) {
    my $alg = $candidate->[0]{alg};
    next unless $JWE_ALG{$alg} && _check_accepted('alg', $alg, $args->{accepted_alg}, 1);
    # A missing key is routine when only one recipient belongs to us.
    if ($kid_index) {
      my $kid = $candidate->[0]{kid};
      next unless defined $kid && exists $kid_index->{$kid};
    }
    # A successful unwrap alone does not authenticate the ciphertext.
    # Do not expose recipient-specific cryptographic errors.
    my $ok = eval {
      $payload = _decrypt_recipient(@$candidate, $aad, $ct, $iv, $tag, $args, \$budget);
      1;
    };
    next unless $ok && _verify_header($candidate->[0], $args->{verify_typ}, 1);
    $header = $candidate->[0];
    last;
  }
  croak "JWE: no matching recipient or authentication failed" unless $header;
  return ($header, $payload);
}

# Compact JWE passes its five segments directly. JSON also carries
# optional headers, external AAD and, in General JSON, a recipient list.
sub _decode_jwe {
  my ($args, $json, $encoded, $encrypted_key, $iv_part, $ct_part, $tag_part) = @_;
  croak "JWE: detached and unencoded payloads require JWS" if exists $args->{detached_payload} || $args->{unencoded_payload};
  my $general = $json && exists $json->{recipients};
  if ($general) {
    for my $name (qw(iv ciphertext tag protected aad)) {
      next if ($name eq 'protected' || $name eq 'aad') && !exists $json->{$name};
      _check_b64u($name, $json->{$name});
      croak "JWE: empty '$name'" unless $name eq 'ciphertext' || length $json->{$name};
    }
    $json->{protected} = '' unless exists $json->{protected};
    $json->{unprotected} = {} unless exists $json->{unprotected};
    croak "JWE: invalid 'unprotected'" unless ref($json->{unprotected}) eq 'HASH';
  }
  if ($json) {
    ($encoded, $iv_part, $ct_part, $tag_part) = @$json{qw(protected iv ciphertext tag)};
    $encrypted_key = exists $json->{encrypted_key} ? $json->{encrypted_key} : '';
  }
  my $protected = _b64u_to_hash($encoded);
  my $ct  = decode_b64u($ct_part);
  my $iv  = decode_b64u($iv_part);
  my $tag = decode_b64u($tag_part);
  croak "JWE: invalid header part" unless $protected;
  croak "JWE: invalid ct part" unless defined $ct;
  croak "JWE: invalid iv part" if $iv_part && !$iv;
  croak "JWE: invalid tag part" if $tag_part && !$tag;
  my $aad = $encoded;
  $aad .= ".$json->{aad}" if $json && defined $json->{aad};

  my ($header, $payload);
  if ($general) {
    ($header, $payload) = _decrypt_general_jwe($json->{recipients}, $protected, $json->{unprotected},
                                               $aad, $ct, $iv, $tag, $args);
  }
  else {
    $header = $json ? _jwe_header($protected, $json->{header}, $json->{unprotected}) : _jwe_header($protected);
    $args->{kid_keys} = _index_kid_keys($args->{kid_keys}) if exists $args->{kid_keys} && !exists $args->{key};
    _check_accepted('alg', $header->{alg}, $args->{accepted_alg});
    _check_accepted('enc', $header->{enc}, $args->{accepted_enc});
    $payload = _decrypt_recipient($header, $encrypted_key, $aad, $ct, $iv, $tag, $args);
  }
  $payload = _payload_unzip($payload, $header->{zip}) if $header->{zip};
  $payload = _payload_dec($payload, $args->{decode_payload});
  _verify_claims($payload, $args);
  _verify_header($header, $args->{verify_typ}) if !$general && defined $args->{verify_typ};
  return ($header, $payload);
}

sub _sign_jws {
  my ($b64u_header, $signing_payload, $alg, $key) = @_;
  return '' if $alg eq 'none'; # no integrity
  my $sig;
  my $data = "$b64u_header.$signing_payload";
  if (my $digest = $HMAC_DIGEST{$alg}) {
    $key = _prepare_oct_key($key) if ref($key) || !defined($key);
    croak "JWS: HMAC key shorter than minimum ($MIN_HMAC_KEY_LEN bytes)" if length($key) < $MIN_HMAC_KEY_LEN;
    $sig = hmac($digest, $key, $data);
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
  elsif (my $digest = $HMAC_DIGEST{$alg}) {
    $key = _prepare_oct_key($key) if ref($key) || !defined($key);
    croak "JWS: HMAC key shorter than minimum ($MIN_HMAC_KEY_LEN bytes)" if length($key) < $MIN_HMAC_KEY_LEN;
    return 1 if slow_eq($sig, hmac($digest, $key, $data));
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
  if ($unprotected) {
    for my $name (qw(b64 crit)) {
      croak "JWS: '$name' must be protected" if exists $unprotected->{$name};
    }
  }
  return unless $unencoded || exists $protected->{b64} || exists $protected->{crit};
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
            && (exists $protected->{$name} || ($unprotected && exists $unprotected->{$name}));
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
  use utf8; # Perl 5.6 needs this for Unicode character classes.
  my ($text) = @_;
  croak "JWS: invalid Unicode in unencoded payload"
    if $text =~ /[^\x00-\x{10ffff}]/ || $text =~ /[\p{Cs}\p{Cn}]/;
}

sub _encode_jws {
  my ($args) = @_;
  croak "JWS: enc, aad and shared_unprotected_headers require JWE"
    if exists $args->{enc} || exists $args->{aad} || exists $args->{shared_unprotected_headers};
  my $general = exists $args->{signatures};
  my $compact = $args->{serialization} eq 'compact';
  my $payload = $args->{payload};
  croak "JWS: missing 'payload'" unless defined $payload;

  $payload = _payload_enc($payload, $args);
  my $zip;
  if ($args->{zip}) {
    my $common = {};
    $payload = _payload_zip($payload, $common, $args->{zip});
    $zip = $common->{zip};
  }
  my $unencoded = $args->{unencoded_payload};
  my $signing_payload = $unencoded ? $payload : encode_b64u($payload);
  my $part = $args->{detached} ? '' : $signing_payload;
  if ($unencoded && !$args->{detached}) {
    if (!$compact) {
      # On Perl 5.6 the JSON backport returns false for valid '' and '0'.
      croak "JWS: unencoded $args->{serialization} payload must be UTF-8" if $part && !utf8::decode($part);
      _check_jws_text($part);
    }
    else {
      croak "JWS: unencoded compact payload must be printable ASCII without periods"
        if $part =~ /[^\x20-\x2D\x2F-\x7E]/;
    }
  }

  my $token;
  if ($general) {
    my @signatures = map { _encode_jws_signature($args, $signing_payload, $zip, $_) } @{$args->{signatures}};
    $token = { signatures => \@signatures };
  }
  else {
    $token = _encode_jws_signature($args, $signing_payload, $zip);
    return $token if $compact;
  }
  $token->{payload} = $part unless $args->{detached};
  return encode_json($token);
}

# Compact serialization can return the token directly. Both JSON forms
# use the same signature object, with the payload attached by the caller.
sub _encode_jws_signature {
  my ($args, $signing_payload, $zip, $signer) = @_;
  my $general = defined $signer;
  $signer ||= $args;
  my $alg = $signer->{alg};
  croak "JWS: alg 'none' not allowed" if $alg eq 'none' && ($general || !$args->{allow_none});
  croak "JWS: missing 'key'" if !$signer->{key} && $alg ne 'none';
  # Only the three fixed HMAC headers containing just 'alg' are precomputed.
  my ($encoded, $header);
  if (!defined $signer->{extra_headers} && !defined $signer->{unprotected_headers}
      && !defined $zip && !$args->{unencoded_payload} && !ref($alg)) {
    $encoded = $HMAC_HEADER{$alg};
  }
  unless (defined $encoded) {
    my $protected = _encode_headers($signer->{extra_headers});
    $header = _encode_headers($signer->{unprotected_headers}) if defined $signer->{unprotected_headers};
    $protected->{alg} = $alg;
    croak "JWS: use 'zip' for the shared payload" if $general && exists $protected->{zip};
    $protected->{zip} = $zip if defined $zip;
    if ($args->{unencoded_payload}) {
      $protected->{b64} = JSON::false unless exists $protected->{b64};
      $protected->{crit} = ['b64'] unless exists $protected->{crit};
    }
    _check_jws_headers($protected, $header, $args->{unencoded_payload});
    _check_jws_crit($protected) if exists $protected->{crit};
    _check_disjoint_headers('JWS', $protected, $header) if $header;
    $encoded = encode_b64u(encode_json($protected));
  }
  my $key = defined $signer->{keypass} ? [$signer->{key}, $signer->{keypass}] : $signer->{key};
  $key = _strict_key($key, $alg, 'sign') if $args->{strict_key_policy} && $alg ne 'none';
  my $sig = _sign_jws($encoded, $signing_payload, $alg, $key);
  if ($args->{serialization} eq 'compact') {
    return $args->{detached} ? "$encoded..$sig" : "$encoded.$signing_payload.$sig";
  }
  my $entry = { protected => $encoded, signature => $sig };
  $entry->{header} = $header if $header && keys %$header;
  return $entry;
}

sub _verify_jws_entry {
  my ($encoded, $signature, $protected, $header, $part, $args) = @_;
  my $alg = $header->{alg};
  if ($alg eq 'none') {
    croak "JWS: alg 'none' not allowed" unless $args->{allow_none};
    croak "JWS: alg 'none' expects no signature" if length($signature);
    return;
  }
  croak "JWS: unsupported alg '$alg'" unless $JWS_ALG{$alg};
  my $key = _resolve_key('JWS', $header, $protected, $args);
  croak "JWS: invalid signature" unless _verify_jws($encoded, $part, $signature, $alg, $key);
}

sub _jws_headers {
  my ($encoded, $unprotected, $unencoded) = @_;
  my $protected = _b64u_to_hash($encoded);
  croak "JWS: invalid header part" unless $protected;
  _check_disjoint_headers('JWS', $protected, $unprotected) if $unprotected;
  _check_jws_headers($protected, $unprotected, $unencoded);
  my $header = $unprotected ? { %$unprotected, %$protected } : $protected;
  return ($protected, $header);
}

sub _jws_policy {
  my ($args) = @_;
  my $policy = exists $args->{verify_signatures} ? $args->{verify_signatures} : 'any';
  my %required;
  croak "JWS: ignore_signature is incompatible with General JSON" if $args->{ignore_signature};
  if (ref($policy) eq 'ARRAY') {
    croak "JWS: required signers need 'kid_keys' without an overriding 'key'"
      unless exists $args->{kid_keys} && !exists $args->{key};
    croak "JWS: empty verify_signatures list" unless @$policy;
    for my $kid (@$policy) {
      croak "JWS: invalid or duplicate required key ID" if !defined($kid) || ref($kid) || $required{$kid}++;
    }
    $policy = 'required';
  }
  elsif (!defined($policy) || ref($policy) || $policy !~ /\A(?:any|all)\z/) {
    croak "JWS: verify_signatures must be 'any', 'all' or an array of key IDs";
  }
  return ($policy, \%required);
}

sub _verify_general_jws {
  my ($entries, $part, $args, $policy, $required) = @_;
  # Check the whole envelope before short-circuiting 'any'. RFC 7797
  # section 3 requires the same effective b64 for every signature.
  my (@candidates, $zip);
  for my $entry (@$entries) {
    _prepare_json_headers('JWS', $entry, 'header');
    _check_b64u('protected', $entry->{protected});
    croak "JWS: invalid 'signature'" unless _is_json_string($entry->{signature});
    my ($protected, $header) = _jws_headers($entry->{protected}, $entry->{header}, $args->{unencoded_payload});
    croak "JWS: missing or invalid 'alg'" unless _is_json_string($header->{alg}) && length $header->{alg};
    croak "JWS: invalid 'kid'" if exists $header->{kid} && !_is_json_string($header->{kid});
    croak "JWS: inconsistent 'zip'" if @candidates && ($zip || '') ne ($protected->{zip} || '');
    $zip = $protected->{zip};
    push @candidates, [$entry, $protected, $header];
  }

  my $kid_index;
  if (exists $args->{kid_keys} && !exists $args->{key}) {
    $kid_index = $args->{kid_keys} = _index_kid_keys($args->{kid_keys});
  }
  _check_general_options('JWS', $args);
  my @verified;
  for my $candidate (@candidates) {
    my ($entry, $protected, $header) = @$candidate;
    my $kid = $header->{kid};
    next if $policy eq 'required' && (!defined($kid) || !exists $required->{$kid});
    # A lookup miss must still fail 'all' and leave required IDs pending.
    my $valid = _check_accepted('alg', $header->{alg}, $args->{accepted_alg}, 1)
             && (!$kid_index || (defined $kid && exists $kid_index->{$kid}));
    $valid &&= eval {
      _check_jws_crit($protected);
      croak "JWS: alg 'none' not allowed" if $header->{alg} eq 'none';
      _check_b64u('signature', $entry->{signature});
      _verify_jws_entry($entry->{protected}, $entry->{signature}, $protected, $header, $part, $args);
      1;
    };
    $valid &&= _verify_header($header, $args->{verify_typ}, 1);
    croak "JWS: signature verification failed" if !$valid && $policy eq 'all';
    next unless $valid;
    delete $required->{$kid} if $policy eq 'required';
    push @verified, $header;
    last if $policy eq 'any' || ($policy eq 'required' && !%$required);
  }
  croak "JWS: required signatures missing or invalid" if %$required;
  croak "JWS: no matching valid signature" unless @verified;

  return ($policy eq 'any' ? $verified[0] : \@verified, $zip);
}

sub _decode_jws {
  my ($args, $encoded, $part, $signature, $unprotected, $entries) = @_;
  my $general = defined $entries;
  my ($policy, $required);
  ($policy, $required) = _jws_policy($args) if $general;
  my $unencoded = $args->{unencoded_payload};
  my $detached = exists $args->{detached_payload};
  my $payload;
  if ($detached) {
    $payload = $args->{detached_payload};
    croak "JWS: detached_payload must be an octet string" unless defined $payload && !ref($payload);
    $payload = _payload_enc($payload);
    $part = $unencoded ? $payload : encode_b64u($payload);
  }

  my ($header, $zip);
  if ($general) {
    ($header, $zip) = _verify_general_jws($entries, $part, $args, $policy, $required);
  }
  else {
    my $protected;
    if ($unprotected || $unencoded) {
      ($protected, $header) = _jws_headers($encoded, $unprotected, $unencoded);
    }
    else {
      # Only exact alg-only encodings can skip JSON parsing. Always give
      # decode_header callers a fresh hash and verify the original bytes.
      my $alg = length($encoded) == $HMAC_HEADER_LEN && $HMAC_HEADER_ALG{$encoded};
      $protected = $header = $alg ? {alg => $alg} : _b64u_to_hash($encoded);
      croak "JWS: invalid header part" unless $protected;
      _check_jws_headers($protected, undef, 0) if exists $protected->{b64} || exists $protected->{crit};
    }
    _check_jws_crit($protected) if exists $protected->{crit};
    $zip = $protected->{zip};
    unless ($args->{ignore_signature}) {
      if (exists $args->{kid_keys} && !exists $args->{key} && ($header->{alg} || '') ne 'none') {
        $args->{kid_keys} = _index_kid_keys($args->{kid_keys});
      }
      croak "JWS: missing header 'alg'" unless $header->{alg};
      my $accept = $args->{accepted_alg};
      _check_accepted('alg', $header->{alg}, $accept) if defined $accept && (ref($accept) || $header->{alg} ne $accept);
      _verify_jws_entry($encoded, $signature, $protected, $header, $part, $args);
    }
  }

  $payload = $unencoded ? $part : decode_b64u($part) unless $detached;
  croak "JWS: invalid payload part" unless defined $payload;
  $payload = _payload_unzip($payload, $zip) if $zip;
  # Standalone JWS callers need the original octets unless they request JSON.
  $args->{decode_payload} = 0 if ($unencoded || $detached) && !defined $args->{decode_payload};
  $payload = _payload_dec($payload, $args->{decode_payload});
  _verify_claims($payload, $args);
  _verify_header($header, $args->{verify_typ}) if !$general && defined $args->{verify_typ};
  return ($header, $payload);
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
  my %allowed = map { $_ => 1 } @per_entry;
  for my $entry (@$entries) {
    for my $arg (keys %$entry) {
      croak "JWT: unexpected '$arg' inside '$name'" unless $allowed{$arg};
    }
    my $alg = $entry->{alg};
    croak "JWT: missing 'alg' in '$name'" unless defined $alg && !ref($alg);
    croak "JWT: unexpected alg '$alg' in '$name'"
      unless $jws ? $JWS_ALG{$alg} : $JWE_ALG{$alg};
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
    return _encode_jws(\%args) if exists $args{signatures};
  }
  else {
    croak "JWT: 'signatures' and 'recipients' require general serialization"
      if exists $args{signatures} || exists $args{recipients};
    croak "JWT: missing 'alg'" unless $args{alg};
    my $jws = $args{alg} eq 'none' || $JWS_ALG{$args{alg}};
    croak "JWT: unexpected alg '$args{alg}'" unless $jws || $JWE_ALG{$args{alg}};
    if ($ser eq 'compact') {
      croak "JWT: cannot use 'unprotected_headers' with compact serialization" if defined $args{unprotected_headers};
      unless ($jws) {
        croak "JWT: cannot use 'shared_unprotected_headers' with compact serialization" if defined $args{shared_unprotected_headers};
        croak "JWT: cannot use 'aad' with compact serialization" if defined $args{aad};
      }
    }
    elsif ($ser ne 'flattened') {
      my $what = $jws ? 'JWS' : 'JWE';
      croak "JWT: unsupported $what serialization '$ser'";
    }
    return _encode_jws(\%args) if $jws;
  }
  croak "JWE: detached and unencoded payloads require JWS" if $args{detached} || $args{unencoded_payload};
  return _encode_jwe(\%args);
}

sub _decode_json {
  my ($token, $args) = @_;
  my $jws = exists $token->{signatures};
  my $jwe = exists $token->{recipients};
  my $general = ($args->{serialization} || '') eq 'general' || exists $args->{verify_signatures};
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
      croak "JWS: invalid 'signature'" if !$args->{ignore_signature} && (!defined $token->{signature} || ref $token->{signature});
    }
    if (exists $token->{payload}) {
      croak "JWS: detached_payload conflicts with inline payload" if exists $args->{detached_payload};
      croak "JWS: invalid 'payload'" unless _is_json_string($token->{payload});
      if ($args->{unencoded_payload}) {
        _check_jws_text($token->{payload});
        utf8::encode($token->{payload});
      }
      elsif ($jws) {
        _check_b64u('payload', $token->{payload});
      }
    }
    elsif (!exists $args->{detached_payload}) {
      croak "JWS: missing detached_payload";
    }
    return _decode_jws($args, @$token{qw(protected payload signature header signatures)});
  }
  if ($jwe || defined $token->{ciphertext}) {
    croak "JWE: verify_signatures requires General JWS" if exists $args->{verify_signatures};
    _prepare_json_headers('JWE', $token, 'header', 'unprotected') unless $jwe;
    return _decode_jwe($args, $token);
  }
  croak "JWT: unsupported JWS/JWT JSON Serialization";
}

sub decode_jwt {
  my %args = @_;
  my ($header, $payload);
  croak "JWT: missing token" unless $args{token};
  croak "JWS: use 'detached_payload' to decode a detached payload" if exists $args{detached};
  # Match the default format directly. JWE can have an empty fourth
  # segment (ciphertext), but that segment cannot consist of padding.
  if ($args{unencoded_payload} ? $args{token} =~ $JWS_UNENCODED_RE
    : $args{tolerate_padding}  ? $args{token} =~ $TOKEN_RE_PADDING
    : $args{token} =~ /^([a-zA-Z0-9_-]+)=*\.([a-zA-Z0-9_-]*)=*\.([a-zA-Z0-9_-]*)=*
                         (?:\.(?!=)([a-zA-Z0-9_-]*)=*\.([a-zA-Z0-9_-]+)=*)?$/x) {
    croak "JWT: expected General JSON serialization"
      if ($args{serialization} || '') eq 'general' || exists $args{verify_signatures};
    if (defined($5) && length($5) > 0) {
      ($header, $payload) = _decode_jwe(\%args, undef, $1, $2, $3, $4, $5);
    }
    else {
      my ($protected, $part, $sig) = ($1, $2, $3);
      croak "JWS: detached_payload requires an empty payload segment"
        if exists $args{detached_payload} && $args{token} !~ /\A[^.]+\.\./;
      if ($args{unencoded_payload} && !$args{tolerate_padding}) {
        $protected =~ s/=+\z//;
        $sig =~ s/=+\z//;
      }
      ($header, $payload) = _decode_jws(\%args, $protected, $part, $sig);
    }
  }
  elsif ($args{token} =~ /^\s*\{.*?\}\s*$/s) {
    ($header, $payload) = _decode_json(decode_json($args{token}), \%args);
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

Crypt::JWT - JSON Web Token (JWT), JSON Web Signature (JWS) and JSON Web Encryption (JWE)

=head1 SYNOPSIS

   use Crypt::JWT qw(encode_jwt decode_jwt);
   use Crypt::PRNG qw(random_bytes);

   my $claims = { sub => 'alice' };

   # Sign and verify a JWT with a shared key.
   my $signing_key = random_bytes(32);
   my $jws = encode_jwt(payload => $claims, alg => 'HS256', key => $signing_key);
   my $verified = decode_jwt(token => $jws, key => $signing_key,
                             accepted_alg => 'HS256');

   # Encrypt and decrypt a JWT with a separate shared key.
   my $encryption_key = random_bytes(32);
   my $jwe = encode_jwt(payload => $claims, alg => 'dir', enc => 'A256GCM',
                        key => $encryption_key);
   my $decrypted = decode_jwt(token => $jwe, key => $encryption_key,
                              accepted_alg => 'dir', accepted_enc => 'A256GCM');

=head1 DESCRIPTION

Crypt::JWT encodes and decodes L<JSON Web Tokens (JWT)|https://www.rfc-editor.org/rfc/rfc7519.html>
using L<JSON Web Signature (JWS)|https://www.rfc-editor.org/rfc/rfc7515.html>
or L<JSON Web Encryption (JWE)|https://www.rfc-editor.org/rfc/rfc7516.html>.
It implements the algorithms in L<JSON Web Algorithms (JWA)|https://www.rfc-editor.org/rfc/rfc7518.html>
and additional algorithms listed under L<encode_jwt|/encode_jwt>.
Crypt::JWT requires L<CryptX> version 0.089 or later.

This module supports compact, flattened JSON and General JSON serialization
for JWS and JWE. General JSON supports multiple signatures on one payload
or multiple recipients of one encrypted message. JWTs as defined by
L<RFC 7519 section 3|https://www.rfc-editor.org/rfc/rfc7519.html#section-3>
use compact serialization.

In JSON serialization, C<protected> contains a base64url-encoded JSON
object. C<header> and the shared JWE C<unprotected> member are JSON objects.
Omit unused headers. For each signature or recipient, a parameter name may
appear in only one of these locations. Both C<encode_jwt> and C<decode_jwt>
reject overlapping names even when the values are identical.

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

 my $payload = decode_jwt(%named_args);
 my ($header, $data) = decode_jwt(%named_args, decode_header => 1);

Returns the payload. With C<decode_header =E<gt> 1>, use list context to
receive the header and payload. The function croaks if the message is
malformed, the verification policy fails, no recipient can decrypt the
message, or a requested claim check fails.

Claim checks operate on a decoded JSON object (a Perl hash reference).
By default, C<decode_jwt> checks C<exp> and C<nbf> when present and ignores
C<iat>. Use C<verify_exp =E<gt> 1> to require an expiration time.
If the payload is not a decoded object, requiring a timestamp or setting
any defined C<verify_iss>, C<verify_sub>, C<verify_aud> or C<verify_jti>
check causes an error. This includes matching against C<''> or C<'0'>.

L<RFC 7519 sections 4.1.4-4.1.6|https://www.rfc-editor.org/rfc/rfc7519.html#section-4.1.4>
require C<exp>, C<nbf> and C<iat> to be JSON numbers representing seconds
since the Unix epoch (NumericDate). Fractional seconds are allowed.
B<Since: 0.040> Negative numbers and scientific notation are also accepted.
For backward compatibility, C<decode_jwt> accepts quoted non-negative decimal
timestamps such as C<"1700000000"> and C<"1700000000.5">. Quoted values
cannot contain a sign, an exponent or extra leading zeros. JSON C<null>
counts as an absent claim, so validation succeeds for an optional timestamp
and fails for a required one.

Named arguments:

=over

=item token

Mandatory. Pass the serialized JWS or JWE as a string. By default,
C<decode_jwt> accepts compact tokens (three segments for JWS, five for JWE)
and flattened JSON.

JSON JWS and JWE may omit C<protected> when the unprotected headers
supply the required parameters. A JSON JWS can carry C<alg> in C<header>
even when C<protected> is present. In JSON JWE, C<header>, C<unprotected>
or both may be absent. The JWE C<zip> parameter must be protected.

An empty JWS payload and empty AES-GCM ciphertext are valid. Both fields
can also contain the single byte C<0x30> (ASCII C<0>) before base64url
encoding. Use C<decode_payload =E<gt> 0> to preserve the payload bytes.

=item serialization

B<Since: 0.040> Set C<serialization =E<gt> 'general'> to require General
JSON JWS or JWE. Set C<verify_signatures> to require General JWS specifically.
Either option rejects compact and flattened input. Otherwise, the decoder
accepts both compact and flattened input and rejects General JSON. Setting
C<serialization> to C<'compact'> or C<'flattened'> does not restrict
decoding to that format.

=item key

Supply a trusted key to verify a JWS or decrypt a JWE. Use the signer's
public key for asymmetric signatures and the recipient's private key for
asymmetric encryption. See L<Key formats|/KEY FORMATS> for symmetric keys, JWKs, PEM,
DER and supported key objects.

B<Since: 0.038> A bare string is always treated as a symmetric key.
Pass public keys by reference or as key objects. Always set C<accepted_alg>
to prevent a token from selecting an unintended algorithm. For JWE,
also set C<accepted_enc>.

An explicit C<key> takes precedence over C<kid_keys>, which takes precedence
over C<key_from_jwk_header>. A list of required signers in C<verify_signatures>
requires C<kid_keys> and forbids an explicit C<key>.

=item strict_key_policy

B<Since: 0.040> Set to C<1> to check the selected key against the exact
algorithm and operation. Disabled by default. See L</Strict key policy>.

=item keypass

Optional password for an encrypted private key supplied by reference
(e.g. C<key =E<gt> \$pem>). Supported key formats depend on the
corresponding CryptX module.

=item kid_keys

Supply a trusted L<JWK Set|https://www.rfc-editor.org/rfc/rfc7517.html#section-5>
as a JSON string or hash reference. The C<keys> array must contain objects.
Each key used for lookup needs a C<kid>. Duplicate IDs and sets mixing
symmetric (C<oct>) and asymmetric keys are rejected.
B<Since: 0.040> Both C<'0'> and the empty string are valid IDs.

   use Crypt::JWT qw(encode_jwt decode_jwt);
   use Crypt::PK::ECC;

   my $private = Crypt::PK::ECC->new->generate_key('secp256r1');
   my $public = $private->export_key_jwk('public', 1);
   $public->{kid} = 'alice';
   my $token = encode_jwt(payload => { sub => 'alice' }, alg => 'ES256',
                          key => $private, extra_headers => { kid => 'alice' });
   my $claims = decode_jwt(token => $token, accepted_alg => 'ES256',
                           kid_keys => { keys => [$public] });

B<Since: 0.019> A hash mapping key IDs to PEM certificate strings is also
accepted, either directly or as JSON.

   my $claims = decode_jwt(token => $token, accepted_alg => 'RS256',
                           kid_keys => { alice => $certificate_pem });

Lookup uses C<kid> and C<alg> from the combined JOSE header. In JSON JWS
each can appear in C<protected> or C<header>. In JSON JWE each can appear
in C<protected>, C<header> (per recipient) or C<unprotected> (shared).

B<INCOMPATIBLE CHANGE Since: 0.023> When using C<kid_keys>, a missing or
unknown C<kid> causes decoding to fail for compact and flattened tokens.
In General JSON, lookup applies separately to each signature or recipient.
A missing key makes that entry unavailable. The key set itself must still
pass all validation checks.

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
keys for independent signers. An explicit C<key> is rejected.
Other signatures need not verify.

=back

For example, require signatures from both Alice and Bob using a trusted
JWK Set containing their public keys.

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

Disabled by default. Set to C<1> to verify a JWS with the protected C<jwk>
header if neither C<key> nor C<kid_keys> is supplied.

The protected C<jwk> header must contain an RSA, ECDSA, Ed25519 or Ed448 public key.
B<Since: 0.040> An embedded C<OKP> key can verify C<Ed25519> or C<Ed448>
signatures when C<crv> matches the algorithm. For C<EdDSA>, C<crv> selects
either Ed25519 or Ed448.

B<Warning> The sender supplies the embedded key. Verify that it belongs to the
expected signer before trusting the claims (L<RFC 7515 section 10.3|https://www.rfc-editor.org/rfc/rfc7515.html#section-10.3>).

=item allow_none

Disabled by default. Set to C<1> to accept an unsecured JWS with C<alg>
set to C<none> and an empty signature. C<accepted_alg> still applies.
General JWS never counts C<none> as a valid signature.

=item ignore_signature

Disabled by default. Set to C<1> to skip signature verification and the
C<accepted_alg> check for compact or flattened JWS. B<Do not trust the
resulting payload or header.> General JWS rejects this option.

=item accepted_alg

Restrict the JWS signature or JWE key management algorithm to a name,
an array reference of names or a regular expression. By default, all
supported algorithms except C<none> are allowed. Pin the expected algorithm
for each key (L<RFC 8725 section 3.1|https://www.rfc-editor.org/rfc/rfc8725.html#section-3.1>).

   my $claims = decode_jwt(token => $token, key => $rsa_public,
                           accepted_alg => 'RS256');

For multiple allowed algorithms, use an array such as
C<['RS256', 'ES256']> or a regular expression such as C<qr/\ARS(256|384|512)\z/>.

B<Since: 0.038> Unsupported argument types cause an error.

=item accepted_enc

Restrict the JWE content encryption algorithm. The default allows all
supported C<enc> values. This check applies only to JWE, so also set
C<accepted_alg> to the expected JWE key management algorithm.

The value can be a name such as C<'A256GCM'>, an array reference such
as C<['A192GCM', 'A256GCM']> or a regular expression such as
C<qr/\AA(128|192|256)GCM\z/>. Unsupported argument types cause an error.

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
Use the same setting as the signer for inline and detached payloads in all
three serializations. Do not enable this option for JWTs.

 my $bytes = decode_jwt(token => $jws, key => $key, accepted_alg => 'HS256',
                        unencoded_payload => 1, detached_payload => $content);

=item decode_payload

C<0> returns the payload as octets. Use this when the exact bytes matter.
Claim checks require a decoded hash reference.

C<1> requires valid JSON and croaks on a decoding error. B<Since: 0.040>
this accepts JSON scalars as well as objects and arrays. JSON C<null>
returns Perl C<undef>. A successful call can also return C<0>, an empty
string or a JSON false value. Check C<$@> after C<eval> to detect errors.

C<undef> (default) tries to decode JSON and falls back to octets if decoding
fails or returns C<undef>. With C<detached_payload> or
C<unencoded_payload =E<gt> 1>, the default is to return octets.
Set C<decode_payload =E<gt> 1> to parse JSON explicitly in those cases.

=item decode_header

By default, C<decode_jwt> returns just the payload. Set C<decode_header>
to C<1> to also receive the header. For JSON serialization this combines
the protected and unprotected parameters.

   my ($header, $claims) = decode_jwt(token => $jws, key => $signing_key,
                                       accepted_alg => 'HS256', decode_header => 1);

For General JWS, C<any> returns the first successful signature's merged
header. C<all> and required key IDs return an array reference of verified
headers in message order, one per required ID when a list is supplied.
For General JWE, the header combines the shared headers with those of the
first recipient whose key authenticates and decrypts the message.
Unprotected fields, including recipient C<kid> values, are hints and do
not prove identity.

=item verify_iss

Check the Issuer (C<iss>) claim. This option and C<verify_aud>,
C<verify_sub> and C<verify_jti> accept the same checks. A scalar requires
an exact string match (since 0.029), a regular expression must match the
value, and a code reference receives the value and must return true.
C<undef> (the default) disables the check. Since 0.024, a missing claim
fails a configured check.

   my $claims = decode_jwt(
     token => $token, key => $rsa_public, accepted_alg => 'RS256',
     verify_iss => 'https://issuer.example', verify_aud => 'my-service',
     verify_exp => 1,
   );

=item verify_aud

Check the Audience (C<aud>) claim as described under C<verify_iss>.
B<Since: 0.036> If C<aud> is an array, C<decode_jwt> checks each element
separately. At least one must match.

=item verify_sub

Check the Subject (C<sub>) claim as described under C<verify_iss>.

=item verify_jti

Check the JWT ID (C<jti>) claim as described under C<verify_iss>.

=item verify_claims

B<Since: 0.039> Supply a hash reference of checks for other claims.

 verify_claims => {
   nonce => $expected,
   azp   => qr/\Aclient/,
   amr   => sub { ref($_[0]) eq 'ARRAY' && grep { $_ eq 'otp' } @{$_[0]} },
 }

Each check works like C<verify_iss>. Verification fails if the claim is
missing or the check is C<undef>. Claims
with dedicated checks (C<exp>, C<nbf>, C<iat>, C<iss>, C<aud>, C<sub> and
C<jti>) are not allowed here.

=item verify_iat

By default, C<decode_jwt> ignores the Issued At (C<iat>) claim.
Omitting C<verify_iat> is equivalent to passing C<0>. Passing an explicit
C<undef> enables validation when C<iat> is present. Pass C<1> to require
the claim. When checked, C<iat> must be at or before the current time
plus C<leeway>.

=item verify_nbf

By default (C<undef>), check the Not Before (C<nbf>) claim if present.
Pass C<1> to require it or C<0> to ignore it. When checked, C<nbf> must
be at or before the current time plus C<leeway>.

=item verify_exp

By default (C<undef>), check the Expiration Time (C<exp>) claim if present.
Pass C<1> to require it or C<0> to ignore it. The token expires when the
current time reaches C<exp> plus C<leeway>.

=item leeway

Clock tolerance in seconds for C<verify_exp>, C<verify_nbf> and
C<verify_iat>. The default is C<0>.

=item ignore_claims

Disabled by default. Set to C<1> to skip all payload claim checks,
including expiration and C<verify_claims>. This leaves header checks
such as C<verify_typ> in effect.

=item verify_typ

B<Since: 0.036> A defined check requires the C<typ> header parameter.
By default (C<undef>), this check is disabled.

A code reference receives the original C<typ> value and must return true.
A regular expression must match the original value.

In General JSON, this check runs only after a signature verifies or a
recipient authenticates the ciphertext. A false result disqualifies that
entry. An exception from the callback stops decoding and propagates to
the caller, even if another signature or recipient could match.

For a scalar check, C<typ> must be a JSON string. Since 0.040, C<decode_jwt> lowercases
both strings for comparison and adds C<application/> to each value that has
no slash. For example, C<verify_typ =E<gt> 'JWT'> accepts C<jwt> and
C<application/JWT>. Use C<verify_typ =E<gt> qr/\AJWT\z/> for an exact match.

=item tolerate_padding

B<Since: 0.037> Both modes accept trailing base64url padding (C<=>) in
compact tokens. The default (C<0>) removes padding before verifying the
JWS signing input or authenticating the JWE protected header. Set to C<1>
if the producer authenticated the padded form. An C<=> in an unencoded
JWS payload is always literal payload data.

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

Mandatory. Pass raw bytes, a hash reference or an array reference.
C<encode_jwt> serializes hashes and arrays as UTF-8 JSON with sorted
object keys. Strings are used verbatim, including an empty string.
Encode wide characters to bytes first.

   my $token = encode_jwt(payload => { sub => 'alice' }, key => $signing_key,
                          alg => 'HS256', serialization => 'flattened');

=item detached

B<Since: 0.040> Set to C<1> to sign the full JWS payload and omit it from the
result. Compact serialization produces C<header..signature>. Both flattened
and General JSON omit the C<payload> member. The signing input still uses base64url by default.
Send the exact payload bytes separately, after any serialization or compression.

 my $jws = encode_jwt(alg => 'HS256', key => $key, payload => $content,
                      detached => 1);

=item unencoded_payload (JWS signing)

B<Since: 0.040> Set to C<1> for a standalone JWS that signs the payload
octets directly (L<RFC 7797|https://www.rfc-editor.org/rfc/rfc7797.html>).
This adds C<b64=false> and C<crit=["b64"]> to the protected header.
JWTs cannot use this option. Both functions reject an unencoded payload
when C<typ> identifies a JWT.

An inline compact payload may contain printable ASCII, including spaces,
except for a period. An inline JSON payload must be valid UTF-8
representing assigned Unicode characters. Use C<detached =E<gt> 1> for
arbitrary bytes, including binary data and periods.

 my $jws = encode_jwt(alg => 'HS256', key => $key, payload => $content,
                      unencoded_payload => 1, detached => 1);

=item alg

Mandatory. Specify the algorithm at the top level for compact and flattened
serialization, or in each signature or recipient for General JSON.

B<Since: 0.040> All JWS serializations reject the JWE-only options C<enc>,
C<aad> and C<shared_unprotected_headers>. Omit these options when signing,
even if their values are empty or C<undef>.

For JWE, C<alg> selects how the recipient obtains the content encryption
key (CEK). The following key sizes are in bytes.

 JWE alg             Key
 ------------------  ----------------------------------------------
 dir                 Shared CEK of the size required by enc
 A128KW              16-byte AES key
 A192KW              24-byte AES key
 A256KW              32-byte AES key
 A128GCMKW           16-byte AES key
 A192GCMKW           24-byte AES key
 A256GCMKW           32-byte AES key
 PBES2-HS256+A128KW  Password bytes
 PBES2-HS384+A192KW  Password bytes
 PBES2-HS512+A256KW  Password bytes
 RSA-OAEP            RSA (OAEP with SHA-1)
 RSA-OAEP-256        RSA (OAEP with SHA-256)
 RSA-OAEP-384        RSA (OAEP with SHA-384)
 RSA-OAEP-512        RSA (OAEP with SHA-512)
 RSA1_5              RSA (PKCS #1 v1.5)
 ECDH-ES             EC, X25519 or X448
 ECDH-ES+A128KW      EC, X25519 or X448
 ECDH-ES+A192KW      EC, X25519 or X448
 ECDH-ES+A256KW      EC, X25519 or X448

B<Since: 0.040> C<RSA-OAEP-384> and C<RSA-OAEP-512> use the named digest
for both OAEP and MGF1 (L<IANA JOSE registry|https://www.iana.org/assignments/jose/jose.xhtml>).
All four ECDH-ES algorithms now support both X25519 and X448
(L<RFC 8037 section 3.2|https://www.rfc-editor.org/rfc/rfc8037.html#section-3.2>).

With C<dir> and C<ECDH-ES>, the second compact segment is empty.
B<Since: 0.040> C<encode_jwt> omits C<encrypted_key> in flattened and General JSON
(L<RFC 7516 section 7.2|https://www.rfc-editor.org/rfc/rfc7516.html#section-7.2>).
C<decode_jwt> also accepts an empty C<encrypted_key> string for these algorithms.

B<Since: 0.040> For all ECDH-ES variants, C<encode_jwt> writes the
ephemeral public key C<epk> as a JWK object
(L<RFC 7518 section 4.6.1.1|https://www.rfc-editor.org/rfc/rfc7518.html#section-4.6.1.1>).
With C<decode_header =E<gt> 1> this is a hash reference. C<decode_jwt> still
accepts the JSON string emitted by versions through 0.039.

For JWS, C<alg> selects the signature or MAC algorithm.

 JWS alg   Algorithm and key
 --------  ---------------------------------------------------
 none      Unsecured JWS (disabled by default)
 HS256     HMAC with SHA-256 (at least 32 bytes per RFC 7518)
 HS384     HMAC with SHA-384 (at least 48 bytes per RFC 7518)
 HS512     HMAC with SHA-512 (at least 64 bytes per RFC 7518)
 RS256     RSA PKCS #1 v1.5 with SHA-256
 RS384     RSA PKCS #1 v1.5 with SHA-384
 RS512     RSA PKCS #1 v1.5 with SHA-512
 PS256     RSA-PSS with SHA-256
 PS384     RSA-PSS with SHA-384
 PS512     RSA-PSS with SHA-512
 ES256     ECDSA with P-256 and SHA-256
 ES256K    ECDSA with secp256k1 and SHA-256
 ES384     ECDSA with P-384 and SHA-384
 ES512     ECDSA with P-521 and SHA-512
 Ed25519   Ed25519
 Ed448     Ed448
 EdDSA     Ed25519 or Ed448 (deprecated by RFC 9864)

See L<Key-strength minimums|/Key-strength minimums> for the HMAC and RSA limits enforced
by Crypt::JWT.

B<Since: 0.039> C<Ed25519> and C<Ed448> are supported as explicit algorithm
names (L<RFC 9864|https://www.rfc-editor.org/rfc/rfc9864.html>). C<EdDSA>
also accepts Ed448 keys.

B<Since: 0.040> C<encode_jwt> uses C<secp256k1> for the curve name in
C<epk> and C<jwk> header objects (L<RFC 8812 section 3.1|https://www.rfc-editor.org/rfc/rfc8812.html#section-3.1>).
C<decode_jwt> also accepts the legacy name C<P-256K> and preserves the
original spelling when C<decode_header> is enabled.

=item enc

Mandatory for JWE. C<enc> selects the content encryption algorithm.
With C<alg =E<gt> 'dir'>, supply the CEK directly as C<key>. The CBC-HMAC
algorithms use half of the CEK for authentication and half for encryption.

 enc             CEK size in bytes
 --------------  -----------------
 A128GCM                16
 A192GCM                24
 A256GCM                32
 A128CBC-HS256          32
 A192CBC-HS384          48
 A256CBC-HS512          64

B<Since: 0.040> C<encode_jwt> rejects unsupported C<enc> values before
generating or wrapping a CEK. C<decode_jwt> checks C<enc> before unwrapping
the CEK for every JWE key management algorithm.

=item key (signing or encryption)

Supply a key to sign a JWS or encrypt a JWE. Use the signer's private
key for asymmetric signatures and the recipient's public key for asymmetric
encryption. C<none> needs no key. See L<Key formats|/KEY FORMATS>.

=item strict_key_policy (signing or encryption)

B<Since: 0.040> Set to C<1> to apply L</Strict key policy> to every
signer or recipient. Supply this option at the top level, including for
General JSON. Disabled by default.

=item keypass (private key password)

Optional password for an encrypted private key supplied by reference
(e.g. C<key =E<gt> \$pem>). Supported key formats depend on the
corresponding CryptX module.

=item allow_none (unsecured JWS)

Disabled by default. Set to C<1> to allow an unsecured JWS with
C<alg =E<gt> 'none'> in compact or flattened serialization.

=item extra_headers

Optional hash reference of additional protected header parameters.
For example, set C<kid> to let the verifier select a key with C<kid_keys>.
B<Since: 0.040> C<encode_jwt> requires C<kid> to be a JSON string in both
protected and unprotected headers. Quote numeric IDs, for example C<'123'>.

   my $token = encode_jwt(payload => $claims, key => $rsa_private,
                          alg => 'RS256', extra_headers => { kid => 'key1' });

For ECDH-ES, supply C<apu> and C<apv> as unpadded base64url strings.
For PBES2, C<p2s> on input specifies the length of the random salt in
bytes (8 to 9999, default 16). C<encode_jwt> replaces it with the
base64url-encoded salt. C<p2c> is a positive integer iteration count
(default 5000). The count must fit both C<$Crypt::JWT::MAX_PBES2_ITER>
and a signed 32-bit integer. Omit a parameter to use its default.
Invalid counts and salt lengths cause an exception.

   my $token = encode_jwt(
     payload => $claims, key => $password, alg => 'PBES2-HS512+A256KW',
     enc => 'A256GCM', extra_headers => { p2c => 8000, p2s => 32 },
   );

B<Since: 0.040> C<encode_jwt> writes C<p2c> as a JSON integer even if
supplied as a decimal digit string. C<decode_jwt> also accepts legacy counts
written as decimal digit strings. It requires a positive count within
C<$Crypt::JWT::MAX_PBES2_ITER> and at least eight decoded bytes in C<p2s>
(L<RFC 7518 section 4.8.1|https://www.rfc-editor.org/rfc/rfc7518.html#section-4.8.1>).
For General JWE, specify C<p2s> and C<p2c> in each PBES2 recipient's
C<unprotected_headers>.

=item unprotected_headers

A hash reference of unprotected parameters for one signature or recipient
in JSON serialization. C<encode_jwt> omits C<header> when it is empty.

=item shared_unprotected_headers

A hash reference of unprotected parameters shared by all recipients of a
JSON JWE. C<encode_jwt> omits C<unprotected> for an empty hash.

=item aad

For JSON JWE, pass additional authenticated data as raw bytes. These bytes
are authenticated and visible to anyone reading the message.
C<encode_jwt> omits C<aad> for an empty string. C<decode_jwt> authenticates
the transmitted C<aad> automatically and does not return it in the header.

=item serialization (output format)

Choose C<compact> (default), C<flattened> or C<general>. General JSON requires
exactly one of C<signatures> or C<recipients>. Specify C<alg>, C<key> and
optional C<keypass> inside each entry. The array must contain at least one
entry and at most C<$Crypt::JWT::MAX_JOSE_ENTRIES> (default 64).

=item signatures

B<Since: 0.040> An array reference of signing configurations for
L<General JWS JSON serialization|https://www.rfc-editor.org/rfc/rfc7515.html#section-7.2.1>.
Each signer can supply protected C<extra_headers> and C<unprotected_headers>.
The payload, automatic claims, C<zip>, C<detached> and C<unencoded_payload>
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

C<encode_jwt> puts C<enc> in the shared protected header. Each recipient's
C<header> contains C<alg> and any generated key management parameters
(C<epk>, C<p2s> and C<p2c>, or the key wrapping C<iv> and C<tag>). In compact
and flattened JWE, these parameters go in the protected header instead.

 my $jwe = encode_jwt(
   serialization => 'general', payload => $data, enc => 'A256GCM',
   recipients => [
     { alg => 'RSA-OAEP-256',   key => $rsa_public, unprotected_headers => { kid => 'alice' } },
     { alg => 'ECDH-ES+A256KW', key => $ec_public,  unprotected_headers => { kid => 'bob' } },
   ],
 );
 my $decrypted = decode_jwt(
   serialization => 'general', token => $jwe, key => $ec_private,
   accepted_alg => 'ECDH-ES+A256KW', accepted_enc => 'A256GCM',
 );

C<dir> and C<ECDH-ES> are supported only for a single recipient.
For multiple recipients, use algorithms that wrap or encrypt a common key.
Recipient headers and the list of recipients are unprotected. Restrict the
allowed algorithms and use trusted keys. After checking the message
structure and header consistency, C<decode_jwt> tries recipients in order
until one satisfies the header checks and authenticates the ciphertext.
Payload decoding and claim checks run once.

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

 my $jws = encode_jwt(payload => $claims, key => $signing_key, alg => 'HS256', zip => 'deflate');
 # Specify a compression level (default 6)
 my $jws9 = encode_jwt(payload => $claims, key => $signing_key, alg => 'HS256', zip => ['deflate', 9]);

=item auto_iat

C<1> - set the C<iat> (Issued At) claim to the current time (epoch
seconds since 1970) at the moment of token encoding.

C<0> (default) - do not set the C<iat> claim.

C<auto_iat>, C<relative_exp>, C<relative_nbf> and C<auto_jti> update the
caller's payload hash in place, overwriting any existing values. These
options apply once per message and are ignored for strings and arrays.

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

=head1 KEY FORMATS

C<encode_jwt> and C<decode_jwt> accept the following forms of C<key>.
Choose the key type and length for the algorithm listed under L<encode_jwt|/encode_jwt>.

=over

=item Symmetric keys

Pass raw bytes or a JWK hash reference with C<kty> set to C<oct> and
C<k> containing the base64url-encoded key. This applies to HMAC, AES key
wrapping, direct encryption and PBES2 passwords.

   use Crypt::JWT qw(encode_jwt decode_jwt);
   use Crypt::Misc qw(encode_b64u);
   use Crypt::PRNG qw(random_bytes);

   my $key = random_bytes(32);
   my $jwk = { kty => 'oct', k => encode_b64u($key) };
   my $token = encode_jwt(payload => { sub => 'alice' }, alg => 'HS256', key => $key);
   my $claims = decode_jwt(token => $token, accepted_alg => 'HS256', key => $jwk);

=item Asymmetric keys

Pass a JWK hash reference, a scalar reference to PEM, DER or JWK JSON
data, or a matching key object. For example, sign with an RSA key object
and verify using the public key in PEM format.

   use Crypt::JWT qw(encode_jwt decode_jwt);
   use Crypt::PK::RSA;

   my $rsa = Crypt::PK::RSA->new->generate_key(256, 65537);  # 2048 bits
   my $pem = $rsa->export_key_pem('public');
   my $token = encode_jwt(payload => { sub => 'alice' }, alg => 'RS256', key => $rsa);
   my $claims = decode_jwt(token => $token, accepted_alg => 'RS256', key => \$pem);

Supported CryptX objects are L<Crypt::PK::RSA>, L<Crypt::PK::ECC>,
L<Crypt::PK::Ed25519>, L<Crypt::PK::Ed448>, L<Crypt::PK::X25519> and
L<Crypt::PK::X448>. RSA also accepts L<Crypt::OpenSSL::RSA>. For public
RSA keys, you can pass a L<Crypt::X509> or L<Crypt::OpenSSL::X509> certificate.

=back

B<Warning> Passing public key bytes as a bare scalar allows them to be
used as an HMAC secret if the verifier also accepts HMAC algorithms.
Use a reference such as C<\$pem> and set C<accepted_alg>.

By default, when verifying or decrypting with a JWK hash (including a JWK Set or
protected C<jwk> header), C<decode_jwt> checks the optional C<use>,
C<key_ops> and C<alg> metadata. C<use> must be C<sig> for JWS or C<enc>
for JWE. A C<key_ops> array must allow C<verify> for JWS or at least one
of C<decrypt>, C<unwrapKey>, C<deriveKey> or C<deriveBits> for JWE.

For JWS, a JWK's C<alg> must match the algorithm family (HS, RS, PS, ES
or EdDSA). For JWE it must match C<alg> exactly, except that C<dir> uses
C<enc> for this check. Set C<accepted_alg> and, for JWE, C<accepted_enc>
to enforce the exact algorithms you expect.

=head2 Strict key policy

B<Since: 0.040> Both functions accept C<strict_key_policy =E<gt> 1>.
This checks each key used for a cryptographic operation, including JWKs
passed as hashes or JSON references, selected from C<kid_keys> or read
from a protected C<jwk> header.

   my $token = encode_jwt(payload => $claims, alg => 'RS256',
                          key => $private_jwk, strict_key_policy => 1);
   my $data = decode_jwt(token => $token, accepted_alg => 'RS256',
                         key => $public_jwk, strict_key_policy => 1);

The JWK metadata fields remain optional. If present, C<alg> must match
exactly, including the distinction between C<EdDSA>, C<Ed25519> and
C<Ed448>. For C<dir>, C<alg> on the key must match the JWE C<enc>.
C<use> must be C<sig> for JWS or C<enc> for JWE. C<key_ops> must be an
array of unique strings consistent with C<use> and permit the operation
below (L<RFC 7517 sections 4.2-4.4|https://www.rfc-editor.org/rfc/rfc7517.html#section-4.2>).

 Key use                   encode_jwt               decode_jwt
 ------------------------  -----------------------  -----------------------
 JWS                       sign                     verify
 JWE dir                   encrypt                  decrypt
 JWE ECDH-ES variants      deriveKey or deriveBits  deriveKey or deriveBits
 JWE AES, RSA or PBES2     wrapKey                  unwrapKey

For every key format, the ECDSA curve and AES wrapping key length must
match the algorithm. The legacy C<P-256K> spelling of C<secp256k1>
remains accepted. Keep setting C<accepted_alg> and, for JWE,
C<accepted_enc> when decoding. This option leaves the configured
L<key-strength minimums|/Key-strength minimums> unchanged.

=head1 SECURITY CONSIDERATIONS

=head2 Configuration knobs

Set these package variables after loading Crypt::JWT and before calling
C<encode_jwt> or C<decode_jwt>.

=over

=item C<$Crypt::JWT::MAX_PBES2_ITER> (default C<3_000_000>)

B<Since: 0.038> Maximum accepted PBES2 C<p2c> (iteration count) on decode.
B<Since: 0.040> The same limit applies on encode. For General JWE the
limit covers the sum across all PBES2 recipients on encode and across
attempted PBES2 recipients on decode.

=item C<$Crypt::JWT::MAX_JOSE_ENTRIES> (default C<64>)

Maximum number of signatures or recipients in one General JSON message
on encode and decode. B<Since: 0.040>

=item C<$Crypt::JWT::MAX_INFLATED_SIZE> (default C<10 * 1024 * 1024>)

Maximum size (in bytes) of a payload after C<zip=DEF> inflation. Caps
memory blow-up from "zip-bomb" tokens. B<Since: 0.038>

=item C<$Crypt::JWT::MIN_HMAC_KEY_LEN> (default C<4>)

Minimum HMAC key length in bytes for signing and verification. The default
preserves backward compatibility. See L<Key-strength minimums|/Key-strength minimums>
for the sizes required by RFC 7518.
B<Since: 0.038>

=item C<$Crypt::JWT::MIN_RSA_BITS> (default C<2048>)

Minimum RSA modulus size (bits). Applies to all RSA-based algorithms
(RS256/384/512, PS256/384/512, RSA-OAEP, RSA-OAEP-256/384/512, RSA1_5).
B<Since: 0.038>

=back

=head2 Key-strength minimums

B<HMAC> Crypt::JWT intentionally keeps C<$Crypt::JWT::MIN_HMAC_KEY_LEN>
at 4 bytes by default so existing applications can continue to sign and
verify tokens with legacy keys. B<This default is below the minimum key
lengths required by L<RFC 7518 section 3.2|https://www.rfc-editor.org/rfc/rfc7518.html#section-3.2>.>
Enabling C<strict_key_policy> leaves this limit unchanged.

Use randomly generated keys of at least 32 bytes for C<HS256>, 48 bytes
for C<HS384> or 64 bytes for C<HS512>. The module applies one limit to
all three algorithms. To enforce a minimum that covers all three, set
C<$Crypt::JWT::MIN_HMAC_KEY_LEN> to C<64> at startup.

B<RSA> The default C<$Crypt::JWT::MIN_RSA_BITS> is 2048. It applies to
signing, verification, key encryption and key decryption.

=head2 RSA1_5 key encryption

B<Since: 0.039> C<decode_jwt> handles C<RSA1_5> padding errors and
incorrect CEK lengths as authentication failures
(L<RFC 7516 section 11.5|https://www.rfc-editor.org/rfc/rfc7516.html#section-11.5>).
Compact and flattened JWE report C<JWE: tag mismatch>. General JWE tries
the remaining recipients and reports a generic failure if none succeeds.
RSA decryption itself is not constant-time. Exclude C<RSA1_5> with
C<accepted_alg> unless you need it for compatibility.

=head1 SEE ALSO

L<Crypt::Cipher::AES>, L<Crypt::AuthEnc::GCM>, L<Crypt::PK::RSA>, L<Crypt::PK::ECC>, L<Crypt::KeyDerivation>, L<Crypt::KeyWrap>

=head1 LICENSE

This program is free software; you can redistribute it and/or modify it under the same terms as Perl itself.

=head1 COPYRIGHT

Copyright (c) 2015-2026 DCIT, a.s. L<https://www.dcit.cz> / Karel Miko
