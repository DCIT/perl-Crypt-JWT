package Crypt::KeyWrap;

use strict;
use warnings;

our $VERSION = '0.039_1';

use Exporter 'import';
our %EXPORT_TAGS = ( all => [qw(aes_key_wrap aes_key_unwrap gcm_key_wrap gcm_key_unwrap pbes2_key_wrap pbes2_key_unwrap ecdh_key_wrap ecdh_key_unwrap ecdhaes_key_wrap ecdhaes_key_unwrap rsa_key_wrap rsa_key_unwrap)] );
our @EXPORT_OK = ( @{ $EXPORT_TAGS{'all'} } );
our @EXPORT = qw();

use Carp;
use Crypt::Cipher;
use Crypt::AuthEnc::GCM qw(gcm_encrypt_authenticate gcm_decrypt_verify);
use Crypt::PRNG qw(random_bytes);
use Crypt::KeyDerivation qw(pbkdf2);
use Crypt::Digest qw(digest_data);
use Crypt::Misc qw(decode_b64u encode_b64u);
use Config;

# JWS: https://tools.ietf.org/html/rfc7515
# JWE: https://tools.ietf.org/html/rfc7516
# JWK: https://tools.ietf.org/html/rfc7517
# JWA: https://tools.ietf.org/html/rfc7518 - !!! this is important !!!

sub _LSB {
  my ($bytes, $data) = @_;
  my $len = length $data;
  return $len > $bytes ? substr($data, $len-$bytes, $bytes) : $data;
}

sub _MSB {
  my ($bytes, $data) = @_;
  my $len = length $data;
  return $len > $bytes ? substr($data, 0, $bytes) : $data;
}

my $UV_SIZE = $Config{uvsize};

sub _N2RAW {
  my ($bytes, $n) = @_;
  if ($bytes == 8) {
    return pack("N", 0) . pack("N", $n) if $UV_SIZE == 4; # avoid a 32-bit shift on 32-bit Perl
    return pack("N", $n >> 32) . pack("N", $n & 0xFFFFFFFF);
  }
  return pack("N", $n & 0xFFFFFFFF) if $bytes == 4;
}

sub _decode_ecdh_info {
  my ($name, $value) = @_;
  return '' unless defined $value;
  croak "concat_kdf: invalid $name" if ref $value;
  my $decoded = decode_b64u($value);
  croak "concat_kdf: invalid $name" unless defined $decoded && encode_b64u($decoded) eq $value;
  return $decoded;
}

sub aes_key_wrap {
  my ($kek, $pt_data, $cipher, $padding, $inverse) = @_;
  $cipher  = 'AES' unless defined $cipher;
  $padding = $cipher eq 'AES' ? 1 : 0 unless defined $padding;

  my ($A, $B, $P, $R);

  croak "aes_key_wrap: no KEK"     unless defined $kek;
  croak "aes_key_wrap: no PT data" unless defined $pt_data;
  my $klen = length $kek;
  croak "aes_key_wrap: invalid KEK length" unless $klen == 16 || $klen == 24 || $klen == 32;
  croak "aes_key_wrap: cipher must be AES or DES_EDE" unless $cipher eq 'AES' || $cipher eq 'DES_EDE';
  croak "aes_key_wrap: padding not allowed with DES_EDE" if $padding && $cipher eq 'DES_EDE';

  my $blck = $cipher eq 'DES_EDE' ? 4 : 8; # semiblock size in bytes, for AES 8, for 3DES 4

  # IV selection per RFC 3394 (KW, no padding) vs RFC 5649 (KWP, with padding).
  # Strict semantics: KWP always uses the alternate IV (A65959A6 || msg-len),
  # even when the message is already aligned, and KW always uses the standard
  # all-A6 IV. This matches the strict-mode behaviour Wycheproof tests for.
  my $len = length $pt_data;
  my $IV;
  if ($padding) {
    croak "aes_key_wrap: KWP only defined for AES (blck=8)" if $blck != 8;
    $IV = pack("H*", "A65959A6") . pack("N", $len);
    if ($len % $blck > 0) {
      $pt_data .= chr(0) x ($blck - ($len % $blck));
    }
  }
  else {
    croak "aes_key_wrap: pt_data length not multiply of $blck" if $len % $blck != 0;
    $IV = pack("H*", "A6" x $blck);
  }

  # Every round operates on one complete block with the same KEK.
  my $block_cipher = Crypt::Cipher->new($cipher, $kek);
  my $n = length($pt_data) / $blck;
  $P->[$_] = substr($pt_data, $_*$blck, $blck) for (0..$n-1);

  if ($n == 1) {
    return $inverse ? $block_cipher->decrypt($IV . $P->[0])
                    : $block_cipher->encrypt($IV . $P->[0]);
  }

  $A = $IV;
  $R->[$_] = $P->[$_] for (0..$n-1);

  for my $j (0..5) {
    for my $i (0..$n-1) {
      $B = $inverse ? $block_cipher->decrypt($A . $R->[$i])
                    : $block_cipher->encrypt($A . $R->[$i]);
      $A = _MSB($blck, $B) ^ _N2RAW($blck, ($n*$j)+$i+1);
      $R->[$i] = _LSB($blck, $B);
    }
  }

  my $rv = $A;
  $rv .= $R->[$_] for (0..$n-1);
  return $rv;
}

sub aes_key_unwrap {
  my ($kek, $ct_data, $cipher, $padding, $inverse) = @_;
  $cipher  = 'AES' unless defined $cipher;
  $padding = $cipher eq 'AES' ? 1 : 0 unless defined $padding;

  my ($A, $B, $C, $P, $R);

  croak "aes_key_unwrap: no KEK"     unless defined $kek;
  croak "aes_key_unwrap: no CT data" unless defined $ct_data;
  my $klen = length $kek;
  croak "aes_key_unwrap: invalid KEK length" unless $klen == 16 || $klen == 24 || $klen == 32;
  croak "aes_key_unwrap: cipher must be AES or DES_EDE" unless $cipher eq 'AES' || $cipher eq 'DES_EDE';
  croak "aes_key_unwrap: padding not allowed with DES_EDE" if $padding && $cipher eq 'DES_EDE';

  my $blck = $cipher eq 'DES_EDE' ? 4 : 8; # semiblock size in bytes, for AES 8, for 3DES 4

  # Wrapped data must be at least IV + 1 semiblock and an exact semiblock
  # multiple. Catches empty messages and trailing-byte tampering early.
  my $ct_len = length $ct_data;
  croak "aes_key_unwrap: ct too short ($ct_len bytes, need at least " . (2*$blck) . ")" if $ct_len < 2 * $blck;
  croak "aes_key_unwrap: ct length not a multiple of $blck" if $ct_len % $blck != 0;

  my $block_cipher = Crypt::Cipher->new($cipher, $kek);
  my $n = $ct_len / $blck - 1;
  $C->[$_] = substr($ct_data, $_*$blck, $blck) for (0..$n); # n+1 semiblocks

  if ($n==1) {
    $B = $inverse ? $block_cipher->encrypt($C->[0] . $C->[1])
                  : $block_cipher->decrypt($C->[0] . $C->[1]);
    $A = _MSB($blck, $B);
    $R->[0] = _LSB($blck, $B);
  }
  else {
    $A = $C->[0];
    $R->[$_] = $C->[$_+1] for (0..$n-1);
    for(my $j=5; $j>=0; $j--) {
      for(my $i=$n-1; $i>=0; $i--) {
        $B = $inverse ? $block_cipher->encrypt(($A ^ _N2RAW($blck, $n*$j+$i+1)) . $R->[$i])
                      : $block_cipher->decrypt(($A ^ _N2RAW($blck, $n*$j+$i+1)) . $R->[$i]);
        $A = _MSB($blck, $B);
        $R->[$i] = _LSB($blck, $B);
      }
    }
  }

  my $rv = '';
  $rv .= $R->[$_] for (0..$n-1);

  # IV strictness: KW (padding=0) requires the standard all-A6 IV; KWP
  # (padding=1) requires the alternate A65959A6||len IV. Each mode rejects
  # the other's IV form.
  my $A_hex = unpack("H*", $A);
  if (!$padding) {
    croak "aes_key_unwrap: unexpected IV [$A_hex] (KW expects all-A6)" unless $A_hex eq 'a6'x$blck;
    return $rv;
  }
  croak "aes_key_unwrap: KWP only defined for AES (blck=8)" if $blck != 8;
  croak "aes_key_unwrap: unexpected IV [$A_hex] (KWP expects A65959A6 prefix)" unless $A_hex =~ /^a65959a6/;
  my $msg_len = unpack("N", substr($A, 4, 4));
  my $z = length($rv) - $msg_len;
  # RFC 5649: 0 <= z < 8 (0 .. 7 zero pad bytes); msg_len must be at least 1.
  croak "aes_key_unwrap: invalid length" if $msg_len < 1 || $z < 0 || $z > 7;
  # Note: substr($rv, -0) returns the whole string, not empty; guard $z==0.
  my $tail = $z > 0 ? unpack("H*", substr($rv, -$z)) : "";
  croak "aes_key_unwrap: invalid data" unless $tail eq "00"x$z;
  return substr($rv, 0, $msg_len);
}

# AES GCM KW - https://tools.ietf.org/html/rfc7518#section-4.7

sub gcm_key_wrap {
  my ($kek, $pt_data, $aad, $cipher, $iv) = @_;
  $cipher = 'AES' unless defined $cipher;
  $iv = random_bytes(12) unless defined $iv; # 96 bits REQUIRED by RFC7518
  my ($ct_data, $tag) = gcm_encrypt_authenticate($cipher, $kek, $iv, $aad, $pt_data);
  return ($ct_data, $tag, $iv);
}

sub gcm_key_unwrap {
  my ($kek, $ct_data, $tag, $iv, $aad, $cipher) = @_;
  $cipher ||= 'AES';
  my $pt_data = gcm_decrypt_verify($cipher, $kek, $iv, $aad, $ct_data, $tag);
  return $pt_data;
}

# PBES2/PBKDF2 KW - https://tools.ietf.org/html/rfc7518#section-4.8

my %PBES2_PARAMS = (
  'PBES2-HS256+A128KW' => ['SHA256', 16],
  'PBES2-HS384+A192KW' => ['SHA384', 24],
  'PBES2-HS512+A256KW' => ['SHA512', 32],
);

sub _pbes2_kek {
  my ($where, $password, $alg, $salt, $iter) = @_;
  my $params = defined($alg) && $PBES2_PARAMS{$alg} or croak "$where: invalid alg";
  return pbkdf2($password, $alg."\x00".$salt, $iter, @$params);
}

sub pbes2_key_wrap {
  my ($kek, $pt_data, $alg, $salt, $iter) = @_;
  my $aes_key = _pbes2_kek('pbes2_key_wrap', $kek, $alg, $salt, $iter);
  # RFC 7518 sec 4.8 wraps via the AES Key Wrap algorithm in RFC 3394.
  return aes_key_wrap($aes_key, $pt_data, 'AES', 0);
}

sub pbes2_key_unwrap {
  my ($kek, $ct_data, $alg, $salt, $iter) = @_;
  my $aes_key = _pbes2_kek('pbes2_key_unwrap', $kek, $alg, $salt, $iter);
  return aes_key_unwrap($aes_key, $ct_data, 'AES', 0);
}

# RSA KW
# https://tools.ietf.org/html/rfc7518#section-4.2
# https://tools.ietf.org/html/rfc7518#section-4.3

my %RSA_PARAMS = (
  'RSA1_5'       => ['v1.5', undef],
  'RSA-OAEP'     => ['oaep', 'SHA1'],
  'RSA-OAEP-256' => ['oaep', 'SHA256'],
  'RSA-OAEP-384' => ['oaep', 'SHA384'],
  'RSA-OAEP-512' => ['oaep', 'SHA512'],
);

sub rsa_key_wrap {
  my ($kek_public, $pt_data, $alg) = @_;
  croak "rsa_key_wrap: no Crypt::PK::RSA" unless ref $kek_public eq 'Crypt::PK::RSA';
  my $params = $RSA_PARAMS{$alg} or croak "rsa_key_wrap: invalid algorithm '$alg'";
  return $kek_public->encrypt($pt_data, @$params);
}

sub rsa_key_unwrap {
  my ($kek_private, $ct_data, $alg) = @_;
  croak "rsa_key_unwrap: no Crypt::PK::RSA" unless ref $kek_private eq 'Crypt::PK::RSA';
  croak "rsa_key_unwrap: no private key" unless $kek_private->is_private;
  my $params = $RSA_PARAMS{$alg} or croak "rsa_key_unwrap: invalid algorithm '$alg'";
  return $kek_private->decrypt($ct_data, @$params);
}

# ConcatKDF - http://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-56Ar2.pdf
# ECDH KW   - https://tools.ietf.org/html/rfc7518#section-4.6

sub _concat_kdf {
  my ($hash_name, $key_size, $shared_secret, $algorithm, $apu, $apv) = @_;
  $apu = _decode_ecdh_info('apu', $apu);
  $apv = _decode_ecdh_info('apv', $apv);
  my $hsize = Crypt::Digest->hashsize($hash_name);
  my $count = int($key_size / $hsize);
  $count++ if ($key_size % $hsize) > 0;
  my $data = '';
  for my $i (1..$count) {
    $data .= digest_data($hash_name, pack("N", $i) .
                                     $shared_secret .
                                     pack("N", length($algorithm)) . $algorithm .
                                     pack("N", length($apu)) . $apu .
                                     pack("N", length($apv)) . $apv .
                                     pack("N", 8 *$key_size));
  }
  return substr($data, 0, $key_size);
}

sub _ecdh_key_class {
  my ($key, $where) = @_;
  my $class = ref $key;
  croak "$where: no Crypt::PK::(ECC|X25519|X448)" unless $class =~ /\ACrypt::PK::(?:ECC|X25519|X448)\z/;
  return $class;
}

sub _ecdh_generate_ephemeral {
  my ($key, $where) = @_;
  my $class = _ecdh_key_class($key, $where);
  return $class->new->generate_key($key->curve2hash) if $class eq 'Crypt::PK::ECC';
  return $class->new->generate_key;
}

sub _ecdh_import_ephemeral {
  my ($key, $epk, $where) = @_;
  my $class = _ecdh_key_class($key, $where);
  croak "$where: no private key" unless $key->is_private;
  return $epk if ref($epk) eq $class;
  return $class->new(ref $epk ? $epk : \$epk);
}

# RFC 7518 section 4.6.2 selects the derived length by enc for direct
# agreement and by alg for key wrapping. Crypt::JWT uses the same tables.
my %CEK_LEN = (
  A128GCM => 16, A192GCM => 24, A256GCM => 32,
  'A128CBC-HS256' => 32, 'A192CBC-HS384' => 48, 'A256CBC-HS512' => 64,
);
my %ECDH_KW_LEN = (
  'ECDH-ES+A128KW' => 16, 'ECDH-ES+A192KW' => 24, 'ECDH-ES+A256KW' => 32,
);

sub _cek_len {
  my ($enc) = @_;
  return defined($enc) ? $CEK_LEN{$enc} : undef;
}

sub _wrap_algorithms {
  return (keys %RSA_PARAMS, keys %PBES2_PARAMS, keys %ECDH_KW_LEN);
}

sub ecdh_key_wrap {
  my ($kek_public, $enc, $apu, $apv) = @_;
  my $len = _cek_len($enc) or croak "ecdh_key_wrap: invalid enc";
  my $ephemeral = _ecdh_generate_ephemeral($kek_public, 'ecdh_key_wrap');
  my $shared_secret = $ephemeral->shared_secret($kek_public);
  my $ct_data = _concat_kdf('SHA256', $len, $shared_secret, $enc, $apu, $apv);
  return ($ct_data, $ephemeral->export_key_jwk('public'));
}

sub ecdh_key_unwrap {
  my ($kek_private, $enc, $epk, $apu, $apv) = @_;
  my $len = _cek_len($enc) or croak "ecdh_key_unwrap: invalid enc";
  my $ephemeral = _ecdh_import_ephemeral($kek_private, $epk, 'ecdh_key_unwrap');
  my $shared_secret = $kek_private->shared_secret($ephemeral);
  return _concat_kdf('SHA256', $len, $shared_secret, $enc, $apu, $apv);
}

sub ecdhaes_key_wrap {
  my ($kek_public, $pt_data, $alg, $apu, $apv) = @_;
  my $len = defined($alg) && $ECDH_KW_LEN{$alg} or croak "ecdhaes_key_wrap: invalid alg";
  my $ephemeral = _ecdh_generate_ephemeral($kek_public, 'ecdhaes_key_wrap');
  my $shared_secret = $ephemeral->shared_secret($kek_public);
  my $kek = _concat_kdf('SHA256', $len, $shared_secret, $alg, $apu, $apv);
  # RFC 7518 sec 4.6 wraps via "AES Key Wrap algorithm specified in RFC 3394"
  return (aes_key_wrap($kek, $pt_data, 'AES', 0), $ephemeral->export_key_jwk('public'));
}

sub ecdhaes_key_unwrap {
  my ($kek_private, $ct_data, $alg, $epk, $apu, $apv) = @_;
  my $len = defined($alg) && $ECDH_KW_LEN{$alg} or croak "ecdhaes_key_unwrap: invalid alg";
  my $ephemeral = _ecdh_import_ephemeral($kek_private, $epk, 'ecdhaes_key_unwrap');
  my $shared_secret = $kek_private->shared_secret($ephemeral);
  my $kek = _concat_kdf('SHA256', $len, $shared_secret, $alg, $apu, $apv);
  my $pt_data = aes_key_unwrap($kek, $ct_data, 'AES', 0);
  return $pt_data;
}

1;

=pod

=head1 NAME

Crypt::KeyWrap - Key management and wrapping algorithms for JWE

=head1 SYNOPSIS

   use Crypt::KeyWrap qw(aes_key_wrap aes_key_unwrap);
   use Crypt::PRNG qw(random_bytes);

   # A192KW uses AES Key Wrap without padding.
   my $kek = random_bytes(24);  # key encryption key
   my $cek = random_bytes(32);  # content encryption key
   my $wrapped = aes_key_wrap($kek, $cek, 'AES', 0);
   my $unwrapped = aes_key_unwrap($kek, $wrapped, 'AES', 0);
   die "Key mismatch" unless $unwrapped eq $cek;

=head1 DESCRIPTION

Implements key management algorithms from L<RFC 7518|https://www.rfc-editor.org/rfc/rfc7518.html>
and the L<IANA JOSE registry|https://www.iana.org/assignments/jose/jose.xhtml>.

L<Crypt::JWT> uses these low-level functions for JWE key management.
Use L<Crypt::JWT> for complete tokens, including algorithm selection,
header validation, resource limits and serialization. Callers using
Crypt::KeyWrap directly must apply their own limits.

B<Experimental> This module's interface may change.

Supported algorithms:

 A128KW                 see: aes_key_wrap() + aes_key_unwrap()
 A192KW                 see: aes_key_wrap() + aes_key_unwrap()
 A256KW                 see: aes_key_wrap() + aes_key_unwrap()
 A128GCMKW              see: gcm_key_wrap() + gcm_key_unwrap()
 A192GCMKW              see: gcm_key_wrap() + gcm_key_unwrap()
 A256GCMKW              see: gcm_key_wrap() + gcm_key_unwrap()
 PBES2-HS256+A128KW     see: pbes2_key_wrap() + pbes2_key_unwrap()
 PBES2-HS384+A192KW     see: pbes2_key_wrap() + pbes2_key_unwrap()
 PBES2-HS512+A256KW     see: pbes2_key_wrap() + pbes2_key_unwrap()
 RSA-OAEP               see: rsa_key_wrap() + rsa_key_unwrap()
 RSA-OAEP-256           see: rsa_key_wrap() + rsa_key_unwrap()
 RSA-OAEP-384           see: rsa_key_wrap() + rsa_key_unwrap()
 RSA-OAEP-512           see: rsa_key_wrap() + rsa_key_unwrap()
 RSA1_5                 see: rsa_key_wrap() + rsa_key_unwrap()
 ECDH-ES+A128KW         see: ecdhaes_key_wrap() + ecdhaes_key_unwrap()
 ECDH-ES+A192KW         see: ecdhaes_key_wrap() + ecdhaes_key_unwrap()
 ECDH-ES+A256KW         see: ecdhaes_key_wrap() + ecdhaes_key_unwrap()
 ECDH-ES                see: ecdh_key_wrap() + ecdh_key_unwrap()

The ECDH-ES functions accept L<Crypt::PK::ECC>, L<Crypt::PK::X25519> and
L<Crypt::PK::X448> keys. B<Since: 0.040> Both direct agreement and
agreement with AES key wrapping support X25519 and X448. Supply optional
C<$apu> and C<$apv> values as unpadded base64url strings.

B<Since: 0.040> The PBES2 and ECDH functions reject unsupported
algorithm names before deriving a key. For direct ECDH-ES, C<$enc>
must be C<A128GCM>, C<A192GCM>, C<A256GCM>, C<A128CBC-HS256>,
C<A192CBC-HS384> or C<A256CBC-HS512>.

=head1 EXPORT

Nothing is exported by default.

You can export selected functions:

  use Crypt::KeyWrap qw(aes_key_wrap gcm_key_wrap pbes2_key_wrap);

Or all of them at once:

  use Crypt::KeyWrap ':all';

=head1 FUNCTIONS

=head2 aes_key_wrap

AES Key Wrap. Implements C<A128KW>, C<A192KW>, C<A256KW> from RFC 7518
section 4.4 (L<https://www.rfc-editor.org/rfc/rfc7518.html#section-4.4>) and the
underlying RFC 3394 (L<https://www.rfc-editor.org/rfc/rfc3394.html>) and RFC 5649
(L<https://www.rfc-editor.org/rfc/rfc5649.html>) constructions. Also compatible
with NIST SP 800-38F (KW, KWP, and TDEA/DES_EDE-based TKW).

   $enc_cek = aes_key_wrap($kek, $cek);
   # or
   $enc_cek = aes_key_wrap($kek, $cek, $cipher, $padding, $inverse);

   # params:
   #  $kek     .. key encryption key (16 bytes for AES128, 24 for AES192, 32 for AES256)
   #  $cek     .. content encryption key
   # optional params:
   #  $cipher  .. 'AES' (default) or 'DES_EDE'
   #  $padding .. 1 (AES default) -> KWP (RFC 5649): always uses the alternate
   #              IV (A65959A6 || msg-len) and pads $cek to a multiple of 8
   #              (DES_EDE requires 0 and defaults to 0)
   #              0 -> KW (RFC 3394): uses the standard all-A6 IV; $cek must
   #              already be a multiple of 8 (AES) or 4 (DES_EDE)
   #  $inverse .. 0 (default) or 1 - use cipher in inverse mode as defined by SP 800-38F

C<$enc_cek>, C<$cek>, and C<$kek> are binary octets.

B<Since: 0.038> KW (C<$padding=0>) and KWP (C<$padding=1>) are strictly
separated. KWP always emits the alternate IV even for already-aligned
input. JWE callers (A*KW, PBES2-*+A*KW, ECDH-ES+A*KW) all use C<$padding=0>
per RFC 7518.

=head2 aes_key_unwrap

AES Key Unwrap. The inverse of L</aes_key_wrap> implements C<A128KW>,
C<A192KW>, C<A256KW> from RFC 7518 section 4.4
(L<https://www.rfc-editor.org/rfc/rfc7518.html#section-4.4>).

   $cek = aes_key_unwrap($kek, $enc_cek);
   # or
   $cek = aes_key_unwrap($kek, $enc_cek, $cipher, $padding, $inverse);

   # params:
   #  $kek     .. key encryption key (16 bytes for AES128, 24 for AES192, 32 for AES256)
   #  $enc_cek .. encrypted content encryption key
   # optional params:
   #  $cipher  .. 'AES' (default) or 'DES_EDE'
   #  $padding .. 1 (AES default) -> KWP (RFC 5649): expects the alternate IV
   #              (A65959A6 || msg-len) and strips zero padding
   #              (DES_EDE requires 0 and defaults to 0)
   #              0 -> KW (RFC 3394): expects the standard all-A6 IV
   #  $inverse .. 0 (default) or 1 - use cipher in inverse mode as defined by SP 800-38F

C<$enc_cek>, C<$cek>, and C<$kek> are binary octets.

B<Since: 0.038> The two modes are strict and reject the other mode's IV
form. Croaks with C<aes_key_unwrap: ct too short> or C<ct length not a
multiple of $blck> on malformed input lengths.

=head2 gcm_key_wrap

AES GCM key wrap algorithm as defined in L<https://www.rfc-editor.org/rfc/rfc7518.html#section-4.7>
(implements algorithms C<A128GCMKW>, C<A192GCMKW>, C<A256GCMKW>).

   ($enc_cek, $tag, $iv) = gcm_key_wrap($kek, $cek);
   # or
   ($enc_cek, $tag, $iv) = gcm_key_wrap($kek, $cek, $aad);
   # or
   ($enc_cek, $tag, $iv) = gcm_key_wrap($kek, $cek, $aad, $cipher, $iv);

   # params:
   #  $kek     .. key encryption key (16 bytes for AES128, 24 for AES192, 32 for AES256)
   #  $cek     .. content encryption key
   # optional params:
   #  $aad     .. additional authenticated data, default: '' (empty string)
   #  $cipher  .. cipher to be used by GCM, default: 'AES'
   #  $iv      .. initialization vector (default: 12 random bytes)

Values C<$enc_cek>, C<$cek>, C<$aad>, C<$iv>, C<$tag> and C<$kek> are binary octets.

For JWE key wrapping, use the default empty C<$aad> and a fresh 12-byte
C<$iv>. The returned C<$iv> and 16-byte C<$tag> belong to the wrapped
key. The JWE ciphertext has its own IV and tag.

=head2 gcm_key_unwrap

AES GCM key unwrap algorithm as defined in L<https://www.rfc-editor.org/rfc/rfc7518.html#section-4.7>
(implements algorithms C<A128GCMKW>, C<A192GCMKW>, C<A256GCMKW>).

   $cek = gcm_key_unwrap($kek, $enc_cek, $tag, $iv);
   # or
   $cek = gcm_key_unwrap($kek, $enc_cek, $tag, $iv, $aad);
   # or
   $cek = gcm_key_unwrap($kek, $enc_cek, $tag, $iv, $aad, $cipher);

   # params:
   #  $kek     .. key encryption key (16 bytes for AES128, 24 for AES192, 32 for AES256)
   #  $enc_cek .. encrypted content encryption key
   #  $tag     .. GCM's tag
   #  $iv      .. initialization vector
   # optional params:
   #  $aad     .. additional authenticated data, default: '' (empty string)
   #  $cipher  .. cipher to be used by GCM, default: 'AES'

Values C<$enc_cek>, C<$cek>, C<$aad>, C<$iv>, C<$tag> and C<$kek> are binary octets.

Returns C<undef> if the authentication tag does not match.

=head2 pbes2_key_wrap

PBES2 key wrap algorithm as defined in L<https://www.rfc-editor.org/rfc/rfc7518.html#section-4.8>
(implements algorithms C<PBES2-HS256+A128KW>, C<PBES2-HS384+A192KW>, C<PBES2-HS512+A256KW>).

   $enc_cek = pbes2_key_wrap($kek, $cek, $alg, $salt, $iter);

   # params:
   #  $kek     .. password bytes
   #  $cek     .. content encryption key
   #  $alg     .. algorithm name e.g. 'PBES2-HS256+A128KW' (see rfc7518)
   #  $salt    .. raw salt input (at least 8 bytes for JWE)
   #  $iter    .. positive PBKDF2 iteration count (p2c)

Values C<$enc_cek>, C<$cek>, C<$salt> and C<$kek> are binary octets.

Generate a fresh random salt input for each wrap. Pass the raw bytes
corresponding to C<p2s>. The function prepends the algorithm name and a
zero byte to construct the PBKDF2 salt.

=head2 pbes2_key_unwrap

PBES2 key unwrap algorithm. The inverse of L</pbes2_key_wrap> implements
C<PBES2-HS256+A128KW>, C<PBES2-HS384+A192KW>, C<PBES2-HS512+A256KW> from
RFC 7518 section 4.8 (L<https://www.rfc-editor.org/rfc/rfc7518.html#section-4.8>).

   $cek = pbes2_key_unwrap($kek, $enc_cek, $alg, $salt, $iter);

   # params:
   #  $kek     .. password bytes
   #  $enc_cek .. encrypted content encryption key
   #  $alg     .. algorithm name e.g. 'PBES2-HS256+A128KW' (see rfc7518)
   #  $salt    .. raw salt input (at least 8 bytes for JWE)
   #  $iter    .. positive PBKDF2 iteration count (p2c)

Values C<$enc_cek>, C<$cek>, C<$salt> and C<$kek> are binary octets.

=head2 rsa_key_wrap

RSA key wrap algorithm. Implements C<RSA1_5>, C<RSA-OAEP>, and
C<RSA-OAEP-256> from RFC 7518 sections 4.2 and 4.3
(L<https://www.rfc-editor.org/rfc/rfc7518.html#section-4.2>,
L<https://www.rfc-editor.org/rfc/rfc7518.html#section-4.3>).
B<Since: 0.040> Also supports C<RSA-OAEP-384> and C<RSA-OAEP-512>, which use SHA-384
and SHA-512 respectively for both OAEP and MGF1.

   $enc_cek = rsa_key_wrap($kek, $cek, $alg);

   # params:
   #  $kek     .. RSA public key - Crypt::PK::RSA instance
   #  $cek     .. content encryption key
   #  $alg     .. algorithm name e.g. 'RSA-OAEP' (see rfc7518)

Values C<$enc_cek> and C<$cek> are binary octets.

=head2 rsa_key_unwrap

RSA key unwrap algorithm. Supports the same algorithms as L</rsa_key_wrap>.

   $cek = rsa_key_unwrap($kek, $enc_cek, $alg);

   # params:
   #  $kek     .. RSA private key - Crypt::PK::RSA instance
   #  $enc_cek .. encrypted content encryption key
   #  $alg     .. algorithm name e.g. 'RSA-OAEP' (see rfc7518)

Values C<$enc_cek> and C<$cek> are binary octets.

B<Warning> With C<RSA1_5> this low-level function can report padding
errors. Do not reveal these errors to the sender
(L<RFC 7516 section 11.5|https://www.rfc-editor.org/rfc/rfc7516.html#section-11.5>).
For JWE, use L<Crypt::JWT/decode_jwt> to handle decryption failures.

=head2 ecdhaes_key_wrap

ECDH+AESKW key agreement/wrap algorithm as defined in L<https://www.rfc-editor.org/rfc/rfc7518.html#section-4.6>
(implements algorithms C<ECDH-ES+A128KW>, C<ECDH-ES+A192KW>, C<ECDH-ES+A256KW>).

   ($enc_cek, $epk) = ecdhaes_key_wrap($kek, $cek, $alg, $apu, $apv);

   # params:
   #  $kek     .. recipient's ECDH public key object
   #  $cek     .. content encryption key
   #  $alg     .. algorithm name e.g. 'ECDH-ES+A256KW' (see rfc7518)
   # optional params:
   #  $apu     .. base64url-encoded Agreement PartyUInfo Header Parameter
   #  $apv     .. base64url-encoded Agreement PartyVInfo Header Parameter

Values C<$enc_cek> and C<$cek> are binary octets.

C<$epk> is a JSON string containing the ephemeral public JWK.
L<Crypt::JWT> converts it to a JSON object in the JWE header.

=head2 ecdhaes_key_unwrap

ECDH+AESKW key agreement/unwrap algorithm as defined in L<https://www.rfc-editor.org/rfc/rfc7518.html#section-4.6>
(implements algorithms C<ECDH-ES+A128KW>, C<ECDH-ES+A192KW>, C<ECDH-ES+A256KW>).

   $cek = ecdhaes_key_unwrap($kek, $enc_cek, $alg, $epk, $apu, $apv);

   # params:
   #  $kek     .. recipient's ECDH private key object
   #  $enc_cek .. encrypted content encryption key
   #  $alg     .. algorithm name e.g. 'ECDH-ES+A256KW' (see rfc7518)
   #  $epk     .. ephemeral public key (JWK hash, JSON string or matching key object)
   # optional params:
   #  $apu     .. base64url-encoded Agreement PartyUInfo Header Parameter
   #  $apv     .. base64url-encoded Agreement PartyVInfo Header Parameter

Values C<$enc_cek> and C<$cek> are binary octets.

=head2 ecdh_key_wrap

Direct ECDH (Ephemeral Static) key agreement as defined in L<https://www.rfc-editor.org/rfc/rfc7518.html#section-4.6>
(implements algorithm C<ECDH-ES>).

   ($cek, $epk) = ecdh_key_wrap($kek, $enc, $apu, $apv);

   # params:
   #  $kek     .. recipient's ECDH public key object
   #  $enc     .. encryption algorithm name e.g. 'A256GCM' (see rfc7518)
   # optional params:
   #  $apu     .. base64url-encoded Agreement PartyUInfo Header Parameter
   #  $apv     .. base64url-encoded Agreement PartyVInfo Header Parameter

C<$cek> is the derived content encryption key in binary octets. C<$epk>
is a JSON string containing the ephemeral public JWK. L<Crypt::JWT>
converts it to a JSON object in the JWE header.

=head2 ecdh_key_unwrap

Direct ECDH (Ephemeral Static) key agreement as defined in L<https://www.rfc-editor.org/rfc/rfc7518.html#section-4.6>
(implements algorithm C<ECDH-ES>).

   $cek = ecdh_key_unwrap($kek, $enc, $epk, $apu, $apv);

   # params:
   #  $kek     .. recipient's ECDH private key object
   #  $enc     .. encryption algorithm name e.g. 'A256GCM' (see rfc7518)
   #  $epk     .. ephemeral public key (JWK hash, JSON string or matching key object)
   # optional params:
   #  $apu     .. base64url-encoded Agreement PartyUInfo Header Parameter
   #  $apv     .. base64url-encoded Agreement PartyVInfo Header Parameter

C<$cek> is the derived content encryption key in binary octets.

=head1 SEE ALSO

L<Crypt::JWT>, L<Crypt::Cipher::AES>, L<Crypt::AuthEnc::GCM>, L<Crypt::PK::RSA>, L<Crypt::KeyDerivation>

=head1 LICENSE

This program is free software; you can redistribute it and/or modify it under the same terms as Perl itself.

=head1 COPYRIGHT

Copyright (c) 2015-2026 DCIT, a.s. L<https://www.dcit.cz> / Karel Miko
