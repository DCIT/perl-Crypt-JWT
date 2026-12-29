# NAME

Crypt::JWT - JSON Web Token (JWT), JSON Web Signature (JWS) and JSON Web Encryption (JWE)

# SYNOPSIS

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

# DESCRIPTION

Crypt::JWT encodes and decodes [JSON Web Tokens (JWT)](https://www.rfc-editor.org/rfc/rfc7519.html)
using [JSON Web Signature (JWS)](https://www.rfc-editor.org/rfc/rfc7515.html)
or [JSON Web Encryption (JWE)](https://www.rfc-editor.org/rfc/rfc7516.html).
It implements the algorithms in [JSON Web Algorithms (JWA)](https://www.rfc-editor.org/rfc/rfc7518.html)
and additional algorithms listed under [encode\_jwt](#encode_jwt).
Crypt::JWT requires [CryptX](https://metacpan.org/pod/CryptX) version 0.089 or later.

This module supports compact, flattened JSON and General JSON serialization
for JWS and JWE. General JSON supports multiple signatures on one payload
or multiple recipients of one encrypted message. JWTs as defined by
[RFC 7519 section 3](https://www.rfc-editor.org/rfc/rfc7519.html#section-3)
use compact serialization.

In JSON serialization, `protected` contains a base64url-encoded JSON
object. `header` and the shared JWE `unprotected` member are JSON objects.
Omit unused headers. For each signature or recipient, a parameter name may
appear in only one of these locations. Both `encode_jwt` and `decode_jwt`
reject overlapping names even when the values are identical.

JWTs require base64url-encoded payloads as specified in
[RFC 7797 section 7](https://www.rfc-editor.org/rfc/rfc7797.html#section-7).
For standalone JWS, `encode_jwt` and `decode_jwt` also support detached
and unencoded payloads. Both functions reject `b64=false` by default.
The only supported JWS critical extension is `b64`. Both `b64` and
`crit` must be protected.

For JWE, both functions reject `crit` because Crypt::JWT supports no critical
JWE extensions. The `zip` parameter must be in the protected header.

# EXPORT

Nothing is exported by default.

You can export selected functions:

    use Crypt::JWT qw(decode_jwt encode_jwt);

Or all of them at once:

    use Crypt::JWT ':all';

# FUNCTIONS

## decode\_jwt

    my $payload = decode_jwt(%named_args);
    my ($header, $data) = decode_jwt(%named_args, decode_header => 1);

Returns the payload. With `decode_header => 1`, use list context to
receive the header and payload. The function croaks if the message is
malformed, the verification policy fails, no recipient can decrypt the
message, or a requested claim check fails.

Claim checks operate on a decoded JSON object (a Perl hash reference).
By default, `decode_jwt` checks `exp` and `nbf` when present and ignores
`iat`. Use `verify_exp => 1` to require an expiration time.
If the payload is not a decoded object, requiring a timestamp or setting
any defined `verify_iss`, `verify_sub`, `verify_aud` or `verify_jti`
check causes an error. This includes matching against `''` or `'0'`.

[RFC 7519 sections 4.1.4-4.1.6](https://www.rfc-editor.org/rfc/rfc7519.html#section-4.1.4)
require `exp`, `nbf` and `iat` to be JSON numbers representing seconds
since the Unix epoch (NumericDate). Fractional seconds are allowed.
**Since: 0.040** Negative numbers and scientific notation are also accepted.
For backward compatibility, `decode_jwt` accepts quoted non-negative decimal
timestamps such as `"1700000000"` and `"1700000000.5"`. Quoted values
cannot contain a sign, an exponent or extra leading zeros. JSON `null`
counts as an absent claim, so validation succeeds for an optional timestamp
and fails for a required one.

Named arguments:

- token

    Mandatory. Pass the serialized JWS or JWE as a string. By default,
    `decode_jwt` accepts compact tokens (three segments for JWS, five for JWE)
    and flattened JSON.

    JSON JWS and JWE may omit `protected` when the unprotected headers
    supply the required parameters. A JSON JWS can carry `alg` in `header`
    even when `protected` is present. In JSON JWE, `header`, `unprotected`
    or both may be absent. The JWE `zip` parameter must be protected.

    An empty JWS payload and empty AES-GCM ciphertext are valid. Both fields
    can also contain the single byte `0x30` (ASCII `0`) before base64url
    encoding. Use `decode_payload => 0` to preserve the payload bytes.

- serialization

    **Since: 0.040** Set `serialization => 'general'` to require General
    JSON JWS or JWE. Set `verify_signatures` to require General JWS specifically.
    Either option rejects compact and flattened input. Otherwise, the decoder
    accepts both compact and flattened input and rejects General JSON. Setting
    `serialization` to `'compact'` or `'flattened'` does not restrict
    decoding to that format.

- key

    Supply a trusted key to verify a JWS or decrypt a JWE. Use the signer's
    public key for asymmetric signatures and the recipient's private key for
    asymmetric encryption. See [Key formats](#key-formats) for symmetric keys, JWKs, PEM,
    DER and supported key objects.

    **Since: 0.038** A bare string is always treated as a symmetric key.
    Pass public keys by reference or as key objects. Always set `accepted_alg`
    to prevent a token from selecting an unintended algorithm. For JWE,
    also set `accepted_enc`.

    An explicit `key` takes precedence over `kid_keys`, which takes precedence
    over `key_from_jwk_header`. A list of required signers in `verify_signatures`
    requires `kid_keys` and forbids an explicit `key`.

- strict\_key\_policy

    **Since: 0.040** Set to `1` to check the selected key against the exact
    algorithm and operation. Disabled by default. See ["Strict key policy"](#strict-key-policy).

- keypass

    Optional password for an encrypted private key supplied by reference
    (e.g. `key => \$pem`). Supported key formats depend on the
    corresponding CryptX module.

- kid\_keys

    Supply a trusted [JWK Set](https://www.rfc-editor.org/rfc/rfc7517.html#section-5)
    as a JSON string or hash reference. The `keys` array must contain objects.
    Each key used for lookup needs a `kid`. Duplicate IDs and sets mixing
    symmetric (`oct`) and asymmetric keys are rejected.
    **Since: 0.040** Both `'0'` and the empty string are valid IDs.

        use Crypt::JWT qw(encode_jwt decode_jwt);
        use Crypt::PK::ECC;

        my $private = Crypt::PK::ECC->new->generate_key('secp256r1');
        my $public = $private->export_key_jwk('public', 1);
        $public->{kid} = 'alice';
        my $token = encode_jwt(payload => { sub => 'alice' }, alg => 'ES256',
                               key => $private, extra_headers => { kid => 'alice' });
        my $claims = decode_jwt(token => $token, accepted_alg => 'ES256',
                                kid_keys => { keys => [$public] });

    **Since: 0.019** A hash mapping key IDs to PEM certificate strings is also
    accepted, either directly or as JSON.

        my $claims = decode_jwt(token => $token, accepted_alg => 'RS256',
                                kid_keys => { alice => $certificate_pem });

    Lookup uses `kid` and `alg` from the combined JOSE header. In JSON JWS
    each can appear in `protected` or `header`. In JSON JWE each can appear
    in `protected`, `header` (per recipient) or `unprotected` (shared).

    **INCOMPATIBLE CHANGE Since: 0.023** When using `kid_keys`, a missing or
    unknown `kid` causes decoding to fail for compact and flattened tokens.
    In General JSON, lookup applies separately to each signature or recipient.
    A missing key makes that entry unavailable. The key set itself must still
    pass all validation checks.

- verify\_signatures

    **Since: 0.040** Require General JWS JSON serialization and choose a verification
    policy ([RFC 7515 section 5.2](https://www.rfc-editor.org/rfc/rfc7515.html#section-5.2)).

    - `'any'`

        Accept the first signature that verifies with an allowed algorithm, a
        matching key and the requested header checks. This is the default for
        General JWS when `serialization => 'general'` is set.

    - `'all'`

        Every supplied signature must verify. Since a signature can be removed
        without invalidating the others, this does not establish who must sign.

    - Array reference of required key IDs

        Require at least one valid signature for each listed key ID. Supply a
        nonempty list of unique IDs and a trusted `kid_keys` mapping. Use distinct
        keys for independent signers. An explicit `key` is rejected.
        Other signatures need not verify.

    For example, require signatures from both Alice and Bob using a trusted
    JWK Set containing their public keys.

        my ($headers, $payload) = decode_jwt(
          token => $jws, kid_keys => $trusted_keys, accepted_alg => ['RS256', 'ES256'],
          verify_signatures => ['alice', 'bob'], decode_header => 1,
        );

    General JWS checks the structure and header consistency of all entries
    before applying the policy. A malformed `crit` list rejects the entire
    message. A well-formed list containing an unsupported critical extension
    disqualifies only that signature. `none` never counts as a valid signature and
    `ignore_signature` is unavailable. Payload decoding and claim checks run
    once after the signature policy succeeds.

- key\_from\_jwk\_header

    **Since: 0.023**

    Disabled by default. Set to `1` to verify a JWS with the protected `jwk`
    header if neither `key` nor `kid_keys` is supplied.

    The protected `jwk` header must contain an RSA, ECDSA, Ed25519 or Ed448 public key.
    **Since: 0.040** An embedded `OKP` key can verify `Ed25519` or `Ed448`
    signatures when `crv` matches the algorithm. For `EdDSA`, `crv` selects
    either Ed25519 or Ed448.

    **Warning** The sender supplies the embedded key. Verify that it belongs to the
    expected signer before trusting the claims ([RFC 7515 section 10.3](https://www.rfc-editor.org/rfc/rfc7515.html#section-10.3)).

- allow\_none

    Disabled by default. Set to `1` to accept an unsecured JWS with `alg`
    set to `none` and an empty signature. `accepted_alg` still applies.
    General JWS never counts `none` as a valid signature.

- ignore\_signature

    Disabled by default. Set to `1` to skip signature verification and the
    `accepted_alg` check for compact or flattened JWS. **Do not trust the
    resulting payload or header.** General JWS rejects this option.

- accepted\_alg

    Restrict the JWS signature or JWE key management algorithm to a name,
    an array reference of names or a regular expression. By default, all
    supported algorithms except `none` are allowed. Pin the expected algorithm
    for each key ([RFC 8725 section 3.1](https://www.rfc-editor.org/rfc/rfc8725.html#section-3.1)).

        my $claims = decode_jwt(token => $token, key => $rsa_public,
                                accepted_alg => 'RS256');

    For multiple allowed algorithms, use an array such as
    `['RS256', 'ES256']` or a regular expression such as `qr/\ARS(256|384|512)\z/`.

    **Since: 0.038** Unsupported argument types cause an error.

- accepted\_enc

    Restrict the JWE content encryption algorithm. The default allows all
    supported `enc` values. This check applies only to JWE, so also set
    `accepted_alg` to the expected JWE key management algorithm.

    The value can be a name such as `'A256GCM'`, an array reference such
    as `['A192GCM', 'A256GCM']` or a regular expression such as
    `qr/\AA(128|192|256)GCM\z/`. Unsupported argument types cause an error.

- detached\_payload

    **Since: 0.040** Supply the exact external payload octets for a detached JWS
    ([RFC 7515 Appendix F](https://www.rfc-editor.org/rfc/rfc7515.html#appendix-F)).
    Pass the original bytes even when the signature uses base64url encoding.
    The compact middle segment must be empty. A JSON JWS must omit
    `payload` entirely. An empty external string is valid.

        my $bytes = decode_jwt(token => $jws, key => $key, accepted_alg => 'HS256',
                               detached_payload => $content);

- unencoded\_payload

    **Since: 0.040** Set to `1` to require a standalone JWS with protected
    `b64=false` and `crit=["b64"]`. The default rejects this encoding.
    Use the same setting as the signer for inline and detached payloads in all
    three serializations. Do not enable this option for JWTs.

        my $bytes = decode_jwt(token => $jws, key => $key, accepted_alg => 'HS256',
                               unencoded_payload => 1, detached_payload => $content);

- decode\_payload

    `0` returns the payload as octets. Use this when the exact bytes matter.
    Claim checks require a decoded hash reference.

    `1` requires valid JSON and croaks on a decoding error. **Since: 0.040**
    this accepts JSON scalars as well as objects and arrays. JSON `null`
    returns Perl `undef`. A successful call can also return `0`, an empty
    string or a JSON false value. Check `$@` after `eval` to detect errors.

    `undef` (default) tries to decode JSON and falls back to octets if decoding
    fails or returns `undef`. With `detached_payload` or
    `unencoded_payload => 1`, the default is to return octets.
    Set `decode_payload => 1` to parse JSON explicitly in those cases.

- decode\_header

    By default, `decode_jwt` returns just the payload. Set `decode_header`
    to `1` to also receive the header. For JSON serialization this combines
    the protected and unprotected parameters.

        my ($header, $claims) = decode_jwt(token => $jws, key => $signing_key,
                                            accepted_alg => 'HS256', decode_header => 1);

    For General JWS, `any` returns the first successful signature's merged
    header. `all` and required key IDs return an array reference of verified
    headers in message order, one per required ID when a list is supplied.
    For General JWE, the header combines the shared headers with those of the
    first recipient whose key authenticates and decrypts the message.
    Unprotected fields, including recipient `kid` values, are hints and do
    not prove identity.

- verify\_iss

    Check the Issuer (`iss`) claim. This option and `verify_aud`,
    `verify_sub` and `verify_jti` accept the same checks. A scalar requires
    an exact string match (since 0.029), a regular expression must match the
    value, and a code reference receives the value and must return true.
    `undef` (the default) disables the check. Since 0.024, a missing claim
    fails a configured check.

        my $claims = decode_jwt(
          token => $token, key => $rsa_public, accepted_alg => 'RS256',
          verify_iss => 'https://issuer.example', verify_aud => 'my-service',
          verify_exp => 1,
        );

- verify\_aud

    Check the Audience (`aud`) claim as described under `verify_iss`.
    **Since: 0.036** If `aud` is an array, `decode_jwt` checks each element
    separately. At least one must match.

- verify\_sub

    Check the Subject (`sub`) claim as described under `verify_iss`.

- verify\_jti

    Check the JWT ID (`jti`) claim as described under `verify_iss`.

- verify\_claims

    **Since: 0.039** Supply a hash reference of checks for other claims.

        verify_claims => {
          nonce => $expected,
          azp   => qr/\Aclient/,
          amr   => sub { ref($_[0]) eq 'ARRAY' && grep { $_ eq 'otp' } @{$_[0]} },
        }

    Each check works like `verify_iss`. Verification fails if the claim is
    missing or the check is `undef`. Claims
    with dedicated checks (`exp`, `nbf`, `iat`, `iss`, `aud`, `sub` and
    `jti`) are not allowed here.

- verify\_iat

    By default, `decode_jwt` ignores the Issued At (`iat`) claim.
    Omitting `verify_iat` is equivalent to passing `0`. Passing an explicit
    `undef` enables validation when `iat` is present. Pass `1` to require
    the claim. When checked, `iat` must be at or before the current time
    plus `leeway`.

- verify\_nbf

    By default (`undef`), check the Not Before (`nbf`) claim if present.
    Pass `1` to require it or `0` to ignore it. When checked, `nbf` must
    be at or before the current time plus `leeway`.

- verify\_exp

    By default (`undef`), check the Expiration Time (`exp`) claim if present.
    Pass `1` to require it or `0` to ignore it. The token expires when the
    current time reaches `exp` plus `leeway`.

- leeway

    Clock tolerance in seconds for `verify_exp`, `verify_nbf` and
    `verify_iat`. The default is `0`.

- ignore\_claims

    Disabled by default. Set to `1` to skip all payload claim checks,
    including expiration and `verify_claims`. This leaves header checks
    such as `verify_typ` in effect.

- verify\_typ

    **Since: 0.036** A defined check requires the `typ` header parameter.
    By default (`undef`), this check is disabled.

    A code reference receives the original `typ` value and must return true.
    A regular expression must match the original value.

    In General JSON, this check runs only after a signature verifies or a
    recipient authenticates the ciphertext. A false result disqualifies that
    entry. An exception from the callback stops decoding and propagates to
    the caller, even if another signature or recipient could match.

    For a scalar check, `typ` must be a JSON string. Since 0.040, `decode_jwt` lowercases
    both strings for comparison and adds `application/` to each value that has
    no slash. For example, `verify_typ => 'JWT'` accepts `jwt` and
    `application/JWT`. Use `verify_typ => qr/\AJWT\z/` for an exact match.

- tolerate\_padding

    **Since: 0.037** Both modes accept trailing base64url padding (`=`) in
    compact tokens. The default (`0`) removes padding before verifying the
    JWS signing input or authenticating the JWE protected header. Set to `1`
    if the producer authenticated the padded form. An `=` in an unencoded
    JWS payload is always literal payload data.

## encode\_jwt

    my $token = encode_jwt(%named_args);

Returns the serialized token as a string. The default is compact serialization
with three or five `.`-separated segments. `flattened` and `general`
produce a JSON object.
Croaks on bad arguments or unsupported algorithm combinations.

Named arguments:

- payload

    Mandatory. Pass raw bytes, a hash reference or an array reference.
    `encode_jwt` serializes hashes and arrays as UTF-8 JSON with sorted
    object keys. Strings are used verbatim, including an empty string.
    Encode wide characters to bytes first.

        my $token = encode_jwt(payload => { sub => 'alice' }, key => $signing_key,
                               alg => 'HS256', serialization => 'flattened');

- detached

    **Since: 0.040** Set to `1` to sign the full JWS payload and omit it from the
    result. Compact serialization produces `header..signature`. Both flattened
    and General JSON omit the `payload` member. The signing input still uses base64url by default.
    Send the exact payload bytes separately, after any serialization or compression.

        my $jws = encode_jwt(alg => 'HS256', key => $key, payload => $content,
                             detached => 1);

- unencoded\_payload (JWS signing)

    **Since: 0.040** Set to `1` for a standalone JWS that signs the payload
    octets directly ([RFC 7797](https://www.rfc-editor.org/rfc/rfc7797.html)).
    This adds `b64=false` and `crit=["b64"]` to the protected header.
    JWTs cannot use this option. Both functions reject an unencoded payload
    when `typ` identifies a JWT.

    An inline compact payload may contain printable ASCII, including spaces,
    except for a period. An inline JSON payload must be valid UTF-8
    representing assigned Unicode characters. Use `detached => 1` for
    arbitrary bytes, including binary data and periods.

        my $jws = encode_jwt(alg => 'HS256', key => $key, payload => $content,
                             unencoded_payload => 1, detached => 1);

- alg

    Mandatory. Specify the algorithm at the top level for compact and flattened
    serialization, or in each signature or recipient for General JSON.

    **Since: 0.040** All JWS serializations reject the JWE-only options `enc`,
    `aad` and `shared_unprotected_headers`. Omit these options when signing,
    even if their values are empty or `undef`.

    For JWE, `alg` selects how the recipient obtains the content encryption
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

    **Since: 0.040** `RSA-OAEP-384` and `RSA-OAEP-512` use the named digest
    for both OAEP and MGF1 ([IANA JOSE registry](https://www.iana.org/assignments/jose/jose.xhtml)).
    All four ECDH-ES algorithms now support both X25519 and X448
    ([RFC 8037 section 3.2](https://www.rfc-editor.org/rfc/rfc8037.html#section-3.2)).

    With `dir` and `ECDH-ES`, the second compact segment is empty.
    **Since: 0.040** `encode_jwt` omits `encrypted_key` in flattened and General JSON
    ([RFC 7516 section 7.2](https://www.rfc-editor.org/rfc/rfc7516.html#section-7.2)).
    `decode_jwt` also accepts an empty `encrypted_key` string for these algorithms.

    **Since: 0.040** For all ECDH-ES variants, `encode_jwt` writes the
    ephemeral public key `epk` as a JWK object
    ([RFC 7518 section 4.6.1.1](https://www.rfc-editor.org/rfc/rfc7518.html#section-4.6.1.1)).
    With `decode_header => 1` this is a hash reference. `decode_jwt` still
    accepts the JSON string emitted by versions through 0.039.

    For JWS, `alg` selects the signature or MAC algorithm.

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

    See [Key-strength minimums](#key-strength-minimums) for the HMAC and RSA limits enforced
    by Crypt::JWT.

    **Since: 0.039** `Ed25519` and `Ed448` are supported as explicit algorithm
    names ([RFC 9864](https://www.rfc-editor.org/rfc/rfc9864.html)). `EdDSA`
    also accepts Ed448 keys.

    **Since: 0.040** `encode_jwt` uses `secp256k1` for the curve name in
    `epk` and `jwk` header objects ([RFC 8812 section 3.1](https://www.rfc-editor.org/rfc/rfc8812.html#section-3.1)).
    `decode_jwt` also accepts the legacy name `P-256K` and preserves the
    original spelling when `decode_header` is enabled.

- enc

    Mandatory for JWE. `enc` selects the content encryption algorithm.
    With `alg => 'dir'`, supply the CEK directly as `key`. The CBC-HMAC
    algorithms use half of the CEK for authentication and half for encryption.

        enc             CEK size in bytes
        --------------  -----------------
        A128GCM                16
        A192GCM                24
        A256GCM                32
        A128CBC-HS256          32
        A192CBC-HS384          48
        A256CBC-HS512          64

    **Since: 0.040** `encode_jwt` rejects unsupported `enc` values before
    generating or wrapping a CEK. `decode_jwt` checks `enc` before unwrapping
    the CEK for every JWE key management algorithm.

- key (signing or encryption)

    Supply a key to sign a JWS or encrypt a JWE. Use the signer's private
    key for asymmetric signatures and the recipient's public key for asymmetric
    encryption. `none` needs no key. See [Key formats](#key-formats).

- strict\_key\_policy (signing or encryption)

    **Since: 0.040** Set to `1` to apply ["Strict key policy"](#strict-key-policy) to every
    signer or recipient. Supply this option at the top level, including for
    General JSON. Disabled by default.

- keypass (private key password)

    Optional password for an encrypted private key supplied by reference
    (e.g. `key => \$pem`). Supported key formats depend on the
    corresponding CryptX module.

- allow\_none (unsecured JWS)

    Disabled by default. Set to `1` to allow an unsecured JWS with
    `alg => 'none'` in compact or flattened serialization.

- extra\_headers

    Optional hash reference of additional protected header parameters.
    For example, set `kid` to let the verifier select a key with `kid_keys`.
    **Since: 0.040** `encode_jwt` requires `kid` to be a JSON string in both
    protected and unprotected headers. Quote numeric IDs, for example `'123'`.

        my $token = encode_jwt(payload => $claims, key => $rsa_private,
                               alg => 'RS256', extra_headers => { kid => 'key1' });

    For ECDH-ES, supply `apu` and `apv` as unpadded base64url strings.
    For PBES2, `p2s` on input specifies the length of the random salt in
    bytes (8 to 9999, default 16). `encode_jwt` replaces it with the
    base64url-encoded salt. `p2c` is a positive integer iteration count
    (default 5000). The count must fit both `$Crypt::JWT::MAX_PBES2_ITER`
    and a signed 32-bit integer. Omit a parameter to use its default.
    Invalid counts and salt lengths cause an exception.

        my $token = encode_jwt(
          payload => $claims, key => $password, alg => 'PBES2-HS512+A256KW',
          enc => 'A256GCM', extra_headers => { p2c => 8000, p2s => 32 },
        );

    **Since: 0.040** `encode_jwt` writes `p2c` as a JSON integer even if
    supplied as a decimal digit string. `decode_jwt` also accepts legacy counts
    written as decimal digit strings. It requires a positive count within
    `$Crypt::JWT::MAX_PBES2_ITER` and at least eight decoded bytes in `p2s`
    ([RFC 7518 section 4.8.1](https://www.rfc-editor.org/rfc/rfc7518.html#section-4.8.1)).
    For General JWE, specify `p2s` and `p2c` in each PBES2 recipient's
    `unprotected_headers`.

- unprotected\_headers

    A hash reference of unprotected parameters for one signature or recipient
    in JSON serialization. `encode_jwt` omits `header` when it is empty.

- shared\_unprotected\_headers

    A hash reference of unprotected parameters shared by all recipients of a
    JSON JWE. `encode_jwt` omits `unprotected` for an empty hash.

- aad

    For JSON JWE, pass additional authenticated data as raw bytes. These bytes
    are authenticated and visible to anyone reading the message.
    `encode_jwt` omits `aad` for an empty string. `decode_jwt` authenticates
    the transmitted `aad` automatically and does not return it in the header.

- serialization (output format)

    Choose `compact` (default), `flattened` or `general`. General JSON requires
    exactly one of `signatures` or `recipients`. Specify `alg`, `key` and
    optional `keypass` inside each entry. The array must contain at least one
    entry and at most `$Crypt::JWT::MAX_JOSE_ENTRIES` (default 64).

- signatures

    **Since: 0.040** An array reference of signing configurations for
    [General JWS JSON serialization](https://www.rfc-editor.org/rfc/rfc7515.html#section-7.2.1).
    Each signer can supply protected `extra_headers` and `unprotected_headers`.
    The payload, automatic claims, `zip`, `detached` and `unencoded_payload`
    are shared. All signatures use the same effective `b64` value.

        my $jws = encode_jwt(
          serialization => 'general', payload => $data,
          signatures => [
            { alg => 'RS256', key => $rsa_private, extra_headers => { kid => 'alice' } },
            { alg => 'ES256', key => $ec_private,  extra_headers => { kid => 'bob' } },
          ],
        );

- recipients

    **Since: 0.040** An array reference of recipient configurations for
    [General JWE JSON serialization](https://www.rfc-editor.org/rfc/rfc7516.html#section-7.2.1).
    Each recipient has an independent key and can supply `unprotected_headers`.
    Specify `enc`, `extra_headers` (protected), `shared_unprotected_headers`,
    `zip` and `aad` at the top level. The payload is encrypted once.
    Every recipient can independently recover the same content encryption key.

    `encode_jwt` puts `enc` in the shared protected header. Each recipient's
    `header` contains `alg` and any generated key management parameters
    (`epk`, `p2s` and `p2c`, or the key wrapping `iv` and `tag`). In compact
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

    `dir` and `ECDH-ES` are supported only for a single recipient.
    For multiple recipients, use algorithms that wrap or encrypt a common key.
    Recipient headers and the list of recipients are unprotected. Restrict the
    allowed algorithms and use trusted keys. After checking the message
    structure and header consistency, `decode_jwt` tries recipients in order
    until one satisfies the header checks and authenticates the ciphertext.
    Payload decoding and claim checks run once.

- zip

    Compression is disabled by default (`undef`). The only supported method
    is `'deflate'`, which sets `zip` to `DEF` in the protected header.
    For JWE, this follows
    [RFC 7516 section 4.1.3](https://www.rfc-editor.org/rfc/rfc7516.html#section-4.1.3).

    For JWS, `zip => 'deflate'` is a **proprietary Crypt::JWT extension**.
    `encode_jwt` compresses the payload before signing it. `decode_jwt`
    automatically decompresses it after signature verification. Other JOSE
    libraries may reject the JWS or verify the signature and return the
    compressed bytes. Omit `zip` for JWS unless all recipients support this
    extension.

        my $jws = encode_jwt(payload => $claims, key => $signing_key, alg => 'HS256', zip => 'deflate');
        # Specify a compression level (default 6)
        my $jws9 = encode_jwt(payload => $claims, key => $signing_key, alg => 'HS256', zip => ['deflate', 9]);

- auto\_iat

    `1` - set the `iat` (Issued At) claim to the current time (epoch
    seconds since 1970) at the moment of token encoding.

    `0` (default) - do not set the `iat` claim.

    `auto_iat`, `relative_exp`, `relative_nbf` and `auto_jti` update the
    caller's payload hash in place, overwriting any existing values. These
    options apply once per message and are ignored for strings and arrays.

- relative\_exp

    Set the `exp` (Expiration Time) claim to current time + `relative_exp`
    value (in seconds). See note under `auto_iat` about HASH-ref payloads.

- relative\_nbf

    Set the `nbf` (Not Before) claim to current time + `relative_nbf`
    value (in seconds). See note under `auto_iat` about HASH-ref payloads.

- auto\_jti

    **Since: 0.039**

    `1` - set the `jti` (JWT ID) claim to a random UUID version 4
    (e.g. `6b442cc8-8889-471f-a94d-33ab0c7a4d21`). A `jti` value already
    present in the payload is overwritten.

    `0` (default) - do not set the `jti` claim.

    See note under `auto_iat` about HASH-ref payloads.

# KEY FORMATS

`encode_jwt` and `decode_jwt` accept the following forms of `key`.
Choose the key type and length for the algorithm listed under [encode\_jwt](#encode_jwt).

- Symmetric keys

    Pass raw bytes or a JWK hash reference with `kty` set to `oct` and
    `k` containing the base64url-encoded key. This applies to HMAC, AES key
    wrapping, direct encryption and PBES2 passwords.

        use Crypt::JWT qw(encode_jwt decode_jwt);
        use Crypt::Misc qw(encode_b64u);
        use Crypt::PRNG qw(random_bytes);

        my $key = random_bytes(32);
        my $jwk = { kty => 'oct', k => encode_b64u($key) };
        my $token = encode_jwt(payload => { sub => 'alice' }, alg => 'HS256', key => $key);
        my $claims = decode_jwt(token => $token, accepted_alg => 'HS256', key => $jwk);

- Asymmetric keys

    Pass a JWK hash reference, a scalar reference to PEM, DER or JWK JSON
    data, or a matching key object. For example, sign with an RSA key object
    and verify using the public key in PEM format.

        use Crypt::JWT qw(encode_jwt decode_jwt);
        use Crypt::PK::RSA;

        my $rsa = Crypt::PK::RSA->new->generate_key(256, 65537);  # 2048 bits
        my $pem = $rsa->export_key_pem('public');
        my $token = encode_jwt(payload => { sub => 'alice' }, alg => 'RS256', key => $rsa);
        my $claims = decode_jwt(token => $token, accepted_alg => 'RS256', key => \$pem);

    Supported CryptX objects are [Crypt::PK::RSA](https://metacpan.org/pod/Crypt%3A%3APK%3A%3ARSA), [Crypt::PK::ECC](https://metacpan.org/pod/Crypt%3A%3APK%3A%3AECC),
    [Crypt::PK::Ed25519](https://metacpan.org/pod/Crypt%3A%3APK%3A%3AEd25519), [Crypt::PK::Ed448](https://metacpan.org/pod/Crypt%3A%3APK%3A%3AEd448), [Crypt::PK::X25519](https://metacpan.org/pod/Crypt%3A%3APK%3A%3AX25519) and
    [Crypt::PK::X448](https://metacpan.org/pod/Crypt%3A%3APK%3A%3AX448). RSA also accepts [Crypt::OpenSSL::RSA](https://metacpan.org/pod/Crypt%3A%3AOpenSSL%3A%3ARSA). For public
    RSA keys, you can pass a [Crypt::X509](https://metacpan.org/pod/Crypt%3A%3AX509) or [Crypt::OpenSSL::X509](https://metacpan.org/pod/Crypt%3A%3AOpenSSL%3A%3AX509) certificate.

**Warning** Passing public key bytes as a bare scalar allows them to be
used as an HMAC secret if the verifier also accepts HMAC algorithms.
Use a reference such as `\$pem` and set `accepted_alg`.

By default, when verifying or decrypting with a JWK hash (including a JWK Set or
protected `jwk` header), `decode_jwt` checks the optional `use`,
`key_ops` and `alg` metadata. `use` must be `sig` for JWS or `enc`
for JWE. A `key_ops` array must allow `verify` for JWS or at least one
of `decrypt`, `unwrapKey`, `deriveKey` or `deriveBits` for JWE.

For JWS, a JWK's `alg` must match the algorithm family (HS, RS, PS, ES
or EdDSA). For JWE it must match `alg` exactly, except that `dir` uses
`enc` for this check. Set `accepted_alg` and, for JWE, `accepted_enc`
to enforce the exact algorithms you expect.

## Strict key policy

**Since: 0.040** Both functions accept `strict_key_policy => 1`.
This checks each key used for a cryptographic operation, including JWKs
passed as hashes or JSON references, selected from `kid_keys` or read
from a protected `jwk` header.

    my $token = encode_jwt(payload => $claims, alg => 'RS256',
                           key => $private_jwk, strict_key_policy => 1);
    my $data = decode_jwt(token => $token, accepted_alg => 'RS256',
                          key => $public_jwk, strict_key_policy => 1);

The JWK metadata fields remain optional. If present, `alg` must match
exactly, including the distinction between `EdDSA`, `Ed25519` and
`Ed448`. For `dir`, `alg` on the key must match the JWE `enc`.
`use` must be `sig` for JWS or `enc` for JWE. `key_ops` must be an
array of unique strings consistent with `use` and permit the operation
below ([RFC 7517 sections 4.2-4.4](https://www.rfc-editor.org/rfc/rfc7517.html#section-4.2)).

    Key use                   encode_jwt               decode_jwt
    ------------------------  -----------------------  -----------------------
    JWS                       sign                     verify
    JWE dir                   encrypt                  decrypt
    JWE ECDH-ES variants      deriveKey or deriveBits  deriveKey or deriveBits
    JWE AES, RSA or PBES2     wrapKey                  unwrapKey

For every key format, the ECDSA curve and AES wrapping key length must
match the algorithm. The legacy `P-256K` spelling of `secp256k1`
remains accepted. Keep setting `accepted_alg` and, for JWE,
`accepted_enc` when decoding. This option leaves the configured
[key-strength minimums](#key-strength-minimums) unchanged.

# SECURITY CONSIDERATIONS

## Configuration knobs

Set these package variables after loading Crypt::JWT and before calling
`encode_jwt` or `decode_jwt`.

- `$Crypt::JWT::MAX_PBES2_ITER` (default `3_000_000`)

    **Since: 0.038** Maximum accepted PBES2 `p2c` (iteration count) on decode.
    **Since: 0.040** The same limit applies on encode. For General JWE the
    limit covers the sum across all PBES2 recipients on encode and across
    attempted PBES2 recipients on decode.

- `$Crypt::JWT::MAX_JOSE_ENTRIES` (default `64`)

    Maximum number of signatures or recipients in one General JSON message
    on encode and decode. **Since: 0.040**

- `$Crypt::JWT::MAX_INFLATED_SIZE` (default `10 * 1024 * 1024`)

    Maximum size (in bytes) of a payload after `zip=DEF` inflation. Caps
    memory blow-up from "zip-bomb" tokens. **Since: 0.038**

- `$Crypt::JWT::MIN_HMAC_KEY_LEN` (default `4`)

    Minimum HMAC key length in bytes for signing and verification. The default
    preserves backward compatibility. See [Key-strength minimums](#key-strength-minimums)
    for the sizes required by RFC 7518.
    **Since: 0.038**

- `$Crypt::JWT::MIN_RSA_BITS` (default `2048`)

    Minimum RSA modulus size (bits). Applies to all RSA-based algorithms
    (RS256/384/512, PS256/384/512, RSA-OAEP, RSA-OAEP-256/384/512, RSA1\_5).
    **Since: 0.038**

## Key-strength minimums

**HMAC** Crypt::JWT intentionally keeps `$Crypt::JWT::MIN_HMAC_KEY_LEN`
at 4 bytes by default so existing applications can continue to sign and
verify tokens with legacy keys. **This default is below the minimum key
lengths required by [RFC 7518 section 3.2](https://www.rfc-editor.org/rfc/rfc7518.html#section-3.2).**
Enabling `strict_key_policy` leaves this limit unchanged.

Use randomly generated keys of at least 32 bytes for `HS256`, 48 bytes
for `HS384` or 64 bytes for `HS512`. The module applies one limit to
all three algorithms. To enforce a minimum that covers all three, set
`$Crypt::JWT::MIN_HMAC_KEY_LEN` to `64` at startup.

**RSA** The default `$Crypt::JWT::MIN_RSA_BITS` is 2048. It applies to
signing, verification, key encryption and key decryption.

## RSA1\_5 key encryption

**Since: 0.039** `decode_jwt` handles `RSA1_5` padding errors and
incorrect CEK lengths as authentication failures
([RFC 7516 section 11.5](https://www.rfc-editor.org/rfc/rfc7516.html#section-11.5)).
Compact and flattened JWE report `JWE: tag mismatch`. General JWE tries
the remaining recipients and reports a generic failure if none succeeds.
RSA decryption itself is not constant-time. Exclude `RSA1_5` with
`accepted_alg` unless you need it for compatibility.

# SEE ALSO

[Crypt::Cipher::AES](https://metacpan.org/pod/Crypt%3A%3ACipher%3A%3AAES), [Crypt::AuthEnc::GCM](https://metacpan.org/pod/Crypt%3A%3AAuthEnc%3A%3AGCM), [Crypt::PK::RSA](https://metacpan.org/pod/Crypt%3A%3APK%3A%3ARSA), [Crypt::PK::ECC](https://metacpan.org/pod/Crypt%3A%3APK%3A%3AECC), [Crypt::KeyDerivation](https://metacpan.org/pod/Crypt%3A%3AKeyDerivation), [Crypt::KeyWrap](https://metacpan.org/pod/Crypt%3A%3AKeyWrap)

# LICENSE

This program is free software; you can redistribute it and/or modify it under the same terms as Perl itself.

# COPYRIGHT

Copyright (c) 2015-2026 DCIT, a.s. [https://www.dcit.cz](https://www.dcit.cz) / Karel Miko
