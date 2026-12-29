use strict;
use warnings;
use Test::More;

use Crypt::JWT qw(decode_jwt encode_jwt);
use Crypt::PK::ECC;
use JSON qw(encode_json decode_json);

### JWS - test case from https://github.com/Spomky-Labs/jose

my $key1 = {
        'kid' => 'e9bc097a-ce51-4036-9562-d2ade882db0d',
        'kty' => 'EC',
        'crv' => 'P-256',
        'x'   => 'f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU',
        'y'   => 'x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0',
        'd'   => 'jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI',
};

my $jws = '{"payload":"eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ","protected":"eyJhbGciOiJFUzI1NiJ9","header":{"kid":"e9bc097a-ce51-4036-9562-d2ade882db0d"},"signature":"DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q"}';

my ($header, $data) = decode_jwt(token=>$jws, key=>$key1, verify_exp=>0, decode_header=>1);
is($data->{iss}, "joe");
is($data->{exp}, 1300819380);
is($header->{alg}, "ES256");
is($header->{kid}, "e9bc097a-ce51-4036-9562-d2ade882db0d");

#-------------------------------------------------------------------------------
#Example from RFC 7516 (JWE)

{
    #https://tools.ietf.org/html/rfc7516#appendix-A.2.3
    my $jwk_hr = {
        kty => "RSA",
        n => "sXchDaQebHnPiGvyDOAT4saGEUetSyo9MKLOoWFsueri23bOdgWp4Dy1WlUzewbgBHod5pcM9H95GQRV3JDXboIRROSBigeC5yjU1hGzHHyXss8UDprecbAYxknTcQkhslANGRUZmdTOQ5qTRsLAt6BTYuyvVRdhS8exSZEy_c4gs_7svlJJQ4H9_NxsiIoLwAEk7-Q3UXERGYw_75IDrGA84-lA_-Ct4eTlXHBIY2EaV7t7LjJaynVJCpkv4LKjTTAumiGUIuQhrNhZLuF_RJLqHpM2kgWFLU7-VTdL1VbC2tejvcI2BlMkEpk1BzBZI0KQB0GaDWFLN-aEAw3vRw",
        e => "AQAB",
        d => "VFCWOqXr8nvZNyaaJLXdnNPXZKRaWCjkU5Q2egQQpTBMwhprMzWzpR8Sxq1OPThh_J6MUD8Z35wky9b8eEO0pwNS8xlh1lOFRRBoNqDIKVOku0aZb-rynq8cxjDTLZQ6Fz7jSjR1Klop-YKaUHc9GsEofQqYruPhzSA-QgajZGPbE_0ZaVDJHfyd7UUBUKunFMScbflYAAOYJqVIVwaYR5zWEEceUjNnTNo_CVSj-VvXLO5VZfCUAVLgW4dpf1SrtZjSt34YLsRarSb127reG_DUwg9Ch-KyvjT1SkHgUWRVGcyly7uvVGRSDwsXypdrNinPA4jlhoNdizK2zF2CWQ",
        p => "9gY2w6I6S6L0juEKsbeDAwpd9WMfgqFoeA9vEyEUuk4kLwBKcoe1x4HG68ik918hdDSE9vDQSccA3xXHOAFOPJ8R9EeIAbTi1VwBYnbTp87X-xcPWlEPkrdoUKW60tgs1aNd_Nnc9LEVVPMS390zbFxt8TN_biaBgelNgbC95sM",
        q => "uKlCKvKv_ZJMVcdIs5vVSU_6cPtYI1ljWytExV_skstvRSNi9r66jdd9-yBhVfuG4shsp2j7rGnIio901RBeHo6TPKWVVykPu1iYhQXw1jIABfw-MVsN-3bQ76WLdt2SDxsHs7q7zPyUyHXmps7ycZ5c72wGkUwNOjYelmkiNS0",
        dp => "w0kZbV63cVRvVX6yk3C8cMxo2qCM4Y8nsq1lmMSYhG4EcL6FWbX5h9yuvngs4iLEFk6eALoUS4vIWEwcL4txw9LsWH_zKI-hwoReoP77cOdSL4AVcraHawlkpyd2TWjE5evgbhWtOxnZee3cXJBkAi64Ik6jZxbvk-RR3pEhnCs",
        dq => "o_8V14SezckO6CNLKs_btPdFiO9_kC1DsuUTd2LAfIIVeMZ7jn1Gus_Ff7B7IVx3p5KuBGOVF8L-qifLb6nQnLysgHDh132NDioZkhH7mI7hPG-PYE_odApKdnqECHWw0J-F0JWnUd6D2B_1TvF9mXA2Qx-iGYn8OVV1Bsmp6qU",
        qi => "eNho5yRBEBxhGBtQRww9QirZsB66TrfFReG_CcteI1aCneT0ELGhYlRlCtUkTRclIfuEPmNsNDPbLoLqqCVznFbvdB7x-Tl-m0l_eFTj2KiqwGqE9PZB9nNTwMVvH3VRRSLWACvPnSiwP8N5Usy-WRXS-V7TbpxIhvepTfE0NNo",
    };

    #https://tools.ietf.org/html/rfc7516#appendix-A.3.3
    my $key = { "kty" => "oct", "k" => "GawgguFyGrWKav7AX4VKUg" };

    #https://tools.ietf.org/html/rfc7516#appendix-A.5
    my $jwe_flattened = JSON::encode_json(
        {
            protected     => "eyJlbmMiOiJBMTI4Q0JDLUhTMjU2In0",
            unprotected   => { "jku" => "https://server.example.com/keys.jwks" },
            header        => { "alg" => "A128KW", "kid" => "7" },
            encrypted_key => "6KB707dM9YTIgHtLvtgWQ8mKwboJW3of9locizkDTHzBC2IlrT1oOQ",
            iv            => "AxY8DCtDaGlsbGljb3RoZQ",
            ciphertext    => "KDlTtXchhZTGufMYmOYGS4HffxPSUrfmqCHXaI9wOGY",
            tag           => "Mz-VPPyU4RlcuYv1IwIvzw",
        },
    );

    my ($header, $data) = decode_jwt(token=>$jwe_flattened, key=>$key, verify_exp=>0, decode_header=>1);

    #diag explain $header;
    #diag explain $data;
}

my $oct = '0123456789abcdef';

# RFC 7515 sections 7.2.1 and 7.2.2
my %jws_args = (serialization => 'flattened', alg => 'HS256', key => $oct, payload => 'test');
my $empty = decode_json(encode_jwt(%jws_args, unprotected_headers => {}));
ok(!exists $empty->{header}, 'JWS omits empty header');
my $nonempty = decode_json(encode_jwt(%jws_args, unprotected_headers => {kid => '0'}));
is_deeply($nonempty->{header}, {kid => '0'}, 'JWS keeps nonempty header');

# RFC 7516 sections 7.2.1 and 7.2.2
my %args = (serialization => 'flattened', enc => 'A128GCM', payload => 'test');
for my $alg (qw(dir ECDH-ES)) {
    my $key = $alg eq 'dir' ? $oct : Crypt::PK::ECC->new->generate_key('secp256r1');
    my $token = encode_jwt(%args, alg => $alg, key => $key);
    my $jwe = decode_json($token);
    ok(!exists $jwe->{encrypted_key}, "$alg omits encrypted_key");
    is(decode_jwt(token => $token, key => $key), 'test', "$alg without optional members");

    $jwe->{encrypted_key} = '';
    is(decode_jwt(token => encode_json($jwe), key => $key), 'test', "$alg accepts legacy empty encrypted_key");
}

my $wrapped = decode_json(encode_jwt(%args, alg => 'A128KW', key => $oct));
ok(length $wrapped->{encrypted_key}, 'A128KW includes the wrapped key');
for my $optional (
    {},
    { header => { kid => 'key1' } },
    { unprotected => { typ => 'JWT' } },
    { header => { kid => 'key1' }, unprotected => { typ => 'JWT' } },
) {
    my $token = encode_json({ %$wrapped, %$optional });
    my ($hdr, $payload) = decode_jwt(token => $token, key => $oct, decode_header => 1);
    my $label = join(' + ', 'protected', sort keys %$optional);
    is($payload, 'test', "decrypt with $label");
    is_deeply($hdr, { alg => 'A128KW', enc => 'A128GCM', map { %$_ } values %$optional }, "merge $label");

    my $jwe = decode_json(encode_jwt(%args, alg => 'A128KW', key => $oct,
                                     unprotected_headers => $optional->{header} || {},
                                     shared_unprotected_headers => $optional->{unprotected} || {}));
    for my $name (qw(header unprotected)) {
        if (exists $optional->{$name}) {
            is_deeply($jwe->{$name}, $optional->{$name}, "keep $name with $label");
        }
        else {
            ok(!exists $jwe->{$name}, "omit empty $name with $label");
        }
    }
}

for my $name (qw(header unprotected)) {
    for my $bad (undef, 0, []) {
        my $token = encode_json({ %$wrapped, $name => $bad });
        eval { decode_jwt(token => $token, key => $oct) };
        like($@, qr/JWE: invalid '$name'/, "reject non-object $name");
    }
}

# RFC 7515 and RFC 7516 section 7.2.1 require disjoint header names,
# regardless of the values or which layer supplied the parameter.
my %jwe_args = (%args, alg => 'dir', key => $oct);
for my $case (
    [\%jws_args, 'header', alg => 'HS256'],
    [{%jws_args, zip => 'deflate'}, 'header', zip => 'DEF'],
    [{%jws_args, extra_headers => {custom => undef}}, 'header', custom => 0],
    [\%jwe_args, 'header', alg => 'dir'],
    [\%jwe_args, 'unprotected', enc => 'A256GCM'],
    [{%jwe_args, unprotected_headers => {custom => ''}}, 'unprotected', custom => undef],
    [{%jwe_args, alg => 'A128GCMKW'}, 'header', iv => 'generated'],
    [{%jwe_args, alg => 'A128GCMKW'}, 'unprotected', tag => 'generated'],
    [{%jwe_args, alg => 'PBES2-HS256+A128KW'}, 'header', p2c => 5000],
    [{%jwe_args, alg => 'ECDH-ES', key => $key1}, 'unprotected', epk => {}],
) {
    my ($opts, $where, $name, $value) = @$case;
    my $what = exists $opts->{enc} ? 'JWE' : 'JWS';
    my $arg = $where eq 'header' ? 'unprotected_headers' : 'shared_unprotected_headers';
    my $error = qr/$what: duplicate header parameter '$name'/;
    eval { encode_jwt(%$opts, $arg => {$name => $value}) };
    like($@, $error, "$what rejects duplicate $name in $where on encode");

    my $token = decode_json(encode_jwt(%$opts));
    $token->{$where} = {$name => $value};
    eval { decode_jwt(token => encode_json($token), key => $opts->{key}) };
    like($@, $error, "$what rejects duplicate $name in $where on decode");
}

my $distinct = encode_jwt(%jwe_args, extra_headers => {kid => '1'},
                          unprotected_headers => {Kid => '2'}, shared_unprotected_headers => {KID => '3'});
my ($merged) = decode_jwt(token => $distinct, key => $oct, decode_header => 1);
is_deeply([@$merged{qw(kid Kid KID)}], [qw(1 2 3)], 'header names are case-sensitive');

# With only protected headers, compact and flattened tokens carry the same
# authenticated segments. Change the serialization without re-signing or
# re-encrypting, including the empty encrypted key for direct encryption.
for my $alg (qw(HS256 dir A128GCMKW)) {
    my $jws = $alg eq 'HS256';
    my @names = $jws ? qw(protected payload signature) : qw(protected encrypted_key iv ciphertext tag);
    my $key = $jws ? 'k' x 32 : $oct;
    for my $format (qw(compact flattened)) {
        my $extra = {kid => '0', typ => 'JWT'};
        my $token = encode_jwt(alg => $alg, key => $key, serialization => $format, extra_headers => $extra,
                               strict_key_policy => 1, payload => {sub => 'alice'}, ($jws ? () : (enc => 'A128GCM')));
        is_deeply($extra, {kid => '0', typ => 'JWT'}, "$format $alg leaves caller headers alone");
        if ($format eq 'compact') {
            my %json;
            @json{@names} = split /\./, $token, -1;
            delete $json{encrypted_key} if $alg eq 'dir';
            $token = encode_json(\%json);
        }
        else {
            my $json = decode_json($token);
            $token = join '.', map { exists $json->{$_} ? $json->{$_} : '' } @names;
        }
        my $calls = 0;
        my ($hdr, $payload) = decode_jwt(token => $token, key => $key, accepted_alg => $alg,
            strict_key_policy => 1, decode_header => 1, verify_sub => 'alice',
            verify_typ => sub { ++$calls; $_[0] eq 'JWT' });
        is($calls, 1, "$format $alg verifies typ once after conversion");
        is($hdr->{kid}, '0', "$format $alg retains the protected kid");
        is_deeply($payload, {sub => 'alice'}, "$format $alg authenticates in the other serialization");
    }
}

done_testing;
