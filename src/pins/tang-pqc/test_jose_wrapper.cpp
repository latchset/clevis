// vim: set tabstop=8 shiftwidth=4 softtabstop=4 expandtab smarttab colorcolumn=80:
//
// Copyright (c) 2026 Red Hat, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program.  If not, see <http://www.gnu.org/licenses/>.

#include "jose_wrapper.h"
#include "jose_types.h"

#include <cassert>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

using namespace clevis;

static int failures = 0;

static void check(bool cond, const char* name)
{
    if (cond) {
        std::cerr << "  PASS: " << name << "\n";
    } else {
        std::cerr << "  FAIL: " << name << "\n";
        ++failures;
    }
}

template<typename Fn>
static bool rejects(Fn&& fn)
{
    try {
        fn();
    } catch (const PinError&) {
        return true;
    } catch (...) {
        return false;
    }
    return false;
}

static void testGenerateEcKey()
{
    std::cerr << "== testGenerateEcKey ==\n";
    auto key = JoseWrapper::generateKey(
        "{\"alg\":\"ECMR\",\"crv\":\"P-256\"}");
    check(key != nullptr, "key generated");

    auto kty = json_string_value(json_object_get(key.get(), "kty"));
    check(kty && std::strcmp(kty, "EC") == 0, "kty is EC");

    auto crv = json_string_value(json_object_get(key.get(), "crv"));
    check(crv && std::strcmp(crv, "P-256") == 0, "crv is P-256");

    auto d = json_object_get(key.get(), "d");
    check(d != nullptr, "private key component present");
}

static void testPublicKey()
{
    std::cerr << "== testPublicKey ==\n";
    auto key = JoseWrapper::generateKey(
        "{\"alg\":\"ECMR\",\"crv\":\"P-256\"}");
    auto pub = JoseWrapper::publicKey(key.get());

    check(pub != nullptr, "public key extracted");

    auto d = json_object_get(pub.get(), "d");
    check(d == nullptr, "private component stripped");

    auto x = json_string_value(json_object_get(pub.get(), "x"));
    check(x != nullptr, "x coordinate present");

    auto y = json_string_value(json_object_get(pub.get(), "y"));
    check(y != nullptr, "y coordinate present");
}

static void testKeyExchange()
{
    std::cerr << "== testKeyExchange ==\n";
    auto keyA = JoseWrapper::generateKey(
        "{\"alg\":\"ECMR\",\"crv\":\"P-256\"}");
    auto keyB = JoseWrapper::generateKey(
        "{\"alg\":\"ECMR\",\"crv\":\"P-256\"}");
    auto pubB = JoseWrapper::publicKey(keyB.get());

    auto result = JoseWrapper::keyExchange(keyA.get(), pubB.get());
    check(result != nullptr, "ECDH succeeds");

    auto x = json_string_value(json_object_get(result.get(), "x"));
    check(x != nullptr, "result has x coordinate");
}

static void testKemRoundTrip()
{
    std::cerr << "== testKemRoundTrip ==\n";
    auto kemKey = JoseWrapper::generateKey(
        "{\"alg\":\"ML-KEM-768\"}");
    check(kemKey != nullptr, "KEM key generated");

    auto kemPub = JoseWrapper::publicKey(kemKey.get());
    check(kemPub != nullptr, "KEM public key extracted");

    auto [ct, ss] = JoseWrapper::encapsulate(kemPub.get());
    check(!ct.empty(), "ciphertext produced");
    check(ss != nullptr, "shared secret produced");

    auto ssK = json_string_value(json_object_get(ss.get(), "k"));
    check(ssK != nullptr, "shared secret has k field");

    auto recovered = JoseWrapper::decapsulate(kemKey.get(), ct);
    check(recovered != nullptr, "decapsulation succeeds");

    auto recK = json_string_value(
        json_object_get(recovered.get(), "k"));
    check(recK != nullptr, "recovered has k field");
    check(std::strcmp(ssK, recK) == 0,
          "encap/decap shared secrets match");
}

static void testBase64RoundTrip()
{
    std::cerr << "== testBase64RoundTrip ==\n";
    std::string original = "Hello, NBDE hybrid PQC!";
    std::vector<uint8_t> data(original.begin(), original.end());

    auto encoded = JoseWrapper::base64UrlEncode(data);
    check(!encoded.empty(), "encoding produces output");

    auto decoded = JoseWrapper::base64UrlDecode(encoded);
    std::string result(decoded.begin(), decoded.end());
    check(result == original, "round trip preserves data");
}

static void testJsonParseStrict()
{
    std::cerr << "== testJsonParseStrict ==\n";
    auto ok = jsonParseStrict("{\"a\":1}");
    check(ok != nullptr, "valid JSON parses");

    // json_loads resolves duplicate members last-wins; the network
    // parser must reject them so both ends of the protocol parse
    // wire data identically.
    check(rejects([&] {
        jsonParseStrict("{\"a\":1,\"a\":2}");
    }), "duplicate members are rejected");

    // An embedded NUL must fail the parse instead of truncating the
    // input and silently accepting the leading document.
    std::string withNul("{\"a\":1}");
    withNul += '\0';
    withNul += "{\"smuggled\":2}";
    check(rejects([&] {
        jsonParseStrict(withNul);
    }), "data after an embedded NUL is rejected");
}

static void testJwsPayloadRejectsDuplicates()
{
    std::cerr << "== testJwsPayloadRejectsDuplicates ==\n";
    std::string dupPayload =
        "{\"keys\":[],\"keys\":[{\"kty\":\"oct\",\"k\":\"AAAA\"}]}";
    auto b64 = JoseWrapper::base64UrlEncode(
        std::vector<uint8_t>(dupPayload.begin(), dupPayload.end()));
    auto jws = makeJsonPtr(json_pack(
        "{s:s, s:s, s:s}",
        "payload", b64.c_str(),
        "protected", "",
        "signature", ""));
    check(rejects([&] {
        JoseWrapper::jwsPayload(jws.get());
    }), "JWS payload with duplicate members is rejected");
}

static void testJweRoundTrip()
{
    std::cerr << "== testJweRoundTrip ==\n";
    auto key = JoseWrapper::generateKey(
        "{\"alg\":\"A256GCM\"}");
    check(key != nullptr, "AES key generated");

    std::string plaintext = "secret disk encryption key";
    auto jwe = jsonParse(
        "{\"protected\":{\"alg\":\"dir\",\"enc\":\"A256GCM\"}}");

    bool ok = JoseWrapper::jweEncrypt(
        jwe.get(), key.get(), plaintext.data(), plaintext.size());
    check(ok, "JWE encryption succeeds");

    auto compact = JoseWrapper::jweToCompact(jwe.get());
    check(!compact.empty(), "compact JWE produced");

    auto jwe2 = JoseWrapper::jweFromCompact(compact);
    check(jwe2 != nullptr, "compact JWE parsed back");

    auto recovered = JoseWrapper::jweDecrypt(jwe2.get(), key.get());
    std::string result(recovered.begin(), recovered.end());
    check(result == plaintext, "JWE round trip preserves plaintext");
}

static void testThumbprint()
{
    std::cerr << "== testThumbprint ==\n";
    auto key = JoseWrapper::generateKey(
        "{\"alg\":\"ECMR\",\"crv\":\"P-256\"}");
    auto pub = JoseWrapper::publicKey(key.get());

    auto thp1 = JoseWrapper::thumbprint(pub.get(), "S256");
    check(!thp1.empty(), "thumbprint produced");

    auto thp2 = JoseWrapper::thumbprint(pub.get(), "S256");
    check(thp1 == thp2, "thumbprint is deterministic");

    auto otherKey = JoseWrapper::generateKey(
        "{\"alg\":\"ECMR\",\"crv\":\"P-256\"}");
    auto otherPub = JoseWrapper::publicKey(otherKey.get());
    auto thp3 = JoseWrapper::thumbprint(otherPub.get(), "S256");
    check(thp1 != thp3, "different keys have different thumbprints");
}

static void testThumbprintRejectsInvalidKey()
{
    std::cerr << "== testThumbprintRejectsInvalidKey ==\n";
    // jose_jwk_thp_buf reports failure with SIZE_MAX, which is
    // truthy: without a length comparison, an invalid key yields a
    // zero-filled -- and therefore bogus -- thumbprint that looks
    // like a different key instead of an error.
    auto notAKey = makeJsonPtr(json_pack("{s:i}", "foo", 1));
    check(rejects([&] {
        JoseWrapper::thumbprint(notAKey.get(), "S256");
    }), "thumbprint of an invalid key is rejected");
}

static void testThumbprintMatch()
{
    std::cerr << "== testThumbprintMatch ==\n";
    auto key1 = JoseWrapper::generateKey(
        "{\"alg\":\"ECMR\",\"crv\":\"P-256\"}");
    auto key2 = JoseWrapper::generateKey(
        "{\"alg\":\"ECMR\",\"crv\":\"P-256\"}");
    auto pub1 = JoseWrapper::publicKey(key1.get());
    auto pub2 = JoseWrapper::publicKey(key2.get());

    auto thp1 = JoseWrapper::thumbprint(pub1.get(), "S256");

    auto keys = makeJsonPtr(json_array());
    json_array_append(keys.get(), pub1.get());
    json_array_append(keys.get(), pub2.get());

    check(JoseWrapper::thumbprintMatch(keys.get(), thp1, "S256"),
          "matching thumbprint found");

    check(!JoseWrapper::thumbprintMatch(keys.get(), "bogus", "S256"),
          "bogus thumbprint not found");

    // An unparseable entry throws since the thumbprint length check
    // was fixed: the search must skip it and still match the valid
    // key.
    auto notAKey = makeJsonPtr(json_pack("{s:i}", "foo", 1));
    auto mixedKeys = makeJsonPtr(json_array());
    json_array_append(mixedKeys.get(), notAKey.get());
    json_array_append(mixedKeys.get(), pub1.get());
    check(JoseWrapper::thumbprintMatch(mixedKeys.get(), thp1, "S256"),
          "unparseable entries are skipped while matching");
}

static void testAssertPublicKeys()
{
    std::cerr << "== testAssertPublicKeys ==\n";
    auto key1 = JoseWrapper::generateKey(
        "{\"alg\":\"ECMR\",\"crv\":\"P-256\"}");
    auto key2 = JoseWrapper::generateKey(
        "{\"alg\":\"ECMR\",\"crv\":\"P-256\"}");
    auto pub1 = JoseWrapper::publicKey(key1.get());
    auto pub2 = JoseWrapper::publicKey(key2.get());

    // A public key set passes.
    auto pubSet = makeJsonPtr(json_pack("{s:[O,O]}",
        "keys", pub1.get(), pub2.get()));
    JoseWrapper::assertPublicKeys(pubSet.get(), "test");
    check(true, "public key set accepted");

    // A bare key (not a set) is checked too.
    JoseWrapper::assertPublicKeys(pub1.get(), "test");
    check(true, "bare public key accepted");

    // Any private member in any key rejects the whole set.
    auto privSet = makeJsonPtr(json_pack("{s:[O,O]}",
        "keys", pub1.get(), key2.get()));
    check(rejects([&] {
        JoseWrapper::assertPublicKeys(privSet.get(), "test");
    }), "set with a private EC key rejected");

    auto kemPriv = JoseWrapper::generateKey(
        "{\"alg\":\"ML-KEM-768\"}");
    auto kemSet = makeJsonPtr(json_pack("{s:[O]}",
        "keys", kemPriv.get()));
    check(rejects([&] {
        JoseWrapper::assertPublicKeys(kemSet.get(), "test");
    }), "set with a private AKP key rejected");

    // key_ops is irrelevant to the check: a private key that claims
    // verify/deriveKey uses is still private material.
    auto stripped = jsonDeepCopy(kemPriv.get());
    json_object_del(stripped.get(), "key_ops");
    auto strippedSet = makeJsonPtr(json_pack("{s:[O]}",
        "keys", stripped.get()));
    check(rejects([&] {
        JoseWrapper::assertPublicKeys(strippedSet.get(), "test");
    }), "key_ops does not launder private material");
}

static void testJweFromCompactExactSegments()
{
    std::cerr << "== testJweFromCompactExactSegments ==\n";
    // Every segment must be copied length-exact: a json_string copy
    // of the tag would truncate at an embedded NUL.
    std::string compact = "aaa.bbb.ccc.ddd.";
    compact += "tag";
    compact += '\0';
    compact += "junk";
    auto jwe = JoseWrapper::jweFromCompact(compact);
    auto tag = json_object_get(jwe.get(), "tag");
    check(json_is_string(tag)
          && json_string_length(tag) == 8
          && std::memcmp(
                 json_string_value(tag), "tag\0junk", 8) == 0,
          "tag segment is copied length-exact");
}

static void testFilterKeysByUse()
{
    std::cerr << "== testFilterKeysByUse ==\n";
    auto excKey = JoseWrapper::generateKey(
        "{\"alg\":\"ECMR\",\"crv\":\"P-256\"}");
    auto pub = JoseWrapper::publicKey(excKey.get());

    auto jwks = makeJsonPtr(json_pack("{s:[O]}", "keys", pub.get()));
    auto filtered = JoseWrapper::filterKeysByUse(
        jwks.get(), "deriveKey");
    check(filtered != nullptr, "filter returns result");
}

int main()
{
    std::cerr << "=== jose_wrapper tests ===\n\n";

    testGenerateEcKey();
    testPublicKey();
    testKeyExchange();
    testKemRoundTrip();
    testBase64RoundTrip();
    testJsonParseStrict();
    testJwsPayloadRejectsDuplicates();
    testJweRoundTrip();
    testThumbprint();
    testThumbprintRejectsInvalidKey();
    testThumbprintMatch();
    testAssertPublicKeys();
    testJweFromCompactExactSegments();
    testFilterKeysByUse();

    std::cerr << "\n";
    if (failures > 0) {
        std::cerr << failures << " test(s) FAILED\n";
        return 1;
    }
    std::cerr << "All tests passed\n";
    return 0;
}
