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

extern "C" {
#include <jose/jose.h>
#include <jose/b64.h>
#include <jose/jwe.h>
#include <jose/jwk.h>
#include <jose/jws.h>
}

#include <functional>
#include <iostream>
#include <string_view>

namespace clevis {

JsonPtr JoseWrapper::generateKey(const std::string& spec)
{
    auto jwk = jsonParse(spec);
    if (!jose_jwk_gen(nullptr, jwk.get()))
        throw PinError("Failed to generate JWK");
    return jwk;
}

JsonPtr JoseWrapper::publicKey(const json_t* key)
{
    auto pub = jsonDeepCopy(key);
    if (!jose_jwk_pub(nullptr, pub.get()))
        throw PinError("Failed to extract public key");
    return pub;
}

JsonPtr JoseWrapper::keyExchange(const json_t* local, const json_t* remote)
{
    auto result = jose_jwk_exc(nullptr, local, remote);
    if (!result)
        throw PinError("ECDH key exchange failed");
    return makeJsonPtr(result);
}

CleansedJsonPtr JoseWrapper::ecmrExchange(
    const json_t* local, const json_t* remote)
{
    // The copy carries the private component when the ephemeral key
    // is the local operand: keep it cleansed so it is wiped before
    // it is freed.
    auto localCopy = makeCleansedJsonPtr(json_deep_copy(local));
    jsonObjectSetChecked(localCopy.get(), "alg", json_string("ECMR"));
    auto result = jose_jwk_exc(nullptr, localCopy.get(), remote);
    if (!result)
        throw PinError("ECMR exchange failed");
    return makeCleansedJsonPtr(result);
}

JoseWrapper::EncapResult JoseWrapper::encapsulate(const json_t* pub)
{
    auto result = jose_jwk_kem_enc(nullptr, pub);
    if (!result)
        throw PinError("KEM encapsulation failed");

    auto resultPtr = makeJsonPtr(result);

    auto ctVal = json_string_value(json_object_get(result, "ct"));
    if (!ctVal)
        throw PinError("KEM encapsulation: missing ct");

    auto ss = json_object_get(result, "ss");
    if (!ss)
        throw PinError("KEM encapsulation: missing ss");

    // Detach the shared secret instead of copying it, and hand it
    // out cleansed: the base64url secret must be wiped before it is
    // freed, which plain JsonPtr destruction does not do. Destroying
    // the result object afterwards only drops its reference count
    // and does not touch the secret.
    json_incref(ss);
    return {std::string(ctVal), makeCleansedJsonPtr(ss)};
}

CleansedJsonPtr JoseWrapper::decapsulate(
    const json_t* priv, const std::string& ct)
{
    auto ctJson = makeJsonPtr(json_string(ct.c_str()));
    auto ss = jose_jwk_kem_dec(nullptr, priv, ctJson.get());
    if (!ss)
        throw PinError("KEM decapsulation failed");
    return makeCleansedJsonPtr(ss);
}

void JoseWrapper::requireKemSupport()
{
    // jose_jwk_kem_enc/jose_jwk_kem_dec are exported even when jose
    // is built with its 'mlkem' option disabled, and only fail at
    // runtime: a build-time probe cannot catch a swapped-in or
    // cross-compiled jose without the implementation.
    auto probe = makeJsonPtr(
        json_pack("{s:s}", "alg", "ML-KEM-768"));
    if (!probe || !jose_jwk_gen(nullptr, probe.get()))
        throw PinError(
            "jose lacks ML-KEM support: it was probably built with "
            "the 'mlkem' option disabled. Install a jose with "
            "ML-KEM support.");
}

std::string JoseWrapper::thumbprint(
    const json_t* key, const std::string& alg)
{
    size_t hashLen = jose_jwk_thp_buf(
        nullptr, nullptr, alg.c_str(), nullptr, 0);
    if (hashLen == SIZE_MAX)
        throw PinError("Failed to determine thumbprint size");

    std::vector<uint8_t> hashBuf(hashLen);
    // jose_jwk_thp_buf returns SIZE_MAX on failure, which is truthy:
    // an inverted check can never fire, and an invalid key would
    // yield a zero-filled -- and therefore bogus -- thumbprint that
    // looks like a different key. Compare the bytes written against
    // the expected size instead
    if (jose_jwk_thp_buf(
            nullptr, key, alg.c_str(), hashBuf.data(), hashLen)
            != hashLen)
        throw PinError("Failed to compute thumbprint hash");

    size_t b64Len = jose_b64_enc_buf(
        nullptr, hashLen, nullptr, 0);
    if (b64Len == SIZE_MAX)
        throw PinError("Failed to determine base64url size");

    std::string result(b64Len, '\0');
    if (jose_b64_enc_buf(
            hashBuf.data(), hashLen, &result[0], b64Len) != b64Len)
        throw PinError("Failed to base64url-encode thumbprint");

    return result;
}

bool JoseWrapper::thumbprintMatch(
    const json_t* keys, const std::string& thp, const std::string& alg)
{
    if (!json_is_array(keys) && !json_is_object(keys))
        return false;

    auto keysArray = json_is_array(keys) ? keys
        : json_object_get(keys, "keys");
    if (!keysArray)
        keysArray = keys;

    if (json_is_object(keysArray)) {
        auto computed = thumbprint(keysArray, alg);
        return computed == thp;
    }

    size_t idx;
    json_t* key;
    json_array_foreach(keysArray, idx, key) {
        // The thumbprint of an unparseable key entry throws since
        // the length check was fixed: skip it loudly, not silently.
        try {
            if (thumbprint(key, alg) == thp)
                return true;
        } catch (const std::exception& e) {
            std::cerr << "Skipping key " << idx
                      << " in key set: " << e.what() << std::endl;
        }
    }
    return false;
}

std::string JoseWrapper::base64UrlEncode(
    const uint8_t* data, size_t len)
{
    // Encode into our own buffer, like thumbprint() does: the json_t
    // convenience wrapper would leave the base64url secret -- the
    // derived disk key, in production -- in jose-owned memory that is
    // freed without cleansing.
    size_t b64Len = jose_b64_enc_buf(nullptr, len, nullptr, 0);
    if (b64Len == SIZE_MAX)
        throw PinError("Failed to determine base64url size");

    std::string result(b64Len, '\0');
    if (jose_b64_enc_buf(data, len, &result[0], b64Len) != b64Len)
        throw PinError("Failed to base64url-encode data");

    return result;
}

std::string JoseWrapper::base64UrlEncode(
    const std::vector<uint8_t>& data)
{
    return base64UrlEncode(data.data(), data.size());
}

std::vector<uint8_t> JoseWrapper::base64UrlDecode(const std::string& encoded)
{
    // Decode straight from the string, like thumbprint() and
    // base64UrlEncode(): wrapping the encoded secret in a json_string
    // would leave another copy that is freed without cleansing -- the
    // ECMR x and the KEM k are decoded here on their way to the key
    // derivation.
    size_t len = jose_b64_dec_buf(
        encoded.data(), encoded.size(), nullptr, 0);
    if (len == SIZE_MAX || len == 0)
        throw PinError("base64url decoding: failed to determine size");

    std::vector<uint8_t> buf(len);
    if (jose_b64_dec_buf(
            encoded.data(), encoded.size(), buf.data(), len) != len)
        throw PinError("base64url decoding failed");

    return buf;
}

bool JoseWrapper::jweEncrypt(
    json_t* jwe, const json_t* key,
    const void* plaintext, size_t plaintextLen)
{
    return jose_jwe_enc(nullptr, jwe, nullptr, key, plaintext, plaintextLen);
}

std::vector<uint8_t> JoseWrapper::jweDecrypt(
    const json_t* jwe, const json_t* key)
{
    size_t ptLen = 0;
    auto pt = jose_jwe_dec(nullptr, jwe, nullptr, key, &ptLen);
    if (!pt)
        throw PinError("JWE decryption failed");

    auto guard = std::unique_ptr<void, std::function<void(void*)>>(
        pt, [ptLen](void* p) {
            OPENSSL_cleanse(p, ptLen);
            std::free(p);
        });

    auto bytes = static_cast<uint8_t*>(pt);
    return std::vector<uint8_t>(bytes, bytes + ptLen);
}

bool JoseWrapper::jwsVerify(
    const json_t* jws, const json_t* keys, bool allSignatures)
{
    return jose_jws_ver(nullptr, jws, nullptr, keys, allSignatures);
}

JsonPtr JoseWrapper::filterKeysByUse(
    const json_t* keys, const std::string& use)
{
    auto filtered = makeJsonPtr(json_array());

    auto keysObj = const_cast<json_t*>(keys);
    auto keysArray = json_object_get(keysObj, "keys");
    if (!keysArray)
        keysArray = keysObj;

    if (json_is_object(keysArray)) {
        if (jose_jwk_prm(nullptr, keysArray, false, use.c_str()))
            json_array_append(filtered.get(), keysArray);
        return filtered;
    }

    size_t idx;
    json_t* key;
    json_array_foreach(keysArray, idx, key) {
        if (jose_jwk_prm(nullptr, key, false, use.c_str()))
            json_array_append(filtered.get(), key);
    }
    return filtered;
}

void JoseWrapper::assertPublicKeys(
    const json_t* keys, const char* description)
{
    static const char* const privateMembers[] = {
        "d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv"
    };

    auto set = const_cast<json_t*>(keys);
    auto keysArray = json_object_get(set, "keys");
    if (!keysArray)
        keysArray = set;

    auto checkKey = [&](json_t* key) {
        for (auto member : privateMembers) {
            if (json_object_get(key, member))
                throw PinError(std::string(description)
                    + " contains private key material ('"
                    + member + "')");
        }
    };

    if (json_is_array(keysArray)) {
        size_t idx;
        json_t* key;
        json_array_foreach(keysArray, idx, key)
            checkKey(key);
    } else if (json_is_object(keysArray)) {
        checkKey(keysArray);
    }
}

std::string JoseWrapper::jweToCompact(const json_t* jwe)
{
    auto prot = json_string_value(
        json_object_get(jwe, "protected"));
    auto ekey = json_string_value(
        json_object_get(jwe, "encrypted_key"));
    auto iv   = json_string_value(json_object_get(jwe, "iv"));
    auto ct   = json_string_value(json_object_get(jwe, "ciphertext"));
    auto tag  = json_string_value(json_object_get(jwe, "tag"));

    if (!prot || !iv || !ct || !tag)
        throw PinError("JWE missing required fields for compact format");

    std::string_view protSv(prot);
    std::string_view ekeySv(ekey ? ekey : "");
    std::string_view ivSv(iv);
    std::string_view ctSv(ct);
    std::string_view tagSv(tag);

    std::string result;
    result.reserve(protSv.size() + ekeySv.size()
        + ivSv.size() + ctSv.size() + tagSv.size() + 4);
    result += protSv;
    result += '.';
    result += ekeySv;
    result += '.';
    result += ivSv;
    result += '.';
    result += ctSv;
    result += '.';
    result += tagSv;
    return result;
}

JsonPtr JoseWrapper::jweFromCompact(const std::string& compact)
{
    size_t dots[4];
    int n = 0;
    for (size_t i = 0; i < compact.size(); ++i) {
        if (compact[i] == '.') {
            if (n >= 4)
                throw PinError(
                    "Invalid compact JWE: too many segments");
            dots[n++] = i;
        }
    }
    if (n != 4)
        throw PinError("Invalid compact JWE: expected 5 segments");

    auto jwe = makeJsonPtr(json_object());
    jsonObjectSetChecked(jwe.get(), "protected",
        json_stringn(compact.c_str(), dots[0]));
    jsonObjectSetChecked(jwe.get(), "encrypted_key",
        json_stringn(compact.c_str() + dots[0] + 1,
                     dots[1] - dots[0] - 1));
    jsonObjectSetChecked(jwe.get(), "iv",
        json_stringn(compact.c_str() + dots[1] + 1,
                     dots[2] - dots[1] - 1));
    jsonObjectSetChecked(jwe.get(), "ciphertext",
        json_stringn(compact.c_str() + dots[2] + 1,
                     dots[3] - dots[2] - 1));
    jsonObjectSetChecked(jwe.get(), "tag",
        json_stringn(compact.c_str() + dots[3] + 1,
                     compact.size() - dots[3] - 1));
    return jwe;
}

JsonPtr JoseWrapper::jwsPayload(const json_t* jws)
{
    auto payloadB64 = json_string_value(
        json_object_get(jws, "payload"));
    if (!payloadB64)
        throw PinError("JWS missing payload");

    auto b64Json = makeJsonPtr(json_string(payloadB64));

    size_t len = jose_b64_dec(b64Json.get(), nullptr, 0);
    if (len == SIZE_MAX || len == 0)
        throw PinError("Failed to determine JWS payload size");

    std::vector<uint8_t> buf(len);
    if (jose_b64_dec(b64Json.get(), buf.data(), len) != len)
        throw PinError("Failed to decode JWS payload");

    auto payload = json_loadb(reinterpret_cast<const char*>(buf.data()),
                              len, JSON_REJECT_DUPLICATES, nullptr);
    if (!payload)
        throw PinError("JWS payload is not valid JSON");
    return makeJsonPtr(payload);
}

} // namespace clevis
