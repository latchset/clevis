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

#pragma once

#include "jose_types.h"

#include <cstdint>
#include <string>
#include <vector>

namespace clevis {

class JoseWrapper {
public:
    static JsonPtr generateKey(const std::string& spec);
    static JsonPtr publicKey(const json_t* key);
    static JsonPtr keyExchange(const json_t* local, const json_t* remote);
    // The ECMR exchange results are secret key material (the unblind
    // intermediate alone yields the ECMR share), and the ephemeral
    // private key is copied internally: both are handed out and held
    // cleansed.
    static CleansedJsonPtr ecmrExchange(
        const json_t* local, const json_t* remote);

    // The KEM shared secret is base64url key material: it is handed
    // out as a CleansedJsonPtr so it is wiped before it is freed no
    // matter where the EncapResult ends up.
    struct EncapResult {
        std::string ct;
        CleansedJsonPtr sharedSecret;
    };

    static EncapResult encapsulate(const json_t* pub);
    static CleansedJsonPtr decapsulate(
        const json_t* priv, const std::string& ct);

    // Fails with a clear diagnostic when jose was built without
    // ML-KEM support: the KEM entry points are exported
    // unconditionally, so a jose without the implementation cannot
    // be detected at build time.
    static void requireKemSupport();

    static std::string thumbprint(
        const json_t* key, const std::string& alg = "S256");
    static bool thumbprintMatch(
        const json_t* keys, const std::string& thp,
        const std::string& alg = "S256");

    static std::string base64UrlEncode(
        const uint8_t* data, size_t len);
    static std::string base64UrlEncode(
        const std::vector<uint8_t>& data);
    static std::vector<uint8_t> base64UrlDecode(const std::string& encoded);

    static bool jweEncrypt(
        json_t* jwe, const json_t* key,
        const void* plaintext, size_t plaintextLen);
    static std::vector<uint8_t> jweDecrypt(
        const json_t* jwe, const json_t* key);

    static bool jwsVerify(
        const json_t* jws, const json_t* keys, bool allSignatures);
    static JsonPtr filterKeysByUse(
        const json_t* keys, const std::string& use);

    // Advertisements are public by definition: a JWK carrying private
    // key material would be copied verbatim into the JWE protected
    // header -- stored in cleartext in the LUKS metadata -- so reject
    // the whole key set before a binding is written. Covers the
    // RFC 7517/7518 private members ('d', 'p', 'q', 'dp', 'dq', 'qi',
    // 'oth', symmetric 'k') and jose's AKP 'priv'.
    static void assertPublicKeys(
        const json_t* keys, const char* description);

    static std::string jweToCompact(const json_t* jwe);
    static JsonPtr jweFromCompact(const std::string& compact);

    static JsonPtr jwsPayload(const json_t* jws);
};

} // namespace clevis
