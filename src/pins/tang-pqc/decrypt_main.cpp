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

#include "ecmr_ops.h"
#include "jose_wrapper.h"
#include "jose_types.h"
#include "key_deriver.h"
#include "response_validator.h"
#include "tang_client.h"

extern "C" {
#include <openssl/crypto.h>
}

#include <array>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <string>
#include <unistd.h>

static constexpr const char* DEFAULT_THP_ALG = "S256";
static constexpr const char* ALT_THP_ALG = "S1";

namespace {

using namespace clevis;

static constexpr const char* DEFAULT_KEM_ALG = "ML-KEM-768";

static constexpr std::array<const char*, 3> VALID_KEM_ALGS = {{
    "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"
}};

void validateKemAlg(const std::string& alg)
{
    for (auto valid : VALID_KEM_ALGS) {
        if (alg == valid)
            return;
    }
    throw PinError("Unsupported KEM algorithm: " + alg);
}

struct JweHeader {
    JsonPtr clientEcPub;
    std::string kid;
    std::string kemKid;
    std::string kemAlg = DEFAULT_KEM_ALG;
    std::string clevisKemCt;
    std::string url;
    std::string ekDigest;
    JsonPtr advertisement;
    TlsConfig tls;
};

JweHeader parseHeader(const json_t* header)
{
    JweHeader hdr;

    auto epk = json_object_get(header, "epk");
    if (!epk)
        throw PinError("JWE missing required 'epk' header parameter!");
    hdr.clientEcPub = jsonDeepCopy(epk);

    auto kidVal = json_string_value(
        json_object_get(header, "kid"));
    if (!kidVal)
        throw PinError("JWE missing required 'kid' header parameter!");
    hdr.kid = kidVal;
    validateBase64Url(hdr.kid, "kid");

    auto kemKidVal = json_string_value(
        json_object_get(header, "kem_kid"));
    if (kemKidVal) {
        hdr.kemKid = kemKidVal;
        validateBase64Url(hdr.kemKid, "kem_kid");
    }

    auto clevis = json_object_get(header, "clevis");
    auto tang = clevis ? json_object_get(clevis, "tang-pqc") : nullptr;
    if (!tang)
        throw PinError("JWE missing 'clevis.tang-pqc' header!");

    auto urlVal = json_string_value(json_object_get(tang, "url"));
    if (!urlVal)
        throw PinError(
            "JWE missing required 'clevis.tang.url' header!");
    hdr.url = urlVal;

    auto kemCtVal = json_string_value(
        json_object_get(tang, "clevis_kem_ct"));
    if (kemCtVal)
        hdr.clevisKemCt = kemCtVal;

    auto ekDigVal = json_string_value(
        json_object_get(tang, "ek_digest"));
    if (ekDigVal)
        hdr.ekDigest = ekDigVal;

    auto algVal = json_string_value(json_object_get(tang, "alg"));
    if (algVal) {
        hdr.kemAlg = algVal;
        validateKemAlg(hdr.kemAlg);
    }

    auto adv = json_object_get(tang, "adv");
    if (adv)
        hdr.advertisement = jsonDeepCopy(adv);

    auto cacertVal = json_string_value(
        json_object_get(tang, "cacert"));
    if (cacertVal)
        hdr.tls.cacert = cacertVal;
    auto certVal = json_string_value(
        json_object_get(tang, "cert"));
    if (certVal)
        hdr.tls.cert = certVal;
    auto keyVal = json_string_value(
        json_object_get(tang, "key"));
    if (keyVal)
        hdr.tls.key = keyVal;

    return hdr;
}

JsonPtr findServerKeyInAdv(
    json_t* adv, const std::string& kid)
{
    if (!adv)
        return nullptr;

    size_t idx;
    json_t* key;
    auto keysArr = json_object_get(adv, "keys");
    if (!keysArr)
        keysArr = adv;

    json_array_foreach(keysArr, idx, key) {
        try {
            if (JoseWrapper::thumbprint(key, DEFAULT_THP_ALG) == kid)
                return jsonDeepCopy(key);
        } catch (...) {}
        try {
            if (JoseWrapper::thumbprint(key, ALT_THP_ALG) == kid)
                return jsonDeepCopy(key);
        } catch (...) {}
    }
    return nullptr;
}

bool validateTangPub(const json_t* tangPub, const std::string& kid)
{
    try {
        if (JoseWrapper::thumbprint(tangPub, DEFAULT_THP_ALG) == kid)
            return true;
    } catch (...) {}

    try {
        if (JoseWrapper::thumbprint(tangPub, ALT_THP_ALG) == kid)
            return true;
    } catch (...) {}

    return false;
}

struct EcmrRecoveryResult {
    CleansedJsonPtr ecSharedSecret;
    JsonPtr serverPub;
};

EcmrRecoveryResult ecmrRecover(
    TangClient& tang,
    const json_t* clientEcPub,
    const json_t* ephemeral,
    const json_t* serverPubHint,
    const std::string& kid,
    const std::string& crv)
{
    auto xfr = EcmrOps::blind(clientEcPub, ephemeral);
    auto fullRep = tang.ecmrRecover(kid, xfr.get());

    JsonPtr serverPub;
    auto tangPubField = json_object_get(fullRep.get(), "tang_pub");
    if (tangPubField) {
        if (!validateTangPub(tangPubField, kid))
            throw PinError(
                "tang_pub thumbprint does not match kid!");
        serverPub = jsonDeepCopy(tangPubField);
    } else if (serverPubHint) {
        serverPub = jsonDeepCopy(serverPubHint);
    }

    if (!serverPub) {
        try {
            auto advJws = tang.fetchAdvertisement("");
            auto advJwks = JoseWrapper::jwsPayload(advJws.get());
            serverPub = findServerKeyInAdv(advJwks.get(), kid);
        } catch (const std::exception& e) {
            std::cerr << "Fallback /adv fetch failed: "
                      << e.what() << std::endl;
        }
    }

    if (!serverPub)
        throw PinError(
            "Unable to determine server exchange key");

    auto rep = jsonDeepCopy(fullRep.get());
    json_object_del(rep.get(), "tang_pub");

    auto kty = json_string_value(
        json_object_get(rep.get(), "kty"));
    auto repCrv = json_string_value(
        json_object_get(rep.get(), "crv"));
    if (!kty || std::strcmp(kty, "EC") != 0
        || !repCrv || crv != repCrv)
        throw PinError("Received invalid server reply!");

    auto ecKey = EcmrOps::unblind(
        rep.get(), ephemeral, serverPub.get());
    return {std::move(ecKey), std::move(serverPub)};
}

// Decrypt-time authentication of the fetched KEM key.
//
// The binding's kem_kid -- tag-protected in the JWE header and
// computed at binding time as the S256 thumbprint of the selected
// key, exactly as below -- is the trust anchor: the only key whose
// thumbprint matches it is the bound key, so a passing signature
// adds nothing, and a failing one must not reject the matching key:
// a signing-key rotation (or the post-grace pruning of the retired
// signer) re-signs /adv-kem with keys the binding never saw, while
// tang keeps serving the KEM key under its thumbprint. The signature
// is still checked, but only to classify the outcome:
//
//   signature | kem_kid | decision
//   ----------+---------+------------------------------------
//   pass      | match   | accept (the normal case)
//   fail      | match   | accept (rotated signing keys)
//   pass      | differ  | reject: key substitution
//   fail      | differ  | reject: possible MITM
//
// This also covers the no-stored-advertisement mode, where the
// verify keys come from a live, unverified /adv: a signature over
// keys from the same channel as the key itself authenticates
// nothing, so it must never gate acceptance there either.
JsonPtr fetchKemKey(
    TangClient& tang,
    const std::string& kemKid,
    const json_t* verKeys)
{
    auto kemJws = tang.fetchKemKeyByThumbprint(kemKid);

    bool signatureOk = JoseWrapper::jwsVerify(
        kemJws.get(), verKeys, true);

    auto kemJwks = JoseWrapper::jwsPayload(kemJws.get());

    auto keysArr = json_object_get(kemJwks.get(), "keys");
    if (!keysArr)
        keysArr = kemJwks.get();

    // The key for the encapsulation is selected by thumbprint, never
    // by position, and the thumbprint is computed exactly as kem_kid
    // was at binding time: S256 over the RFC 7638 members.
    JsonPtr matchingKey;
    size_t idx;
    json_t* key;
    json_array_foreach(keysArr, idx, key) {
        // The thumbprint of an unparseable key entry throws since
        // the length check was fixed: skip it loudly, not silently.
        try {
            if (JoseWrapper::thumbprint(
                    key, DEFAULT_THP_ALG) == kemKid) {
                matchingKey = jsonDeepCopy(key);
                break;
            }
        } catch (const std::exception& e) {
            std::cerr << "Skipping key " << idx
                      << " in KEM advertisement: " << e.what()
                      << std::endl;
        }
    }

    if (!matchingKey) {
        if (signatureOk)
            throw PinError(
                "Fetched KEM key does not match the binding's "
                "'kem_kid' (possible key substitution)");
        throw PinError(
            "KEM key signature verification failed "
            "(possible MITM)!");
    }

    if (!signatureOk)
        std::cerr << "Note: KEM advertisement signature does not "
                     "verify with the binding's keys (rotated "
                     "signing keys?); the binding's 'kem_kid' "
                     "still matches"
                  << std::endl;

    return matchingKey;
}

CleansedString secureTransportRecover(
    TangClient& tang,
    const JweHeader& hdr,
    const json_t* tangKemPub,
    const std::string& kemAlg,
    const std::string& requestKid)
{
    // The ephemeral client KEM keypair MUST use the same ML-KEM variant
    // as the tang key selected from the verified advertisement: the
    // server rejects a clevis_kem_pub whose 'alg' differs from its own
    // key, and a weaker variant would be a parameter downgrade.
    auto kemKeySpecJson = makeJsonPtr(
        json_pack("{s:s}", "alg", kemAlg.c_str()));
    if (!kemKeySpecJson)
        throw PinError("Failed to build KEM key spec");
    auto kemKeySpecDump = jsonDump(kemKeySpecJson.get());
    CleansedJsonPtr clevisKemPriv(
        JoseWrapper::generateKey(
            kemKeySpecDump.get()).release());
    auto clevisKemPub = JoseWrapper::publicKey(
        clevisKemPriv.get());

    auto pubAlg = json_string_value(
        json_object_get(clevisKemPub.get(), "alg"));
    if (!pubAlg || kemAlg != pubAlg)
        throw PinError(
            "Client KEM public key 'alg' does not match the tang KEM "
            "key algorithm (" + kemAlg + ")");

    auto [clevisTransportCt, clevisTransportKey] =
        JoseWrapper::encapsulate(tangKemPub);

    auto innerObj = makeJsonPtr(json_pack(
        "{s:s, s:O, s:s}",
        "clevis_kem_ct", hdr.clevisKemCt.c_str(),
        "clevis_kem_pub", clevisKemPub.get(),
        "ek_digest", hdr.ekDigest.c_str()));
    if (!innerObj)
        throw PinError("Failed to build inner payload");
    auto innerPayloadDump = jsonDump(innerObj.get());
    CleansedString innerPayload(innerPayloadDump.get());

    // Derive, don't trust: the suite is built strictly from the alg of
    // the verified tang KEM key, never from stored metadata or server
    // hints. The crit list names exactly the extension parameters --
    // the standard JOSE header 'kid' MUST NOT be crit'd (RFC 7515
    // section 4.1.11); tang rejects requests critting unknown
    // parameters with HTTP 400.
    std::string suite = deriveRecKemSuite(kemAlg);
    auto blobProt = makeJsonPtr(json_pack(
        "{s:s, s:s, s:s, s:s, s:s, s:s, s:s, s:[s,s,s,s]}",
        "alg", REC_KEM_JWE_ALG,
        "enc", REC_KEM_JWE_ENC,
        "kem_ver", REC_KEM_VERSION,
        "suite", suite.c_str(),
        "kid", requestKid.c_str(),
        "kem_kid", hdr.kemKid.c_str(),
        "msg_dir", REC_KEM_MSG_DIR_REQUEST,
        "crit", "kem_ver", "suite", "kem_kid", "msg_dir"));
    if (!blobProt)
        throw PinError("Failed to build transport protected header");
    auto blobJwe = makeJsonPtr(json_pack(
        "{s:O}", "protected", blobProt.get()));
    if (!blobJwe)
        throw PinError("Failed to build inner blob JWE");
    if (!JoseWrapper::jweEncrypt(
            blobJwe.get(), clevisTransportKey.get(),
            innerPayload.data(), innerPayload.size()))
        throw PinError("Failed to encrypt inner payload");

    auto encryptedBlob = JoseWrapper::jweToCompact(blobJwe.get());

    auto kemResp = tang.kemRecover(
        hdr.kemKid, encryptedBlob, clevisTransportCt);

    auto tangEncJwe = JoseWrapper::jweFromCompact(
        kemResp.tangEncryptedKey);

    // Fail closed: validate the response protected header BEFORE
    // decapsulating tang_transport_ct or using tang_transport_key (and
    // the recovered key) in any way.
    RecKemResponseExpectations expectations;
    expectations.ecmrKid = requestKid;
    expectations.kemKid = hdr.kemKid;
    expectations.kemAlg = kemAlg;
    validateRecKemResponse(tangEncJwe.get(), expectations);

    CleansedJsonPtr tangTransportKey(
        JoseWrapper::decapsulate(
            clevisKemPriv.get(),
            kemResp.tangTransportCt));

    CleansedVector<uint8_t> encKeyBytes(
        JoseWrapper::jweDecrypt(
            tangEncJwe.get(), tangTransportKey.get()));

    CleansedString encKeyJson(
        encKeyBytes.begin(), encKeyBytes.end());
    CleansedJsonPtr encKeyObj(jsonParseStrict(encKeyJson).release());
    auto kVal = json_string_value(
        json_object_get(encKeyObj.get(), "k"));
    if (!kVal)
        throw PinError("Recovered enc_key missing 'k' field");

    return CleansedString(kVal);
}

std::string readCompactJwe()
{
    constexpr size_t maxSize = MAX_JWE_SIZE;
    std::string result;
    std::array<char, 4096> buf{};
    while (std::cin.read(buf.data(), buf.size())
           || std::cin.gcount() > 0) {
        result.append(buf.data(),
            static_cast<size_t>(std::cin.gcount()));
        if (result.size() > maxSize)
            throw PinError("JWE input exceeds maximum size");
    }
    // A read error mid-stream truncates the JWE. std::cin is
    // stdio-synced, so a read(2) error is reported as EOF and badbit
    // is never set; ferror(3) is the discriminator between a clean
    // EOF and an error.
    if (ferror(stdin))
        throw PinError("Error reading standard input");
    return result;
}

} // anonymous namespace

int main(int argc, char* argv[])
{
    if (argc == 2 && std::strcmp(argv[1], "--summary") == 0)
        return 2;

    if (isatty(STDIN_FILENO)) {
        std::cerr
            << "\n"
            << "Usage: clevis decrypt tang-pqc < JWE > PLAINTEXT\n"
            << "\n";
        return 2;
    }

    try {
        JoseWrapper::requireKemSupport();

        auto compactJwe = readCompactJwe();
        auto jwe = JoseWrapper::jweFromCompact(compactJwe);

        auto protB64 = json_string_value(
            json_object_get(jwe.get(), "protected"));
        if (!protB64)
            throw PinError("JWE missing protected header");

        auto protBytes = JoseWrapper::base64UrlDecode(protB64);
        std::string protStr(protBytes.begin(), protBytes.end());
        auto header = jsonParse(protStr);

        auto pin = json_string_value(json_object_get(
            json_object_get(header.get(), "clevis"), "pin"));
        if (!pin || std::strcmp(pin, "tang-pqc") != 0)
            throw PinError("JWE pin mismatch!");

        auto hdr = parseHeader(header.get());

        if (hdr.clevisKemCt.empty() || hdr.kemKid.empty())
            throw PinError(
                "Not a hybrid PQC JWE. "
                "Use clevis-decrypt-tang for classical mode.");

        auto crv = json_string_value(
            json_object_get(hdr.clientEcPub.get(), "crv"));
        if (!crv)
            throw PinError("Unable to determine EPK's curve!");
        validateEcCurve(crv);

        JsonPtr serverPubHint;
        if (hdr.advertisement)
            serverPubHint = findServerKeyInAdv(
                hdr.advertisement.get(), hdr.kid);

        TangClient tang(hdr.url, hdr.tls);

        JsonPtr advJwks;
        if (hdr.advertisement) {
            advJwks = jsonDeepCopy(hdr.advertisement.get());
        } else {
            // No stored advertisement (the server advertised the
            // tang_pub feature at binding time): this live /adv is
            // unauthenticated, so the verify keys derived from it
            // cannot authenticate anything -- in this mode the
            // binding's kem_kid is the decrypt-time authentication
            // of the KEM-key fetch, and the signature check in
            // fetchKemKey is diagnostics only.
            auto advJws = tang.fetchAdvertisement("");
            advJwks = JoseWrapper::jwsPayload(advJws.get());
        }
        auto verKeys = JoseWrapper::filterKeysByUse(
            advJwks.get(), "verify");

        auto ephSpecJson = makeJsonPtr(json_pack(
            "{s:s, s:s}", "alg", "ECMR", "crv", crv));
        if (!ephSpecJson)
            throw PinError("Failed to build ephemeral key spec");
        auto ephSpecDump = jsonDump(ephSpecJson.get());
        CleansedJsonPtr ephemeral(
            JoseWrapper::generateKey(
                ephSpecDump.get()).release());

        auto [ecKey, serverPub] = ecmrRecover(
            tang, hdr.clientEcPub.get(), ephemeral.get(),
            serverPubHint.get(), hdr.kid, crv);

        // Derive, don't trust: the request 'kid' is the S256 thumbprint
        // of tang's ECMR key that was actually used for the recovery.
        // It must match the kid stored in the binding; a mismatch means
        // the exchange key does not correspond to the bound kid.
        auto requestKid = JoseWrapper::thumbprint(
            serverPub.get(), DEFAULT_THP_ALG);
        if (requestKid != hdr.kid)
            throw PinError(
                "ECMR key thumbprint does not match the binding's "
                "'kid' (possible downgrade or MITM attack)");

        auto ecX = json_string_value(
            json_object_get(ecKey.get(), "x"));
        if (!ecX)
            throw PinError("ECMR result missing x-coordinate");
        // The x coordinate is the ECMR share: hold it cleansed, like
        // the encrypt side does. Passing the raw pointer would
        // materialize an unwiped heap copy for the std::string
        // parameter; a CleansedString binds to it directly.
        CleansedString ecXStr(ecX);

        auto tangKemPub = fetchKemKey(
            tang, hdr.kemKid, verKeys.get());

        // Derive, don't trust: the recovery suite and the ephemeral
        // client KEM keypair are derived from the 'alg' of the tang KEM
        // key fetched from the verified advertisement -- never from
        // stored metadata or server hints. A disagreement with the
        // stored binding is a parameter mismatch (possible downgrade
        // attempt) and MUST abort the recovery.
        auto tangKemAlgVal = json_string_value(
            json_object_get(tangKemPub.get(), "alg"));
        if (!tangKemAlgVal)
            throw PinError(
                "Tang KEM key is missing the 'alg' field");
        std::string tangKemAlg = tangKemAlgVal;
        validateKemAlg(tangKemAlg);
        if (hdr.kemAlg != tangKemAlg)
            throw PinError(
                "KEM algorithm mismatch: binding uses " + hdr.kemAlg
                + " but the server key for kem_kid '" + hdr.kemKid
                + "' is " + tangKemAlg
                + " (possible downgrade attempt)");

        CleansedString encKeyK(
            secureTransportRecover(
                tang, hdr, tangKemPub.get(), tangKemAlg, requestKid));

        CleansedJsonPtr encKey(
            KeyDeriver::deriveEncKey(
                ecXStr, encKeyK, hdr.kid,
                hdr.kemKid, tangKemAlg).release());

        CleansedVector<uint8_t> plaintext(
            JoseWrapper::jweDecrypt(
                jwe.get(), encKey.get()));

        std::cout.write(
            reinterpret_cast<const char*>(plaintext.data()),
            static_cast<std::streamsize>(plaintext.size()));
        std::cout.flush();
        // A truncated key on a failed write (full filesystem, EPIPE)
        // must not be reported as success: it would surface later as
        // a wrong-key failure at boot.
        if (!std::cout)
            throw PinError(
                "Error writing plaintext to standard output");

        return 0;

    } catch (const PinError& e) {
        std::cerr << e.what() << std::endl;
        return 1;
    } catch (const std::exception& e) {
        std::cerr << "Internal error: " << e.what() << std::endl;
        return 1;
    }
}
