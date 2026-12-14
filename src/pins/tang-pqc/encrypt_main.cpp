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
#include "tang_client.h"

extern "C" {
#include <openssl/crypto.h>
}

#include <array>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <iostream>
#include <string>
#include <unistd.h>

static constexpr const char* SUMMARY =
    "Encrypts using a Tang hybrid PQC binding server policy";
static constexpr const char* DEFAULT_THP_ALG = "S256";

namespace {

using namespace clevis;

void printUsage()
{
    std::cerr
        << "\n"
        << "Usage: clevis encrypt tang-pqc CONFIG [-y] "
           "< PLAINTEXT > JWE\n"
        << "\n"
        << SUMMARY << "\n"
        << "\n"
        << "  -y              Trust the advertisement without\n"
        << "                  prompting; a pinned 'thp' is still\n"
        << "                  verified\n"
        << "\n"
        << "This command uses the following configuration properties:\n"
        << "\n"
        << "  url: <string>   The base URL of the Tang server "
           "(REQUIRED)\n"
        << "\n"
        << "  thp: <string>   The thumbprint of a trusted signing key\n"
        << "\n"
        << "  adv: <string>   A filename containing a trusted "
           "advertisement\n"
        << "  adv: <object>   A trusted advertisement (raw JSON)\n"
        << "\n"
        << "  adv_kem: <string>  A filename containing a trusted "
           "KEM advertisement\n"
        << "  adv_kem: <object>  A trusted KEM advertisement "
           "(raw JSON)\n"
        << "\n"
        << "  alg: <string>     KEM algorithm (default: ML-KEM-768)\n"
        << "\n"
        << "  cacert: <string>  CA bundle for verifying Tang's TLS "
           "certificate\n"
        << "  cert: <string>    Client TLS certificate for mTLS\n"
        << "  key: <string>     Private key for the client TLS "
           "certificate\n"
        << "\n";
}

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

struct Config {
    std::string url;
    std::string thp;
    std::string kemAlg = DEFAULT_KEM_ALG;
    TlsConfig tls;
    JsonPtr inlineAdv;
    std::string advFile;
    JsonPtr inlineAdvKem;
    std::string advKemFile;
    bool trust = false;
};

Config parseConfig(const std::string& configStr, bool autoTrust)
{
    auto cfg = jsonParse(configStr);
    Config config;
    config.trust = autoTrust;

    // An optional string member: absent means omitted, but a member of
    // the wrong JSON type must not silently degrade to "omitted" --
    // {"thp":123} used to bind as if no thumbprint was pinned.
    auto memberString = [&cfg](const char* name) -> std::string {
        auto v = json_object_get(cfg.get(), name);
        if (!v)
            return {};
        if (!json_is_string(v))
            throw PinError(std::string("The '") + name
                           + "' property must be a string");
        return json_string_value(v);
    };

    auto urlVal = json_object_get(cfg.get(), "url");
    if (!urlVal)
        throw PinError("Missing the required 'url' property!");
    if (!json_is_string(urlVal))
        throw PinError("The 'url' property must be a string");
    config.url = json_string_value(urlVal);

    // Validate the scheme even for offline bindings: no fetch happens
    // when the advertisements are pinned, so a bad URL would only
    // surface later as an unrecoverable slot.
    if (config.url.rfind("http://", 0) != 0
        && config.url.rfind("https://", 0) != 0)
        throw PinError(
            "The 'url' property must be an http:// or https:// URL");

    config.thp = memberString("thp");
    if (!config.thp.empty() && config.thp != "any")
        validateBase64Url(config.thp, "thp");

    config.tls.cacert = memberString("cacert");
    config.tls.cert = memberString("cert");
    config.tls.key = memberString("key");

    auto adv = json_object_get(cfg.get(), "adv");
    if (adv) {
        if (json_is_object(adv)) {
            config.inlineAdv = jsonDeepCopy(adv);
            if (config.thp.empty())
                config.thp = "any";
        } else if (json_is_string(adv)) {
            config.advFile = json_string_value(adv);
            if (config.thp.empty())
                config.thp = "any";
        } else {
            throw PinError(
                "The 'adv' property must be a string or an object");
        }
    }

    auto algVal = json_object_get(cfg.get(), "alg");
    if (algVal) {
        if (!json_is_string(algVal))
            throw PinError("The 'alg' property must be a string");
        config.kemAlg = json_string_value(algVal);
        validateKemAlg(config.kemAlg);
    }

    auto advKem = json_object_get(cfg.get(), "adv_kem");
    if (advKem) {
        if (json_is_object(advKem)) {
            config.inlineAdvKem = jsonDeepCopy(advKem);
        } else if (json_is_string(advKem)) {
            config.advKemFile = json_string_value(advKem);
        } else {
            throw PinError(
                "The 'adv_kem' property must be a string or an object");
        }
    }

    return config;
}

void validateTlsFileExists(
    const std::string& path, const char* description)
{
    if (!path.empty() && access(path.c_str(), F_OK) != 0)
        throw PinError(std::string(description) + " file '" + path
                       + "' not found!");
}

// Validates the (m)TLS configuration up front, matching the checks in
// clevis-encrypt-tang. Otherwise a typo'd path either surfaces as a
// misleading fetch error, or -- when binding offline with inline
// 'adv'/'adv_kem', so curl is never called -- gets baked into the JWE
// header and only fails at decrypt time.
void validateTlsConfig(const TlsConfig& tls, const std::string& url)
{
    validateTlsFileExists(tls.cacert, "CA cert");
    validateTlsFileExists(tls.cert, "Client cert");
    validateTlsFileExists(tls.key, "Client key");

    if (!tls.key.empty() && tls.cert.empty())
        throw PinError("'key' requires 'cert' to also be set!");

    if ((!tls.cacert.empty() || !tls.cert.empty())
        && url.rfind("https://", 0) != 0)
        throw PinError(
            "TLS options (cacert/cert/key) require an https:// URL!");
}

JsonPtr findKemKey(json_t* jwks, const std::string& kemAlg)
{
    auto keysArray = json_object_get(jwks, "keys");
    if (!keysArray)
        keysArray = jwks;

    size_t idx;
    json_t* key;
    json_array_foreach(keysArray, idx, key) {
        auto kty = json_string_value(json_object_get(key, "kty"));
        if (!kty || std::strcmp(kty, "AKP") != 0)
            continue;
        // The 'alg' field is mandatory: the hybrid suite is derived
        // from it, so a key without an explicit algorithm must never
        // be selected.
        auto alg = json_string_value(json_object_get(key, "alg"));
        if (!alg || kemAlg != alg)
            continue;
        return jsonDeepCopy(key);
    }
    return nullptr;
}

JsonPtr findExchangeKey(const json_t* jwks)
{
    auto filtered = JoseWrapper::filterKeysByUse(jwks, "deriveKey");
    auto keysArr = json_is_array(filtered.get()) ? filtered.get()
        : json_object_get(filtered.get(), "keys");

    json_t* first = nullptr;
    if (json_is_array(keysArr) && json_array_size(keysArr) > 0)
        first = json_array_get(keysArr, 0);
    else if (json_is_object(keysArr))
        first = keysArr;

    if (!first)
        throw PinError("No exchange keys found!");

    auto result = jsonDeepCopy(first);
    json_object_del(result.get(), "key_ops");
    json_object_del(result.get(), "alg");
    return result;
}

// The advertisement trust check.
//
// A thumbprint pinned in the configuration is ALWAYS verified, even
// with -y: clevis luks regen (and edit) pass -y to run
// non-interactively, and honoring the pin is what stops them from
// rebinding to a different signer while the binding metadata still
// shows the original 'thp'. -y only replaces the interactive prompt
// that runs when no thumbprint is pinned, which is what automated
// deployments need.
void verifyTrust(
    const json_t* jwks, const std::string& thp, bool autoTrust)
{
    auto verKeys = JoseWrapper::filterKeysByUse(jwks, "verify");
    if (json_array_size(verKeys.get()) == 0)
        throw PinError("Advertisement is missing signing keys!");

    if (thp == "any")
        return;

    if (thp.empty()) {
        if (autoTrust)
            return;

        std::cerr << "The advertisement contains the following "
                     "signing keys:\n\n";
        size_t idx;
        json_t* key;
        json_array_foreach(verKeys.get(), idx, key) {
            auto t = JoseWrapper::thumbprint(key, DEFAULT_THP_ALG);
            std::cerr << t << "\n";
        }
        std::cerr << "\n";

        std::cerr << "Do you wish to trust these keys? [ynYN] ";
        std::string ans;
        std::ifstream tty("/dev/tty");
        if (!tty)
            throw PinError(
                "Unable to open /dev/tty to ask for trust!");
        std::getline(tty, ans);
        if (ans.empty() || (ans[0] != 'y' && ans[0] != 'Y'))
            throw PinError("Keys were not trusted!");
        return;
    }

    if (!JoseWrapper::thumbprintMatch(
            verKeys.get(), thp, DEFAULT_THP_ALG))
        throw PinError(
            "Trusted JWK '" + thp
            + "' did not sign the advertisement!");
}

std::string readStdin()
{
    constexpr size_t maxSize = MAX_PLAINTEXT_SIZE;
    std::string result;
    std::array<char, 4096> buf{};
    while (std::cin.read(buf.data(), buf.size())
           || std::cin.gcount() > 0) {
        result.append(buf.data(),
            static_cast<size_t>(std::cin.gcount()));
        if (result.size() > maxSize)
            throw PinError("Input exceeds maximum size");
    }
    // A read error mid-stream truncates the plaintext: the JWE must
    // not be built from it. std::cin is stdio-synced, so a read(2)
    // error is reported as EOF and badbit is never set; ferror(3)
    // is the discriminator between a clean EOF and an error.
    if (ferror(stdin))
        throw PinError("Error reading standard input");
    return result;
}

std::string readBoundedFile(const std::string& path)
{
    constexpr size_t maxSize = MAX_ADVERTISEMENT_SIZE;
    std::ifstream f(path);
    if (!f)
        throw PinError("File '" + path + "' not found!");
    std::string result;
    std::array<char, 4096> buf{};
    while (f.read(buf.data(), buf.size()) || f.gcount() > 0) {
        result.append(buf.data(),
            static_cast<size_t>(f.gcount()));
        if (result.size() > maxSize)
            throw PinError(
                "File '" + path + "' exceeds maximum size");
    }
    if (f.bad())
        throw PinError("Error reading file '" + path + "'");
    return result;
}

std::string hybridEncrypt(
    const json_t* tangEcPub,
    const json_t* tangKemPub,
    const std::string& kid,
    const std::string& kemAlg,
    const Config& config,
    const json_t* jwks,
    const json_t* advKem,
    bool hasTangPub,
    const std::string& plaintext)
{
    auto crv = json_string_value(
        json_object_get(tangEcPub, "crv"));
    if (!crv)
        throw PinError("Tang EC key missing 'crv'");
    validateEcCurve(crv);

    auto keySpecJson = makeJsonPtr(json_pack(
        "{s:s, s:s}", "alg", "ECMR", "crv", crv));
    if (!keySpecJson)
        throw PinError("Failed to build key spec");
    auto keySpecDump = jsonDump(keySpecJson.get());
    CleansedJsonPtr clevisEcKey(
        JoseWrapper::generateKey(
            keySpecDump.get()).release());
    auto clevisEcPub = JoseWrapper::publicKey(clevisEcKey.get());

    CleansedJsonPtr encEcKey(
        JoseWrapper::keyExchange(
            clevisEcKey.get(), tangEcPub).release());
    auto encEcX = json_string_value(
        json_object_get(encEcKey.get(), "x"));
    if (!encEcX)
        throw PinError("ECDH result missing x-coordinate");
    CleansedString encEcXStr(encEcX);

    auto [kemCt, kemSs] = JoseWrapper::encapsulate(tangKemPub);
    auto kemK = json_string_value(
        json_object_get(kemSs.get(), "k"));
    if (!kemK)
        throw PinError("KEM shared secret missing 'k' field");
    CleansedString kemKStr(kemK);

    auto ekDigest = JoseWrapper::thumbprint(kemSs.get(), "S256");

    auto kemKid = JoseWrapper::thumbprint(tangKemPub, DEFAULT_THP_ALG);

    CleansedJsonPtr encKey(
        KeyDeriver::deriveEncKey(
            encEcXStr, kemKStr, kid, kemKid, kemAlg).release());

    auto jwe = jsonParse(
        "{\"protected\":{"
        "\"alg\":\"dir\","
        "\"enc\":\"A256GCM\","
        "\"clevis\":{\"pin\":\"tang-pqc\",\"tang-pqc\":{}}"
        "}}");
    auto prot = json_object_get(jwe.get(), "protected");

    jsonObjectSetChecked(prot, "kid", json_string(kid.c_str()));
    jsonObjectSetChecked(prot, "kem_kid",
                         json_string(kemKid.c_str()));

    auto tang = json_object_get(
        json_object_get(prot, "clevis"), "tang-pqc");
    jsonObjectSetChecked(tang, "url",
                         json_string(config.url.c_str()));
    jsonObjectSetChecked(prot, "epk",
                         json_deep_copy(clevisEcPub.get()));
    jsonObjectSetChecked(tang, "clevis_kem_ct",
                         json_string(kemCt.c_str()));
    jsonObjectSetChecked(tang, "ek_digest",
                         json_string(ekDigest.c_str()));
    jsonObjectSetChecked(tang, "alg",
                         json_string(kemAlg.c_str()));

    if (!config.tls.cacert.empty())
        jsonObjectSetChecked(tang, "cacert",
            json_string(config.tls.cacert.c_str()));
    if (!config.tls.cert.empty())
        jsonObjectSetChecked(tang, "cert",
            json_string(config.tls.cert.c_str()));
    if (!config.tls.key.empty())
        jsonObjectSetChecked(tang, "key",
            json_string(config.tls.key.c_str()));

    // Persist the pinned thumbprint so that clevis luks regen can
    // rebind with the same trust pin: a lost 'thp' silently unpins
    // the binding.
    if (!config.thp.empty() && config.thp != "any")
        jsonObjectSetChecked(tang, "thp",
            json_string(config.thp.c_str()));

    if (!hasTangPub && jwks)
        jsonObjectSetChecked(tang, "adv", json_deep_copy(jwks));

    // Persist the KEM advertisement of offline-provisioned bindings
    // so that clevis luks regen can rebind without network access.
    // Its presence also marks the stored 'adv' as user-pinned rather
    // than a decrypt-time cache of a live fetch.
    if (advKem)
        jsonObjectSetChecked(tang, "adv_kem",
            json_deep_copy(advKem));

    if (!JoseWrapper::jweEncrypt(
            jwe.get(), encKey.get(),
            plaintext.data(), plaintext.size()))
        throw PinError("JWE encryption failed");

    return JoseWrapper::jweToCompact(jwe.get());
}

} // anonymous namespace

int main(int argc, char* argv[])
{
    if (argc > 1 && std::strcmp(argv[1], "--summary") == 0) {
        std::cout << SUMMARY << std::endl;
        return 0;
    }

    if (isatty(STDIN_FILENO)) {
        printUsage();
        return 2;
    }

    if (argc < 2) {
        printUsage();
        return 2;
    }

    try {
        JoseWrapper::requireKemSupport();

        bool autoTrust = (argc >= 3
                          && std::strcmp(argv[2], "-y") == 0);
        auto config = parseConfig(argv[1], autoTrust);
        validateTlsConfig(config.tls, config.url);

        TangClient tang(config.url, config.tls);

        JsonPtr jws;
        bool fetchedFromNetwork = false;

        if (config.inlineAdv) {
            jws = std::move(config.inlineAdv);
        } else if (!config.advFile.empty()) {
            jws = jsonParseStrict(readBoundedFile(config.advFile));
        } else {
            jws = tang.fetchAdvertisement(config.thp);
            fetchedFromNetwork = true;
        }

        // An advertisement provided by the caller (inline or from a
        // file -- clevis luks regen feeds the stored ones back) may
        // be a bare JWKS trusted as provided. An advertisement
        // fetched from the network must be a signed JWS: without a
        // signature nothing ties the exchange keys to the signing
        // key whose thumbprint the caller trusts, and an attacker on
        // the path could serve a bare set carrying the genuine
        // signing key next to its own exchange and KEM keys. The
        // classical tang pin verifies fetched advertisements too.
        bool advSigned =
            json_object_get(jws.get(), "payload") != nullptr;
        if (fetchedFromNetwork && !advSigned)
            throw PinError(
                "Advertisement from the server is not signed");
        auto jwks = advSigned
            ? JoseWrapper::jwsPayload(jws.get())
            : jsonDeepCopy(jws.get());

        // Reject private key material before anything is bound: the
        // advertisement is persisted in the JWE header, which is
        // stored in cleartext in the LUKS metadata.
        JoseWrapper::assertPublicKeys(
            jwks.get(), "Advertisement");

        auto verKeys = JoseWrapper::filterKeysByUse(
            jwks.get(), "verify");
        if (advSigned && !JoseWrapper::jwsVerify(
                jws.get(), verKeys.get(), true))
            throw PinError("Advertisement is missing signatures!");

        verifyTrust(jwks.get(), config.thp, config.trust);

        auto tangEcPub = findExchangeKey(jwks.get());
        auto kid = JoseWrapper::thumbprint(
            tangEcPub.get(), DEFAULT_THP_ALG);

        bool advOffline = !fetchedFromNetwork;
        bool kemOffline = config.inlineAdvKem
                          || !config.advKemFile.empty();

        if (advOffline != kemOffline)
            throw PinError(
                "Both 'adv' and 'adv_kem' must be provided "
                "together for offline binding.");

        JsonPtr kemJws;
        bool hasTangPub = false;

        if (advOffline) {
            if (config.inlineAdvKem) {
                kemJws = std::move(config.inlineAdvKem);
            } else {
                kemJws = jsonParseStrict(
                    readBoundedFile(config.advKemFile));
            }
        } else {
            VersionInfo version = tang.fetchVersion();

            if (!version.hybridRecovery)
                throw PinError(
                    "Tang server does not support hybrid PQC. "
                    "Use clevis-encrypt-tang for classical "
                    "mode.");

            hasTangPub = version.tangPub;
            kemJws = tang.fetchKemAdvertisement(config.kemAlg);
        }

        // Like 'adv' above, a KEM advertisement provided by the
        // caller may be a bare JWKS trusted as provided, but one
        // fetched from the network must be a signed JWS.
        bool kemSigned =
            json_object_get(kemJws.get(), "payload") != nullptr;
        if (!advOffline && !kemSigned)
            throw PinError(
                "KEM advertisement from the server is not signed");
        if (kemSigned && !JoseWrapper::jwsVerify(
                kemJws.get(), verKeys.get(), true))
            throw PinError(
                "KEM advertisement signature verification "
                "failed!");

        auto kemJwks = kemSigned
            ? JoseWrapper::jwsPayload(kemJws.get())
            : jsonDeepCopy(kemJws.get());

        JoseWrapper::assertPublicKeys(
            kemJwks.get(), "KEM advertisement");

        auto tangKemPub = findKemKey(kemJwks.get(), config.kemAlg);
        if (!tangKemPub)
            throw PinError(
                "No " + config.kemAlg + " key found in KEM "
                "advertisement. Use clevis-encrypt-tang for "
                "classical mode.");

        // Derive, don't trust: the stored 'alg' (and, at recovery
        // time, the suite) comes from the key selected out of the
        // VERIFIED KEM advertisement, not from the user-provided
        // configuration value.
        auto tangKemAlgVal = json_string_value(
            json_object_get(tangKemPub.get(), "alg"));
        if (!tangKemAlgVal)
            throw PinError(
                "Selected KEM key is missing the 'alg' field");
        std::string tangKemAlg = tangKemAlgVal;

        CleansedString plaintext(readStdin());
        if (plaintext.empty())
            throw PinError("Plaintext is empty");
        auto result = hybridEncrypt(
            tangEcPub.get(), tangKemPub.get(), kid, tangKemAlg,
            config, jwks.get(),
            advOffline ? kemJwks.get() : nullptr,
            hasTangPub, plaintext);

        std::cout << result;
        std::cout.flush();
        // A truncated JWE on a failed write (full filesystem, EPIPE)
        // must not be reported as success: the binding would silently
        // hold partial data.
        if (!std::cout)
            throw PinError(
                "Error writing the JWE to standard output");
        return 0;

    } catch (const PinError& e) {
        std::cerr << e.what() << std::endl;
        return 1;
    } catch (const std::exception& e) {
        std::cerr << "Internal error: " << e.what() << std::endl;
        return 1;
    }
}
