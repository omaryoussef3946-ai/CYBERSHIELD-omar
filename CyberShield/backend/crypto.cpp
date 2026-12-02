#include "crypto.h"
#include <algorithm>
#include <cctype>
#include <cstring>
#include <iomanip>
#include <random>
#include <sstream>
#include <stdexcept>

#if defined(HAVE_OPENSSL)
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <openssl/pem.h>
#include <openssl/err.h>
#include <openssl/sha.h>
#elif defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <bcrypt.h>
#include <wincrypt.h>
#ifndef NT_SUCCESS
#define NT_SUCCESS(Status) (((NTSTATUS)(Status)) >= 0)
#endif
#endif

namespace CyberShield {

bool CryptoEngine::IsValidHex(const std::string& hex) {
    if (hex.empty() || (hex.size() % 2 != 0)) return false;
    for (unsigned char c : hex) {
        if (!std::isxdigit(c)) return false;
    }
    return true;
}

std::string CryptoEngine::BytesToHex(const uint8_t* data, size_t len) {
    std::ostringstream ss;
    for (size_t i = 0; i < len; ++i) {
        ss << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(data[i]);
    }
    return ss.str();
}

std::vector<uint8_t> CryptoEngine::HexToBytes(const std::string& hex) {
    if (hex.empty()) return {};
    if (hex.length() % 2 != 0) {
        throw std::runtime_error("Invalid hexadecimal input: length must be even.");
    }
    std::vector<uint8_t> bytes;
    bytes.reserve(hex.length() / 2);
    for (size_t i = 0; i < hex.length(); i += 2) {
        unsigned char hi = static_cast<unsigned char>(hex[i]);
        unsigned char lo = static_cast<unsigned char>(hex[i + 1]);
        if (!std::isxdigit(hi) || !std::isxdigit(lo)) {
            throw std::runtime_error("Invalid hexadecimal character detected.");
        }
        std::string byteString = hex.substr(i, 2);
        uint8_t byte = static_cast<uint8_t>(std::strtoul(byteString.c_str(), nullptr, 16));
        bytes.push_back(byte);
    }
    return bytes;
}

std::string CryptoEngine::GenerateRandomHex(size_t byte_count) {
    std::vector<uint8_t> buf(byte_count);
#if defined(HAVE_OPENSSL)
    if (RAND_bytes(buf.data(), static_cast<int>(byte_count)) != 1) {
        throw std::runtime_error("OpenSSL CSPRNG failure.");
    }
#elif defined(_WIN32)
    NTSTATUS st = BCryptGenRandom(nullptr, buf.data(), static_cast<ULONG>(byte_count), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    if (!NT_SUCCESS(st)) {
        throw std::runtime_error("Windows CNG CSPRNG failure.");
    }
#else
    std::random_device rd;
    for (auto& b : buf) b = static_cast<uint8_t>(rd());
#endif
    return BytesToHex(buf.data(), buf.size());
}

#if !defined(HAVE_OPENSSL) && defined(_WIN32)
namespace {

struct AlgHandle {
    BCRYPT_ALG_HANDLE h{nullptr};
    ~AlgHandle() { if (h) BCryptCloseAlgorithmProvider(h, 0); }
};

struct HashHandle {
    BCRYPT_HASH_HANDLE h{nullptr};
    ~HashHandle() { if (h) BCryptDestroyHash(h); }
};

struct KeyHandle {
    BCRYPT_KEY_HANDLE h{nullptr};
    ~KeyHandle() { if (h) BCryptDestroyKey(h); }
};

struct LocalMem {
    HLOCAL ptr{nullptr};
    ~LocalMem() { if (ptr) LocalFree(ptr); }
};

std::vector<uint8_t> Sha256Raw(const std::string& input) {
    AlgHandle alg;
    if (!NT_SUCCESS(BCryptOpenAlgorithmProvider(&alg.h, BCRYPT_SHA256_ALGORITHM, nullptr, 0))) {
        throw std::runtime_error("Failed to open SHA-256 provider.");
    }
    DWORD hashObjLen = 0, cbData = 0;
    if (!NT_SUCCESS(BCryptGetProperty(alg.h, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&hashObjLen), sizeof(DWORD), &cbData, 0))) {
        throw std::runtime_error("Failed to query SHA-256 object length.");
    }
    std::vector<uint8_t> hashObj(hashObjLen);
    HashHandle hh;
    if (!NT_SUCCESS(BCryptCreateHash(alg.h, &hh.h, hashObj.data(), hashObjLen, nullptr, 0, 0))) {
        throw std::runtime_error("Failed to create SHA-256 hash handle.");
    }
    if (!input.empty()) {
        if (!NT_SUCCESS(BCryptHashData(hh.h, reinterpret_cast<PUCHAR>(const_cast<char*>(input.data())), static_cast<ULONG>(input.size()), 0))) {
            throw std::runtime_error("Failed to hash data with SHA-256.");
        }
    }
    std::vector<uint8_t> digest(32);
    if (!NT_SUCCESS(BCryptFinishHash(hh.h, digest.data(), static_cast<ULONG>(digest.size()), 0))) {
        throw std::runtime_error("Failed to finalize SHA-256 hash.");
    }
    return digest;
}

std::string EncodePem(const char* label, const uint8_t* der, DWORD der_len) {
    DWORD b64_len = 0;
    if (!CryptBinaryToStringA(der, der_len, CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, nullptr, &b64_len)) {
        throw std::runtime_error("Failed to size Base64 output.");
    }
    std::string b64(b64_len, '\0');
    if (!CryptBinaryToStringA(der, der_len, CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, &b64[0], &b64_len)) {
        throw std::runtime_error("Failed to encode Base64 output.");
    }
    while (!b64.empty() && (b64.back() == '\0' || b64.back() == '\r' || b64.back() == '\n')) {
        b64.pop_back();
    }
    std::ostringstream pem;
    pem << "-----BEGIN " << label << "-----\n";
    for (size_t i = 0; i < b64.size(); i += 64) {
        pem << b64.substr(i, 64) << "\n";
    }
    pem << "-----END " << label << "-----\n";
    return pem.str();
}

std::vector<uint8_t> DecodePemDer(const std::string& pem, std::string& detected_header) {
    size_t begin_pos = pem.find("-----BEGIN ");
    size_t end_pos = pem.find("-----END ");
    if (begin_pos == std::string::npos || end_pos == std::string::npos || end_pos <= begin_pos) {
        throw std::runtime_error("Invalid PEM format: missing BEGIN/END markers.");
    }
    size_t header_end = pem.find("-----", begin_pos + 11);
    if (header_end == std::string::npos) {
        throw std::runtime_error("Invalid PEM header.");
    }
    detected_header = pem.substr(begin_pos + 11, header_end - (begin_pos + 11));

    DWORD der_len = 0;
    if (!CryptStringToBinaryA(pem.c_str(), static_cast<DWORD>(pem.size()), CRYPT_STRING_BASE64HEADER, nullptr, &der_len, nullptr, nullptr)) {
        throw std::runtime_error("Invalid PEM Base64 encoding.");
    }
    std::vector<uint8_t> der(der_len);
    if (!CryptStringToBinaryA(pem.c_str(), static_cast<DWORD>(pem.size()), CRYPT_STRING_BASE64HEADER, der.data(), &der_len, nullptr, nullptr)) {
        throw std::runtime_error("Failed to decode PEM Base64 data.");
    }
    der.resize(der_len);
    return der;
}

BCRYPT_KEY_HANDLE ImportPublicKeyPem(const std::string& public_key_pem) {
    std::string header;
    std::vector<uint8_t> der = DecodePemDer(public_key_pem, header);

    if (header == "PUBLIC KEY") {
        LocalMem spki_mem;
        DWORD spki_len = 0;
        if (!CryptDecodeObjectEx(X509_ASN_ENCODING, X509_PUBLIC_KEY_INFO, der.data(), static_cast<DWORD>(der.size()),
                                 CRYPT_DECODE_ALLOC_FLAG, nullptr, &spki_mem.ptr, &spki_len)) {
            throw std::runtime_error("Failed to decode X.509 SubjectPublicKeyInfo.");
        }
        BCRYPT_KEY_HANDLE hPub = nullptr;
        if (!CryptImportPublicKeyInfoEx2(X509_ASN_ENCODING, reinterpret_cast<PCERT_PUBLIC_KEY_INFO>(spki_mem.ptr), 0, nullptr, &hPub)) {
            throw std::runtime_error("Failed to import RSA public key.");
        }
        return hPub;
    }

    if (header == "RSA PUBLIC KEY") {
        LocalMem blob_mem;
        DWORD blob_len = 0;
        if (!CryptDecodeObjectEx(X509_ASN_ENCODING, CNG_RSA_PUBLIC_KEY_BLOB, der.data(), static_cast<DWORD>(der.size()),
                                 CRYPT_DECODE_ALLOC_FLAG, nullptr, &blob_mem.ptr, &blob_len)) {
            throw std::runtime_error("Failed to decode PKCS#1 RSA public key.");
        }
        AlgHandle alg;
        if (!NT_SUCCESS(BCryptOpenAlgorithmProvider(&alg.h, BCRYPT_RSA_ALGORITHM, nullptr, 0))) {
            throw std::runtime_error("Failed to open RSA provider.");
        }
        BCRYPT_KEY_HANDLE hPub = nullptr;
        if (!NT_SUCCESS(BCryptImportKeyPair(alg.h, nullptr, BCRYPT_RSAPUBLIC_BLOB, &hPub, reinterpret_cast<PUCHAR>(blob_mem.ptr), blob_len, 0))) {
            throw std::runtime_error("Failed to import PKCS#1 RSA public key blob.");
        }
        return hPub;
    }

    throw std::runtime_error("Unsupported public key PEM header: " + header);
}

BCRYPT_KEY_HANDLE ImportPrivateKeyPem(const std::string& private_key_pem) {
    std::string header;
    std::vector<uint8_t> der = DecodePemDer(private_key_pem, header);

    const uint8_t* pkcs1_der = der.data();
    DWORD pkcs1_len = static_cast<DWORD>(der.size());
    LocalMem pkcs8_mem;

    if (header == "PRIVATE KEY") {
        DWORD pkcs8_len = 0;
        if (!CryptDecodeObjectEx(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, PKCS_PRIVATE_KEY_INFO,
                                 der.data(), static_cast<DWORD>(der.size()),
                                 CRYPT_DECODE_ALLOC_FLAG, nullptr, &pkcs8_mem.ptr, &pkcs8_len)) {
            throw std::runtime_error("Failed to decode PKCS#8 private key.");
        }
        auto* pInfo = reinterpret_cast<CRYPT_PRIVATE_KEY_INFO*>(pkcs8_mem.ptr);
        pkcs1_der = pInfo->PrivateKey.pbData;
        pkcs1_len = pInfo->PrivateKey.cbData;
    } else if (header != "RSA PRIVATE KEY") {
        throw std::runtime_error("Unsupported private key PEM header: " + header);
    }

    LocalMem blob_mem;
    DWORD blob_len = 0;
    if (!CryptDecodeObjectEx(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, CNG_RSA_PRIVATE_KEY_BLOB,
                             pkcs1_der, pkcs1_len,
                             CRYPT_DECODE_ALLOC_FLAG, nullptr, &blob_mem.ptr, &blob_len)) {
        throw std::runtime_error("Failed to decode RSA private key ASN.1 structure.");
    }

    auto* rsa_blob = reinterpret_cast<BCRYPT_RSAKEY_BLOB*>(blob_mem.ptr);
    LPCWSTR blob_type = (rsa_blob->Magic == BCRYPT_RSAFULLPRIVATE_MAGIC) ? BCRYPT_RSAFULLPRIVATE_BLOB : BCRYPT_RSAPRIVATE_BLOB;

    AlgHandle alg;
    if (!NT_SUCCESS(BCryptOpenAlgorithmProvider(&alg.h, BCRYPT_RSA_ALGORITHM, nullptr, 0))) {
        throw std::runtime_error("Failed to open RSA provider.");
    }
    BCRYPT_KEY_HANDLE hPriv = nullptr;
    if (!NT_SUCCESS(BCryptImportKeyPair(alg.h, nullptr, blob_type, &hPriv, reinterpret_cast<PUCHAR>(blob_mem.ptr), blob_len, 0))) {
        throw std::runtime_error("Failed to import RSA private key blob.");
    }
    return hPriv;
}

} // namespace
#endif

std::string CryptoEngine::Sha256(const std::string& input) {
#if defined(HAVE_OPENSSL)
    uint8_t hash[SHA256_DIGEST_LENGTH];
    SHA256(reinterpret_cast<const uint8_t*>(input.data()), input.size(), hash);
    return BytesToHex(hash, SHA256_DIGEST_LENGTH);
#elif defined(_WIN32)
    std::vector<uint8_t> digest = Sha256Raw(input);
    return BytesToHex(digest.data(), digest.size());
#else
    throw std::runtime_error("SHA-256 requires OpenSSL or Windows CNG.");
#endif
}

std::vector<uint8_t> CryptoEngine::DeriveKeyPbkdf2(const std::string& password, const std::string& salt_hex, int iterations, size_t key_len) {
    if (password.empty()) {
        throw std::runtime_error("Password/key cannot be empty for key derivation.");
    }
    if (iterations <= 0) {
        throw std::runtime_error("PBKDF2 iterations must be positive.");
    }
    std::vector<uint8_t> salt = HexToBytes(salt_hex);
    std::vector<uint8_t> derived(key_len);

#if defined(HAVE_OPENSSL)
    if (PKCS5_PBKDF2_HMAC(password.c_str(), static_cast<int>(password.length()),
                          salt.data(), static_cast<int>(salt.size()),
                          iterations, EVP_sha256(),
                          static_cast<int>(key_len), derived.data()) != 1) {
        throw std::runtime_error("PBKDF2 key derivation failed.");
    }
#elif defined(_WIN32)
    AlgHandle alg;
    if (!NT_SUCCESS(BCryptOpenAlgorithmProvider(&alg.h, BCRYPT_SHA256_ALGORITHM, nullptr, BCRYPT_ALG_HANDLE_HMAC_FLAG))) {
        throw std::runtime_error("Failed to open HMAC-SHA256 provider for PBKDF2.");
    }
    NTSTATUS st = BCryptDeriveKeyPBKDF2(
        alg.h,
        reinterpret_cast<PUCHAR>(const_cast<char*>(password.data())),
        static_cast<ULONG>(password.size()),
        salt.empty() ? nullptr : salt.data(),
        static_cast<ULONG>(salt.size()),
        static_cast<ULONGLONG>(iterations),
        derived.data(),
        static_cast<ULONG>(key_len),
        0
    );
    if (!NT_SUCCESS(st)) {
        throw std::runtime_error("Windows CNG PBKDF2 key derivation failed.");
    }
#else
    throw std::runtime_error("PBKDF2 requires OpenSSL or Windows CNG.");
#endif
    return derived;
}

std::string CryptoEngine::HashPassword(const std::string& password, const std::string& salt_hex) {
    std::string salt = salt_hex.empty() ? GenerateRandomHex(16) : salt_hex;
    std::vector<uint8_t> key = DeriveKeyPbkdf2(password, salt, 100000, 32);
    return "$pbkdf2-sha256$i=100000$" + salt + "$" + BytesToHex(key.data(), key.size());
}

bool CryptoEngine::VerifyPassword(const std::string& password, const std::string& stored_hash) {
    if (stored_hash.rfind("$pbkdf2-sha256$", 0) != 0) return false;
    size_t second_dollar = stored_hash.find('$', 15);
    if (second_dollar == std::string::npos) return false;
    size_t third_dollar = stored_hash.find('$', second_dollar + 1);
    if (third_dollar == std::string::npos) return false;

    std::string iter_part = stored_hash.substr(15, second_dollar - 15);
    int iterations = 100000;
    if (iter_part.rfind("i=", 0) == 0) {
        try {
            iterations = std::stoi(iter_part.substr(2));
        } catch (...) {
            return false;
        }
    }

    std::string salt = stored_hash.substr(second_dollar + 1, third_dollar - second_dollar - 1);
    std::string expected_hex = stored_hash.substr(third_dollar + 1);
    if (salt.empty() || expected_hex.empty()) return false;

    try {
        std::vector<uint8_t> computed = DeriveKeyPbkdf2(password, salt, iterations, 32);
        std::string computed_hex = BytesToHex(computed.data(), computed.size());

        if (computed_hex.size() != expected_hex.size()) return false;
        int diff = 0;
        for (size_t i = 0; i < computed_hex.size(); ++i) {
            diff |= (computed_hex[i] ^ expected_hex[i]);
        }
        return diff == 0;
    } catch (...) {
        return false;
    }
}

AesGcmResult CryptoEngine::EncryptAesGcm(const std::string& plaintext, const std::vector<uint8_t>& key) {
    AesGcmResult res;
    if (key.size() != 32) {
        res.error_message = "Key must be 256-bit (32 bytes).";
        return res;
    }

    std::string nonce_hex = GenerateRandomHex(12);
    std::vector<uint8_t> nonce = HexToBytes(nonce_hex);

#if defined(HAVE_OPENSSL)
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        res.error_message = "Failed to create EVP_CIPHER_CTX";
        return res;
    }
    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1 ||
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(nonce.size()), nullptr) != 1 ||
        EVP_EncryptInit_ex(ctx, nullptr, nullptr, key.data(), nonce.data()) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        res.error_message = "AES GCM init failed";
        return res;
    }

    std::vector<uint8_t> cipher(plaintext.size());
    int outlen = 0;
    if (!plaintext.empty()) {
        if (EVP_EncryptUpdate(ctx, cipher.data(), &outlen, reinterpret_cast<const uint8_t*>(plaintext.data()), static_cast<int>(plaintext.size())) != 1) {
            EVP_CIPHER_CTX_free(ctx);
            res.error_message = "AES GCM update failed";
            return res;
        }
    }
    int finlen = 0;
    if (EVP_EncryptFinal_ex(ctx, cipher.data() + outlen, &finlen) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        res.error_message = "AES GCM finalize failed";
        return res;
    }

    uint8_t tag[16];
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, tag) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        res.error_message = "Failed to extract GCM tag";
        return res;
    }
    EVP_CIPHER_CTX_free(ctx);

    res.ciphertext_hex = BytesToHex(cipher.data(), static_cast<size_t>(outlen + finlen));
    res.nonce_hex = nonce_hex;
    res.tag_hex = BytesToHex(tag, 16);
    res.success = true;
#elif defined(_WIN32)
    AlgHandle alg;
    if (!NT_SUCCESS(BCryptOpenAlgorithmProvider(&alg.h, BCRYPT_AES_ALGORITHM, nullptr, 0))) {
        res.error_message = "Failed to open AES algorithm provider.";
        return res;
    }
    if (!NT_SUCCESS(BCryptSetProperty(alg.h, BCRYPT_CHAINING_MODE,
                                      reinterpret_cast<PUCHAR>(const_cast<wchar_t*>(BCRYPT_CHAIN_MODE_GCM)),
                                      static_cast<ULONG>(sizeof(BCRYPT_CHAIN_MODE_GCM)), 0))) {
        res.error_message = "Failed to set AES-GCM chaining mode.";
        return res;
    }

    DWORD keyObjLen = 0, cbData = 0;
    if (!NT_SUCCESS(BCryptGetProperty(alg.h, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&keyObjLen), sizeof(DWORD), &cbData, 0))) {
        res.error_message = "Failed to query AES key object length.";
        return res;
    }
    std::vector<uint8_t> keyObj(keyObjLen);
    KeyHandle hKey;
    if (!NT_SUCCESS(BCryptGenerateSymmetricKey(alg.h, &hKey.h, keyObj.data(), keyObjLen,
                                               const_cast<PUCHAR>(key.data()), static_cast<ULONG>(key.size()), 0))) {
        res.error_message = "Failed to initialize AES-256 key.";
        return res;
    }

    uint8_t tag[16] = {};
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authInfo;
    BCRYPT_INIT_AUTH_MODE_INFO(authInfo);
    authInfo.pbNonce = nonce.data();
    authInfo.cbNonce = static_cast<ULONG>(nonce.size());
    authInfo.pbTag = tag;
    authInfo.cbTag = sizeof(tag);

    std::vector<uint8_t> cipher(plaintext.size());
    ULONG cbCipher = 0;
    NTSTATUS st = BCryptEncrypt(
        hKey.h,
        plaintext.empty() ? nullptr : reinterpret_cast<PUCHAR>(const_cast<char*>(plaintext.data())),
        static_cast<ULONG>(plaintext.size()),
        &authInfo,
        nullptr, 0,
        cipher.empty() ? nullptr : cipher.data(),
        static_cast<ULONG>(cipher.size()),
        &cbCipher,
        0
    );
    if (!NT_SUCCESS(st)) {
        res.error_message = "AES-256-GCM encryption failed.";
        return res;
    }

    res.ciphertext_hex = BytesToHex(cipher.data(), cbCipher);
    res.nonce_hex = nonce_hex;
    res.tag_hex = BytesToHex(tag, sizeof(tag));
    res.success = true;
#else
    res.error_message = "AES-256-GCM requires OpenSSL or Windows CNG.";
#endif
    return res;
}

std::string CryptoEngine::DecryptAesGcm(const std::string& ciphertext_hex, const std::vector<uint8_t>& key, const std::string& nonce_hex, const std::string& tag_hex) {
    if (key.size() != 32) {
        throw std::runtime_error("Invalid key size: expected 256-bit (32 bytes) key.");
    }
    if (!IsValidHex(nonce_hex) || nonce_hex.size() != 24) {
        throw std::runtime_error("Invalid nonce: expected 12-byte (24 hex chars) nonce.");
    }
    if (!IsValidHex(tag_hex) || tag_hex.size() != 32) {
        throw std::runtime_error("Invalid authentication tag: expected 16-byte (32 hex chars) GCM tag.");
    }
    if (!ciphertext_hex.empty() && !IsValidHex(ciphertext_hex)) {
        throw std::runtime_error("Invalid ciphertext format: expected even-length hexadecimal string.");
    }

    std::vector<uint8_t> cipher = HexToBytes(ciphertext_hex);
    std::vector<uint8_t> nonce = HexToBytes(nonce_hex);
    std::vector<uint8_t> tag = HexToBytes(tag_hex);

#if defined(HAVE_OPENSSL)
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) throw std::runtime_error("Failed to allocate cipher context");

    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1 ||
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(nonce.size()), nullptr) != 1 ||
        EVP_DecryptInit_ex(ctx, nullptr, nullptr, key.data(), nonce.data()) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        throw std::runtime_error("Decrypt initialization failed");
    }

    std::vector<uint8_t> plain(cipher.size() + 1);
    int outlen = 0;
    if (!cipher.empty()) {
        if (EVP_DecryptUpdate(ctx, plain.data(), &outlen, cipher.data(), static_cast<int>(cipher.size())) != 1) {
            EVP_CIPHER_CTX_free(ctx);
            throw std::runtime_error("Decryption update failed");
        }
    }

    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, static_cast<int>(tag.size()), const_cast<uint8_t*>(tag.data())) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        throw std::runtime_error("Failed to set authentication tag");
    }

    int finlen = 0;
    int ret = EVP_DecryptFinal_ex(ctx, plain.data() + outlen, &finlen);
    EVP_CIPHER_CTX_free(ctx);

    if (ret <= 0) {
        throw std::runtime_error("Authentication failed: ciphertext, key, nonce, or tag corrupted/tampered!");
    }
    return std::string(reinterpret_cast<char*>(plain.data()), static_cast<size_t>(outlen + finlen));
#elif defined(_WIN32)
    AlgHandle alg;
    if (!NT_SUCCESS(BCryptOpenAlgorithmProvider(&alg.h, BCRYPT_AES_ALGORITHM, nullptr, 0))) {
        throw std::runtime_error("Failed to open AES algorithm provider.");
    }
    if (!NT_SUCCESS(BCryptSetProperty(alg.h, BCRYPT_CHAINING_MODE,
                                      reinterpret_cast<PUCHAR>(const_cast<wchar_t*>(BCRYPT_CHAIN_MODE_GCM)),
                                      static_cast<ULONG>(sizeof(BCRYPT_CHAIN_MODE_GCM)), 0))) {
        throw std::runtime_error("Failed to set AES-GCM chaining mode.");
    }

    DWORD keyObjLen = 0, cbData = 0;
    if (!NT_SUCCESS(BCryptGetProperty(alg.h, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&keyObjLen), sizeof(DWORD), &cbData, 0))) {
        throw std::runtime_error("Failed to query AES key object length.");
    }
    std::vector<uint8_t> keyObj(keyObjLen);
    KeyHandle hKey;
    if (!NT_SUCCESS(BCryptGenerateSymmetricKey(alg.h, &hKey.h, keyObj.data(), keyObjLen,
                                               const_cast<PUCHAR>(key.data()), static_cast<ULONG>(key.size()), 0))) {
        throw std::runtime_error("Failed to initialize AES-256 key.");
    }

    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authInfo;
    BCRYPT_INIT_AUTH_MODE_INFO(authInfo);
    authInfo.pbNonce = nonce.data();
    authInfo.cbNonce = static_cast<ULONG>(nonce.size());
    authInfo.pbTag = tag.data();
    authInfo.cbTag = static_cast<ULONG>(tag.size());

    std::vector<uint8_t> plain(cipher.size() + 1);
    ULONG cbPlain = 0;
    NTSTATUS st = BCryptDecrypt(
        hKey.h,
        cipher.empty() ? nullptr : cipher.data(),
        static_cast<ULONG>(cipher.size()),
        &authInfo,
        nullptr, 0,
        cipher.empty() ? nullptr : plain.data(),
        static_cast<ULONG>(cipher.size()),
        &cbPlain,
        0
    );
    if (!NT_SUCCESS(st)) {
        throw std::runtime_error("Authentication failed: ciphertext, key, nonce, or tag corrupted/tampered!");
    }
    return std::string(reinterpret_cast<char*>(plain.data()), cbPlain);
#else
    throw std::runtime_error("AES-256-GCM requires OpenSSL or Windows CNG.");
#endif
}

RsaKeyPair CryptoEngine::GenerateRsaKeyPair(int bits) {
    RsaKeyPair kp;
    if (bits < 2048 || bits > 4096) {
        kp.error_message = "RSA key size must be between 2048 and 4096 bits.";
        return kp;
    }

#if defined(HAVE_OPENSSL)
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr);
    if (!ctx || EVP_PKEY_keygen_init(ctx) <= 0 || EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, bits) <= 0) {
        if (ctx) EVP_PKEY_CTX_free(ctx);
        kp.error_message = "Failed to initialize RSA key generation";
        return kp;
    }
    EVP_PKEY* pkey = nullptr;
    if (EVP_PKEY_keygen(ctx, &pkey) <= 0) {
        EVP_PKEY_CTX_free(ctx);
        kp.error_message = "Keygen execution failed";
        return kp;
    }
    EVP_PKEY_CTX_free(ctx);

    BIO* pub_bio = BIO_new(BIO_s_mem());
    PEM_write_bio_PUBKEY(pub_bio, pkey);
    char* pub_buf = nullptr;
    long pub_len = BIO_get_mem_data(pub_bio, &pub_buf);
    kp.public_key_pem = std::string(pub_buf, pub_len);
    BIO_free(pub_bio);

    BIO* priv_bio = BIO_new(BIO_s_mem());
    PEM_write_bio_PrivateKey(priv_bio, pkey, nullptr, nullptr, 0, nullptr, nullptr);
    char* priv_buf = nullptr;
    long priv_len = BIO_get_mem_data(priv_bio, &priv_buf);
    kp.private_key_pem = std::string(priv_buf, priv_len);
    BIO_free(priv_bio);

    EVP_PKEY_free(pkey);
    kp.success = true;
#elif defined(_WIN32)
    try {
        AlgHandle alg;
        if (!NT_SUCCESS(BCryptOpenAlgorithmProvider(&alg.h, BCRYPT_RSA_ALGORITHM, nullptr, 0))) {
            kp.error_message = "Failed to open RSA provider.";
            return kp;
        }
        KeyHandle hKey;
        if (!NT_SUCCESS(BCryptGenerateKeyPair(alg.h, &hKey.h, static_cast<ULONG>(bits), 0)) ||
            !NT_SUCCESS(BCryptFinalizeKeyPair(hKey.h, 0))) {
            kp.error_message = "RSA keypair generation failed.";
            return kp;
        }

        // Export Public Key as X.509 SubjectPublicKeyInfo PEM (BEGIN PUBLIC KEY)
        DWORD pubBlobSize = 0;
        if (!NT_SUCCESS(BCryptExportKey(hKey.h, nullptr, BCRYPT_RSAPUBLIC_BLOB, nullptr, 0, &pubBlobSize, 0))) {
            kp.error_message = "Failed to size RSA public key blob.";
            return kp;
        }
        std::vector<uint8_t> pubBlob(pubBlobSize);
        if (!NT_SUCCESS(BCryptExportKey(hKey.h, nullptr, BCRYPT_RSAPUBLIC_BLOB, pubBlob.data(), pubBlobSize, &pubBlobSize, 0))) {
            kp.error_message = "Failed to export RSA public key blob.";
            return kp;
        }
        LocalMem pkcs1PubMem;
        DWORD pkcs1PubLen = 0;
        if (!CryptEncodeObjectEx(X509_ASN_ENCODING, CNG_RSA_PUBLIC_KEY_BLOB, pubBlob.data(),
                                 CRYPT_ENCODE_ALLOC_FLAG, nullptr, &pkcs1PubMem.ptr, &pkcs1PubLen)) {
            kp.error_message = "Failed to ASN.1 encode RSA public key.";
            return kp;
        }
        uint8_t asnNull[2] = { 0x05, 0x00 };
        CERT_PUBLIC_KEY_INFO spki = {};
        spki.Algorithm.pszObjId = const_cast<LPSTR>(szOID_RSA_RSA);
        spki.Algorithm.Parameters.cbData = sizeof(asnNull);
        spki.Algorithm.Parameters.pbData = asnNull;
        spki.PublicKey.cbData = pkcs1PubLen;
        spki.PublicKey.pbData = reinterpret_cast<BYTE*>(pkcs1PubMem.ptr);
        spki.PublicKey.cUnusedBits = 0;

        LocalMem spkiDerMem;
        DWORD spkiDerLen = 0;
        if (!CryptEncodeObjectEx(X509_ASN_ENCODING, X509_PUBLIC_KEY_INFO, &spki,
                                 CRYPT_ENCODE_ALLOC_FLAG, nullptr, &spkiDerMem.ptr, &spkiDerLen)) {
            kp.error_message = "Failed to encode SubjectPublicKeyInfo.";
            return kp;
        }
        kp.public_key_pem = EncodePem("PUBLIC KEY", reinterpret_cast<const uint8_t*>(spkiDerMem.ptr), spkiDerLen);

        // Export Private Key as PKCS#1 RSA PRIVATE KEY PEM
        DWORD privBlobSize = 0;
        if (!NT_SUCCESS(BCryptExportKey(hKey.h, nullptr, BCRYPT_RSAFULLPRIVATE_BLOB, nullptr, 0, &privBlobSize, 0))) {
            kp.error_message = "Failed to size RSA private key blob.";
            return kp;
        }
        std::vector<uint8_t> privBlob(privBlobSize);
        if (!NT_SUCCESS(BCryptExportKey(hKey.h, nullptr, BCRYPT_RSAFULLPRIVATE_BLOB, privBlob.data(), privBlobSize, &privBlobSize, 0))) {
            kp.error_message = "Failed to export RSA private key blob.";
            return kp;
        }
        LocalMem privDerMem;
        DWORD privDerLen = 0;
        if (!CryptEncodeObjectEx(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, CNG_RSA_PRIVATE_KEY_BLOB, privBlob.data(),
                                 CRYPT_ENCODE_ALLOC_FLAG, nullptr, &privDerMem.ptr, &privDerLen)) {
            kp.error_message = "Failed to ASN.1 encode RSA private key.";
            return kp;
        }
        kp.private_key_pem = EncodePem("RSA PRIVATE KEY", reinterpret_cast<const uint8_t*>(privDerMem.ptr), privDerLen);
        kp.success = true;
    } catch (const std::exception& e) {
        kp.error_message = e.what();
    }
#else
    kp.error_message = "RSA requires OpenSSL or Windows CNG.";
#endif
    return kp;
}

std::string CryptoEngine::EncryptRsaOaep(const std::string& public_key_pem, const std::string& plaintext) {
    if (public_key_pem.empty()) throw std::runtime_error("Public key PEM is required.");
    if (plaintext.empty()) throw std::runtime_error("Plaintext message cannot be empty.");

#if defined(HAVE_OPENSSL)
    BIO* bio = BIO_new_mem_buf(public_key_pem.data(), static_cast<int>(public_key_pem.size()));
    EVP_PKEY* pkey = PEM_read_bio_PUBKEY(bio, nullptr, nullptr, nullptr);
    BIO_free(bio);
    if (!pkey) throw std::runtime_error("Failed to load public key PEM");

    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new(pkey, nullptr);
    if (!ctx || EVP_PKEY_encrypt_init(ctx) <= 0 ||
        EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING) <= 0 ||
        EVP_PKEY_CTX_set_rsa_oaep_md(ctx, EVP_sha256()) <= 0) {
        if (ctx) EVP_PKEY_CTX_free(ctx);
        EVP_PKEY_free(pkey);
        throw std::runtime_error("RSA OAEP encryption init failed");
    }

    size_t outlen = 0;
    if (EVP_PKEY_encrypt(ctx, nullptr, &outlen, reinterpret_cast<const uint8_t*>(plaintext.data()), plaintext.size()) <= 0) {
        EVP_PKEY_CTX_free(ctx);
        EVP_PKEY_free(pkey);
        throw std::runtime_error("RSA OAEP sizing failed (plaintext may exceed modulus limit).");
    }
    std::vector<uint8_t> out(outlen);
    if (EVP_PKEY_encrypt(ctx, out.data(), &outlen, reinterpret_cast<const uint8_t*>(plaintext.data()), plaintext.size()) <= 0) {
        EVP_PKEY_CTX_free(ctx);
        EVP_PKEY_free(pkey);
        throw std::runtime_error("RSA OAEP encryption failed (plaintext too long for 2048-bit RSA-OAEP-SHA256; max 190 bytes).");
    }
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    return BytesToHex(out.data(), outlen);
#elif defined(_WIN32)
    KeyHandle hPub;
    hPub.h = ImportPublicKeyPem(public_key_pem);

    BCRYPT_OAEP_PADDING_INFO oaepInfo = {};
    oaepInfo.pszAlgId = BCRYPT_SHA256_ALGORITHM;
    oaepInfo.pbLabel = nullptr;
    oaepInfo.cbLabel = 0;

    ULONG cbCipher = 0;
    NTSTATUS st = BCryptEncrypt(
        hPub.h,
        reinterpret_cast<PUCHAR>(const_cast<char*>(plaintext.data())),
        static_cast<ULONG>(plaintext.size()),
        &oaepInfo,
        nullptr, 0,
        nullptr, 0,
        &cbCipher,
        BCRYPT_PAD_OAEP
    );
    if (!NT_SUCCESS(st)) {
        throw std::runtime_error("RSA-OAEP encryption failed: plaintext may exceed maximum payload size (190 bytes for RSA-2048 SHA-256).");
    }

    std::vector<uint8_t> cipher(cbCipher);
    st = BCryptEncrypt(
        hPub.h,
        reinterpret_cast<PUCHAR>(const_cast<char*>(plaintext.data())),
        static_cast<ULONG>(plaintext.size()),
        &oaepInfo,
        nullptr, 0,
        cipher.data(), cbCipher,
        &cbCipher,
        BCRYPT_PAD_OAEP
    );
    if (!NT_SUCCESS(st)) {
        throw std::runtime_error("RSA-OAEP encryption execution failed.");
    }
    return BytesToHex(cipher.data(), cbCipher);
#else
    throw std::runtime_error("RSA-OAEP requires OpenSSL or Windows CNG.");
#endif
}

std::string CryptoEngine::DecryptRsaOaep(const std::string& private_key_pem, const std::string& ciphertext_hex) {
    if (private_key_pem.empty()) throw std::runtime_error("Private key PEM is required.");
    if (!IsValidHex(ciphertext_hex)) throw std::runtime_error("Invalid ciphertext hex format.");

    std::vector<uint8_t> cipher = HexToBytes(ciphertext_hex);

#if defined(HAVE_OPENSSL)
    BIO* bio = BIO_new_mem_buf(private_key_pem.data(), static_cast<int>(private_key_pem.size()));
    EVP_PKEY* pkey = PEM_read_bio_PrivateKey(bio, nullptr, nullptr, nullptr);
    BIO_free(bio);
    if (!pkey) throw std::runtime_error("Failed to load private key PEM");

    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new(pkey, nullptr);
    if (!ctx || EVP_PKEY_decrypt_init(ctx) <= 0 ||
        EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING) <= 0 ||
        EVP_PKEY_CTX_set_rsa_oaep_md(ctx, EVP_sha256()) <= 0) {
        if (ctx) EVP_PKEY_CTX_free(ctx);
        EVP_PKEY_free(pkey);
        throw std::runtime_error("RSA OAEP decryption init failed");
    }

    size_t outlen = 0;
    if (EVP_PKEY_decrypt(ctx, nullptr, &outlen, cipher.data(), cipher.size()) <= 0) {
        EVP_PKEY_CTX_free(ctx);
        EVP_PKEY_free(pkey);
        throw std::runtime_error("RSA OAEP decryption sizing failed");
    }
    std::vector<uint8_t> out(outlen);
    if (EVP_PKEY_decrypt(ctx, out.data(), &outlen, cipher.data(), cipher.size()) <= 0) {
        EVP_PKEY_CTX_free(ctx);
        EVP_PKEY_free(pkey);
        throw std::runtime_error("RSA OAEP decryption failed: wrong private key or corrupted ciphertext.");
    }
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    return std::string(reinterpret_cast<char*>(out.data()), outlen);
#elif defined(_WIN32)
    KeyHandle hPriv;
    hPriv.h = ImportPrivateKeyPem(private_key_pem);

    BCRYPT_OAEP_PADDING_INFO oaepInfo = {};
    oaepInfo.pszAlgId = BCRYPT_SHA256_ALGORITHM;
    oaepInfo.pbLabel = nullptr;
    oaepInfo.cbLabel = 0;

    ULONG cbPlain = 0;
    NTSTATUS st = BCryptDecrypt(
        hPriv.h,
        cipher.data(), static_cast<ULONG>(cipher.size()),
        &oaepInfo,
        nullptr, 0,
        nullptr, 0,
        &cbPlain,
        BCRYPT_PAD_OAEP
    );
    if (!NT_SUCCESS(st)) {
        throw std::runtime_error("RSA-OAEP decryption failed: wrong private key or corrupted ciphertext.");
    }

    std::vector<uint8_t> plain(cbPlain);
    st = BCryptDecrypt(
        hPriv.h,
        cipher.data(), static_cast<ULONG>(cipher.size()),
        &oaepInfo,
        nullptr, 0,
        plain.data(), cbPlain,
        &cbPlain,
        BCRYPT_PAD_OAEP
    );
    if (!NT_SUCCESS(st)) {
        throw std::runtime_error("RSA-OAEP decryption verification failed.");
    }
    return std::string(reinterpret_cast<char*>(plain.data()), cbPlain);
#else
    throw std::runtime_error("RSA-OAEP requires OpenSSL or Windows CNG.");
#endif
}

std::string CryptoEngine::SignMessage(const std::string& private_key_pem, const std::string& message) {
    if (private_key_pem.empty()) throw std::runtime_error("Private key PEM is required for signing.");
    if (message.empty()) throw std::runtime_error("Message to sign cannot be empty.");

#if defined(HAVE_OPENSSL)
    BIO* bio = BIO_new_mem_buf(private_key_pem.data(), static_cast<int>(private_key_pem.size()));
    EVP_PKEY* pkey = PEM_read_bio_PrivateKey(bio, nullptr, nullptr, nullptr);
    BIO_free(bio);
    if (!pkey) throw std::runtime_error("Failed to load private key for signing");

    EVP_MD_CTX* md_ctx = EVP_MD_CTX_new();
    if (!md_ctx || EVP_DigestSignInit(md_ctx, nullptr, EVP_sha256(), nullptr, pkey) <= 0 ||
        EVP_DigestSignUpdate(md_ctx, message.data(), message.size()) <= 0) {
        if (md_ctx) EVP_MD_CTX_free(md_ctx);
        EVP_PKEY_free(pkey);
        throw std::runtime_error("DigestSign initialization failed");
    }

    size_t siglen = 0;
    EVP_DigestSignFinal(md_ctx, nullptr, &siglen);
    std::vector<uint8_t> sig(siglen);
    if (EVP_DigestSignFinal(md_ctx, sig.data(), &siglen) <= 0) {
        EVP_MD_CTX_free(md_ctx);
        EVP_PKEY_free(pkey);
        throw std::runtime_error("Signature generation failed");
    }
    EVP_MD_CTX_free(md_ctx);
    EVP_PKEY_free(pkey);
    return BytesToHex(sig.data(), siglen);
#elif defined(_WIN32)
    KeyHandle hPriv;
    hPriv.h = ImportPrivateKeyPem(private_key_pem);

    std::vector<uint8_t> digest = Sha256Raw(message);
    BCRYPT_PKCS1_PADDING_INFO pkcs1Info = {};
    pkcs1Info.pszAlgId = BCRYPT_SHA256_ALGORITHM;

    ULONG cbSig = 0;
    NTSTATUS st = BCryptSignHash(
        hPriv.h,
        &pkcs1Info,
        digest.data(), static_cast<ULONG>(digest.size()),
        nullptr, 0,
        &cbSig,
        BCRYPT_PAD_PKCS1
    );
    if (!NT_SUCCESS(st)) {
        throw std::runtime_error("Digital signature sizing failed.");
    }

    std::vector<uint8_t> sig(cbSig);
    st = BCryptSignHash(
        hPriv.h,
        &pkcs1Info,
        digest.data(), static_cast<ULONG>(digest.size()),
        sig.data(), cbSig,
        &cbSig,
        BCRYPT_PAD_PKCS1
    );
    if (!NT_SUCCESS(st)) {
        throw std::runtime_error("Digital signature generation failed.");
    }
    return BytesToHex(sig.data(), cbSig);
#else
    throw std::runtime_error("Digital signatures require OpenSSL or Windows CNG.");
#endif
}

bool CryptoEngine::VerifySignature(const std::string& public_key_pem, const std::string& message, const std::string& signature_hex) {
    if (public_key_pem.empty() || message.empty() || !IsValidHex(signature_hex)) {
        return false;
    }

#if defined(HAVE_OPENSSL)
    BIO* bio = BIO_new_mem_buf(public_key_pem.data(), static_cast<int>(public_key_pem.size()));
    EVP_PKEY* pkey = PEM_read_bio_PUBKEY(bio, nullptr, nullptr, nullptr);
    BIO_free(bio);
    if (!pkey) return false;

    EVP_MD_CTX* md_ctx = EVP_MD_CTX_new();
    if (!md_ctx || EVP_DigestVerifyInit(md_ctx, nullptr, EVP_sha256(), nullptr, pkey) <= 0 ||
        EVP_DigestVerifyUpdate(md_ctx, message.data(), message.size()) <= 0) {
        if (md_ctx) EVP_MD_CTX_free(md_ctx);
        EVP_PKEY_free(pkey);
        return false;
    }

    std::vector<uint8_t> sig = HexToBytes(signature_hex);
    int res = EVP_DigestVerifyFinal(md_ctx, sig.data(), sig.size());
    EVP_MD_CTX_free(md_ctx);
    EVP_PKEY_free(pkey);
    return res == 1;
#elif defined(_WIN32)
    try {
        KeyHandle hPub;
        hPub.h = ImportPublicKeyPem(public_key_pem);

        std::vector<uint8_t> digest = Sha256Raw(message);
        std::vector<uint8_t> sig = HexToBytes(signature_hex);

        BCRYPT_PKCS1_PADDING_INFO pkcs1Info = {};
        pkcs1Info.pszAlgId = BCRYPT_SHA256_ALGORITHM;

        NTSTATUS st = BCryptVerifySignature(
            hPub.h,
            &pkcs1Info,
            digest.data(), static_cast<ULONG>(digest.size()),
            sig.data(), static_cast<ULONG>(sig.size()),
            BCRYPT_PAD_PKCS1
        );
        return NT_SUCCESS(st);
    } catch (...) {
        return false;
    }
#else
    return false;
#endif
}

// ============================================================================
// EDUCATIONAL CLASSICAL CRYPTOGRAPHY ALGORITHMS
// ============================================================================

std::string CryptoEngine::CaesarEncrypt(const std::string& plaintext, int shift) {
    if (plaintext.empty()) {
        throw std::runtime_error("Input text cannot be empty.");
    }
    int norm_shift = ((shift % 26) + 26) % 26;
    std::string out = plaintext;
    for (size_t i = 0; i < out.size(); ++i) {
        unsigned char c = static_cast<unsigned char>(out[i]);
        if (c >= 'A' && c <= 'Z') {
            out[i] = static_cast<char>('A' + ((c - 'A' + norm_shift) % 26));
        } else if (c >= 'a' && c <= 'z') {
            out[i] = static_cast<char>('a' + ((c - 'a' + norm_shift) % 26));
        }
    }
    return out;
}

std::string CryptoEngine::CaesarDecrypt(const std::string& ciphertext, int shift) {
    if (ciphertext.empty()) {
        throw std::runtime_error("Input text cannot be empty.");
    }
    return CaesarEncrypt(ciphertext, -shift);
}

bool CryptoEngine::ValidateSubstitutionKey(const std::string& key_alphabet, std::string& normalized_upper, std::string& error_out) {
    std::string cleaned;
    cleaned.reserve(key_alphabet.size());
    for (unsigned char c : key_alphabet) {
        if (std::isspace(c)) continue;
        if (!std::isalpha(c)) {
            error_out = "Substitution key must contain only English letters (A-Z).";
            return false;
        }
        cleaned.push_back(static_cast<char>(std::toupper(c)));
    }
    if (cleaned.size() != 26) {
        error_out = "Substitution alphabet must contain exactly 26 English letters (got " + std::to_string(cleaned.size()) + ").";
        return false;
    }
    bool seen[26] = {false};
    for (char c : cleaned) {
        int idx = c - 'A';
        if (seen[idx]) {
            error_out = std::string("Substitution alphabet contains duplicate letter '") + c + "'.";
            return false;
        }
        seen[idx] = true;
    }
    normalized_upper = cleaned;
    return true;
}

std::string CryptoEngine::SubstitutionEncrypt(const std::string& plaintext, const std::string& key_alphabet) {
    if (plaintext.empty()) {
        throw std::runtime_error("Input text cannot be empty.");
    }
    std::string key_upper, err;
    if (!ValidateSubstitutionKey(key_alphabet, key_upper, err)) {
        throw std::runtime_error(err);
    }
    std::string out = plaintext;
    for (size_t i = 0; i < out.size(); ++i) {
        unsigned char c = static_cast<unsigned char>(out[i]);
        if (c >= 'A' && c <= 'Z') {
            out[i] = key_upper[c - 'A'];
        } else if (c >= 'a' && c <= 'z') {
            out[i] = static_cast<char>(std::tolower(static_cast<unsigned char>(key_upper[c - 'a'])));
        }
    }
    return out;
}

std::string CryptoEngine::SubstitutionDecrypt(const std::string& ciphertext, const std::string& key_alphabet) {
    if (ciphertext.empty()) {
        throw std::runtime_error("Input text cannot be empty.");
    }
    std::string key_upper, err;
    if (!ValidateSubstitutionKey(key_alphabet, key_upper, err)) {
        throw std::runtime_error(err);
    }
    char inverse[26];
    for (int i = 0; i < 26; ++i) {
        inverse[key_upper[i] - 'A'] = static_cast<char>('A' + i);
    }
    std::string out = ciphertext;
    for (size_t i = 0; i < out.size(); ++i) {
        unsigned char c = static_cast<unsigned char>(out[i]);
        if (c >= 'A' && c <= 'Z') {
            out[i] = inverse[c - 'A'];
        } else if (c >= 'a' && c <= 'z') {
            out[i] = static_cast<char>(std::tolower(static_cast<unsigned char>(inverse[c - 'a'])));
        }
    }
    return out;
}

std::string CryptoEngine::RailFenceEncrypt(const std::string& plaintext, int rails) {
    if (plaintext.empty()) {
        throw std::runtime_error("Input text cannot be empty.");
    }
    if (rails < 2) {
        throw std::runtime_error("Number of rails must be at least 2.");
    }
    if (rails > 100) {
        throw std::runtime_error("Number of rails cannot exceed 100.");
    }

    std::vector<std::string> fence(static_cast<size_t>(rails));
    int current_rail = 0;
    int direction = 1;

    for (char c : plaintext) {
        fence[static_cast<size_t>(current_rail)].push_back(c);
        if (current_rail == 0) direction = 1;
        else if (current_rail == rails - 1) direction = -1;
        current_rail += direction;
    }

    std::string result;
    result.reserve(plaintext.size());
    for (const auto& row : fence) {
        result += row;
    }
    return result;
}

std::string CryptoEngine::RailFenceDecrypt(const std::string& ciphertext, int rails) {
    if (ciphertext.empty()) {
        throw std::runtime_error("Input text cannot be empty.");
    }
    if (rails < 2) {
        throw std::runtime_error("Number of rails must be at least 2.");
    }
    if (rails > 100) {
        throw std::runtime_error("Number of rails cannot exceed 100.");
    }

    size_t n = ciphertext.size();
    std::vector<int> rail_pattern(n, 0);
    std::vector<size_t> rail_counts(static_cast<size_t>(rails), 0);

    int current_rail = 0;
    int direction = 1;
    for (size_t i = 0; i < n; ++i) {
        rail_pattern[i] = current_rail;
        rail_counts[static_cast<size_t>(current_rail)]++;
        if (current_rail == 0) direction = 1;
        else if (current_rail == rails - 1) direction = -1;
        current_rail += direction;
    }

    std::vector<std::string> fence(static_cast<size_t>(rails));
    size_t offset = 0;
    for (int r = 0; r < rails; ++r) {
        size_t count = rail_counts[static_cast<size_t>(r)];
        fence[static_cast<size_t>(r)] = ciphertext.substr(offset, count);
        offset += count;
    }

    std::vector<size_t> rail_pos(static_cast<size_t>(rails), 0);
    std::string plaintext;
    plaintext.reserve(n);
    for (size_t i = 0; i < n; ++i) {
        int r = rail_pattern[i];
        plaintext.push_back(fence[static_cast<size_t>(r)][rail_pos[static_cast<size_t>(r)]++]);
    }
    return plaintext;
}

std::vector<std::string> CryptoEngine::BuildRailFenceVisual(const std::string& text, int rails) {
    if (text.empty() || rails < 2 || rails > 100) {
        return {};
    }
    size_t max_cols = std::min<size_t>(text.size(), 64);
    std::vector<std::string> rows(static_cast<size_t>(rails), std::string(max_cols, ' '));
    int current_rail = 0;
    int direction = 1;
    for (size_t i = 0; i < max_cols; ++i) {
        char ch = text[i];
        rows[static_cast<size_t>(current_rail)][i] = (ch == ' ') ? '_' : ch;
        if (current_rail == 0) direction = 1;
        else if (current_rail == rails - 1) direction = -1;
        current_rail += direction;
    }
    return rows;
}

// ============================================================================
// 3. PLAYFAIR CIPHER (5x5 Matrix with I/J merged)
// ============================================================================

namespace {

struct PlayfairKeyGrid {
    char grid[5][5]{};
    int row_of[26]{};
    int col_of[26]{};
    std::string normalized_keyword;
    std::vector<std::vector<std::string>> display_matrix;
};

PlayfairKeyGrid BuildPlayfairGrid(const std::string& keyword) {
    PlayfairKeyGrid pg;
    std::string clean_kw;
    for (unsigned char c : keyword) {
        if (std::isspace(c)) continue;
        if (!std::isalpha(c)) {
            throw std::runtime_error("Playfair keyword must contain only English letters (A-Z).");
        }
        char up = static_cast<char>(std::toupper(c));
        if (up == 'J') up = 'I';
        clean_kw.push_back(up);
    }
    if (clean_kw.empty()) {
        throw std::runtime_error("Playfair keyword cannot be empty and must contain English letters (A-Z).");
    }

    bool used[26] = {false};
    used['J' - 'A'] = true; // Merge J into I
    std::string ordered;
    ordered.reserve(25);

    for (char c : clean_kw) {
        if (!used[c - 'A']) {
            used[c - 'A'] = true;
            ordered.push_back(c);
        }
    }
    pg.normalized_keyword = ordered;

    for (char c = 'A'; c <= 'Z'; ++c) {
        if (!used[c - 'A']) {
            used[c - 'A'] = true;
            ordered.push_back(c);
        }
    }

    pg.display_matrix.assign(5, std::vector<std::string>(5));
    for (int idx = 0; idx < 25; ++idx) {
        int r = idx / 5;
        int c = idx % 5;
        char ch = ordered[static_cast<size_t>(idx)];
        pg.grid[r][c] = ch;
        pg.row_of[ch - 'A'] = r;
        pg.col_of[ch - 'A'] = c;
        pg.display_matrix[r][c] = (ch == 'I') ? "I/J" : std::string(1, ch);
    }
    pg.row_of['J' - 'A'] = pg.row_of['I' - 'A'];
    pg.col_of['J' - 'A'] = pg.col_of['I' - 'A'];

    return pg;
}

} // namespace

PlayfairResult CryptoEngine::PlayfairEncrypt(const std::string& plaintext, const std::string& keyword) {
    if (plaintext.empty()) {
        throw std::runtime_error("Input text cannot be empty.");
    }
    PlayfairKeyGrid pg = BuildPlayfairGrid(keyword);

    std::string letters;
    for (unsigned char c : plaintext) {
        if (std::isalpha(c)) {
            char up = static_cast<char>(std::toupper(c));
            if (up == 'J') up = 'I';
            letters.push_back(up);
        }
    }
    if (letters.empty()) {
        throw std::runtime_error("Playfair plaintext must contain at least one English letter (A-Z).");
    }

    // Prepare digraph pairs and insert filler between repeated letters
    std::vector<std::string> pairs;
    size_t i = 0;
    while (i < letters.size()) {
        char a = letters[i];
        char b = '\0';
        if (i + 1 >= letters.size()) {
            b = (a == 'X') ? 'Z' : 'X';
            i += 1;
        } else if (letters[i + 1] == a) {
            b = (a == 'X') ? 'Q' : 'X';
            i += 1;
        } else {
            b = letters[i + 1];
            i += 2;
        }
        pairs.push_back(std::string{a, b});
    }

    std::string cipher;
    cipher.reserve(pairs.size() * 2);
    for (const auto& p : pairs) {
        char a = p[0], b = p[1];
        int r1 = pg.row_of[a - 'A'], c1 = pg.col_of[a - 'A'];
        int r2 = pg.row_of[b - 'A'], c2 = pg.col_of[b - 'A'];
        if (r1 == r2) {
            cipher.push_back(pg.grid[r1][(c1 + 1) % 5]);
            cipher.push_back(pg.grid[r2][(c2 + 1) % 5]);
        } else if (c1 == c2) {
            cipher.push_back(pg.grid[(r1 + 1) % 5][c1]);
            cipher.push_back(pg.grid[(r2 + 1) % 5][c2]);
        } else {
            cipher.push_back(pg.grid[r1][c2]);
            cipher.push_back(pg.grid[r2][c1]);
        }
    }

    PlayfairResult res;
    res.matrix = std::move(pg.display_matrix);
    res.prepared_pairs = std::move(pairs);
    res.normalized_keyword = std::move(pg.normalized_keyword);
    res.result = std::move(cipher);
    return res;
}

PlayfairResult CryptoEngine::PlayfairDecrypt(const std::string& ciphertext, const std::string& keyword) {
    if (ciphertext.empty()) {
        throw std::runtime_error("Ciphertext cannot be empty.");
    }
    PlayfairKeyGrid pg = BuildPlayfairGrid(keyword);

    std::string letters;
    for (unsigned char c : ciphertext) {
        if (std::isspace(c)) continue;
        if (!std::isalpha(c)) {
            throw std::runtime_error("Playfair ciphertext must contain only English letters (A-Z).");
        }
        char up = static_cast<char>(std::toupper(c));
        if (up == 'J') up = 'I';
        letters.push_back(up);
    }
    if (letters.empty() || (letters.size() % 2 != 0)) {
        throw std::runtime_error("Playfair ciphertext must contain an even number of English letters.");
    }

    std::vector<std::string> cipher_pairs;
    std::string plain;
    plain.reserve(letters.size());

    for (size_t i = 0; i < letters.size(); i += 2) {
        char a = letters[i], b = letters[i + 1];
        cipher_pairs.push_back(std::string{a, b});
        int r1 = pg.row_of[a - 'A'], c1 = pg.col_of[a - 'A'];
        int r2 = pg.row_of[b - 'A'], c2 = pg.col_of[b - 'A'];
        if (r1 == r2) {
            plain.push_back(pg.grid[r1][(c1 + 4) % 5]);
            plain.push_back(pg.grid[r2][(c2 + 4) % 5]);
        } else if (c1 == c2) {
            plain.push_back(pg.grid[(r1 + 4) % 5][c1]);
            plain.push_back(pg.grid[(r2 + 4) % 5][c2]);
        } else {
            plain.push_back(pg.grid[r1][c2]);
            plain.push_back(pg.grid[r2][c1]);
        }
    }

    PlayfairResult res;
    res.matrix = std::move(pg.display_matrix);
    res.prepared_pairs = std::move(cipher_pairs);
    res.normalized_keyword = std::move(pg.normalized_keyword);
    res.result = std::move(plain);
    return res;
}

// ============================================================================
// 5. VIGENERE CIPHER
// ============================================================================

bool CryptoEngine::ValidateVigenereKey(const std::string& keyword, std::string& normalized_upper, std::string& error_out) {
    std::string cleaned;
    for (unsigned char c : keyword) {
        if (std::isspace(c)) continue;
        if (!std::isalpha(c)) {
            error_out = "Vigenere keyword must contain only English letters (A-Z).";
            return false;
        }
        cleaned.push_back(static_cast<char>(std::toupper(c)));
    }
    if (cleaned.empty()) {
        error_out = "Vigenere keyword cannot be empty.";
        return false;
    }
    normalized_upper = cleaned;
    return true;
}

std::string CryptoEngine::VigenereEncrypt(const std::string& plaintext, const std::string& keyword) {
    if (plaintext.empty()) {
        throw std::runtime_error("Input text cannot be empty.");
    }
    std::string key_upper, err;
    if (!ValidateVigenereKey(keyword, key_upper, err)) {
        throw std::runtime_error(err);
    }

    std::string out = plaintext;
    size_t k_idx = 0;
    for (size_t i = 0; i < out.size(); ++i) {
        unsigned char c = static_cast<unsigned char>(out[i]);
        if (c >= 'A' && c <= 'Z') {
            int shift = key_upper[k_idx % key_upper.size()] - 'A';
            out[i] = static_cast<char>('A' + ((c - 'A' + shift) % 26));
            k_idx++;
        } else if (c >= 'a' && c <= 'z') {
            int shift = key_upper[k_idx % key_upper.size()] - 'A';
            out[i] = static_cast<char>('a' + ((c - 'a' + shift) % 26));
            k_idx++;
        }
    }
    return out;
}

std::string CryptoEngine::VigenereDecrypt(const std::string& ciphertext, const std::string& keyword) {
    if (ciphertext.empty()) {
        throw std::runtime_error("Input text cannot be empty.");
    }
    std::string key_upper, err;
    if (!ValidateVigenereKey(keyword, key_upper, err)) {
        throw std::runtime_error(err);
    }

    std::string out = ciphertext;
    size_t k_idx = 0;
    for (size_t i = 0; i < out.size(); ++i) {
        unsigned char c = static_cast<unsigned char>(out[i]);
        if (c >= 'A' && c <= 'Z') {
            int shift = key_upper[k_idx % key_upper.size()] - 'A';
            out[i] = static_cast<char>('A' + ((c - 'A' - shift + 26) % 26));
            k_idx++;
        } else if (c >= 'a' && c <= 'z') {
            int shift = key_upper[k_idx % key_upper.size()] - 'A';
            out[i] = static_cast<char>('a' + ((c - 'a' - shift + 26) % 26));
            k_idx++;
        }
    }
    return out;
}

} // namespace CyberShield
