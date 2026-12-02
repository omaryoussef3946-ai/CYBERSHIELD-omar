#ifndef CYBERSHIELD_CRYPTO_H
#define CYBERSHIELD_CRYPTO_H

#include <cstdint>
#include <string>
#include <vector>

namespace CyberShield {

struct AesGcmResult {
    std::string ciphertext_hex;
    std::string nonce_hex;
    std::string tag_hex;
    bool success{false};
    std::string error_message;
};

struct RsaKeyPair {
    std::string public_key_pem;
    std::string private_key_pem;
    bool success{false};
    std::string error_message;
};

struct PlayfairResult {
    std::vector<std::vector<std::string>> matrix;
    std::vector<std::string> prepared_pairs;
    std::string normalized_keyword;
    std::string result;
};

class CryptoEngine {
public:
    static std::string Sha256(const std::string& input);
    static std::string GenerateRandomHex(size_t byte_count);

    // Key Derivation and Password Hashing (used by Auth & Vault)
    static std::string HashPassword(const std::string& password, const std::string& salt_hex = "");
    static bool VerifyPassword(const std::string& password, const std::string& stored_hash);
    static std::vector<uint8_t> DeriveKeyPbkdf2(const std::string& password, const std::string& salt_hex, int iterations = 100000, size_t key_len = 32);

    // AES-256-GCM Authenticated Encryption (used by Vault)
    static AesGcmResult EncryptAesGcm(const std::string& plaintext, const std::vector<uint8_t>& key);
    static std::string DecryptAesGcm(const std::string& ciphertext_hex, const std::vector<uint8_t>& key, const std::string& nonce_hex, const std::string& tag_hex);

    // RSA-2048 & Signatures (core crypto primitives)
    static RsaKeyPair GenerateRsaKeyPair(int bits = 2048);
    static std::string EncryptRsaOaep(const std::string& public_key_pem, const std::string& plaintext);
    static std::string DecryptRsaOaep(const std::string& private_key_pem, const std::string& ciphertext_hex);
    static std::string SignMessage(const std::string& private_key_pem, const std::string& message);
    static bool VerifySignature(const std::string& public_key_pem, const std::string& message, const std::string& signature_hex);

    // Educational Classical Cryptography Lab Algorithms (6-Section Replacement)
    // 1. Caesar Cipher
    static std::string CaesarEncrypt(const std::string& plaintext, int shift);
    static std::string CaesarDecrypt(const std::string& ciphertext, int shift);

    // 2. Monoalphabetic (Simple Substitution) Cipher
    static bool ValidateSubstitutionKey(const std::string& key_alphabet, std::string& normalized_upper, std::string& error_out);
    static std::string SubstitutionEncrypt(const std::string& plaintext, const std::string& key_alphabet);
    static std::string SubstitutionDecrypt(const std::string& ciphertext, const std::string& key_alphabet);

    // 3. Playfair Cipher
    static PlayfairResult PlayfairEncrypt(const std::string& plaintext, const std::string& keyword);
    static PlayfairResult PlayfairDecrypt(const std::string& ciphertext, const std::string& keyword);

    // 4. Zigzag (Rail Fence) Cipher
    static std::string RailFenceEncrypt(const std::string& plaintext, int rails);
    static std::string RailFenceDecrypt(const std::string& ciphertext, int rails);
    static std::vector<std::string> BuildRailFenceVisual(const std::string& text, int rails);

    // 5. Vigenere Cipher
    static bool ValidateVigenereKey(const std::string& keyword, std::string& normalized_upper, std::string& error_out);
    static std::string VigenereEncrypt(const std::string& plaintext, const std::string& keyword);
    static std::string VigenereDecrypt(const std::string& ciphertext, const std::string& keyword);

    // Utilities
    static std::string BytesToHex(const uint8_t* data, size_t len);
    static std::vector<uint8_t> HexToBytes(const std::string& hex);
    static bool IsValidHex(const std::string& hex);
};

} // namespace CyberShield

#endif // CYBERSHIELD_CRYPTO_H
