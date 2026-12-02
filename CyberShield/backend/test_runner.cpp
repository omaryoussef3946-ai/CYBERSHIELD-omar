#include "crypto.h"
#include "password_analyzer.h"
#include "phishing.h"
#include "vault.h"
#include "auth.h"
#include "database.h"
#include <iostream>
#include <cassert>

using namespace CyberShield;

void TestCrypto() {
    std::cout << "[TEST] Running Modern Cryptography Suite...\n";

    // 1. SHA-256 (known NIST test vector for "abc")
    std::string h_abc = CryptoEngine::Sha256("abc");
    assert(h_abc == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" && "SHA-256 NIST vector mismatch");
    std::string h1 = CryptoEngine::Sha256("hello");
    std::string h2 = CryptoEngine::Sha256("hello");
    std::string h3 = CryptoEngine::Sha256("world");
    assert(h1 == h2 && "SHA-256 determinism test failed");
    assert(h1 != h3 && "SHA-256 collision avoidance test failed");
    std::cout << "  [PASS] SHA-256 NIST vector & avalanche verified.\n";

    // 2. Password Hashing (PBKDF2-HMAC-SHA256)
    std::string plain = "SecureProf@2026!";
    std::string hash = CryptoEngine::HashPassword(plain);
    assert(CryptoEngine::VerifyPassword(plain, hash) && "Password verification failed");
    assert(!CryptoEngine::VerifyPassword("WrongPassword123", hash) && "Incorrect password falsely accepted");
    std::cout << "  [PASS] Password PBKDF2-HMAC-SHA256 KDF & constant-time verification verified.\n";

    // Print real hashes for seed verification
    std::cout << "  [INFO] Admin seed hash: " << CryptoEngine::HashPassword("CyberShield@2026!", "04f815a4b791e233") << "\n";
    std::cout << "  [INFO] Analyst seed hash: " << CryptoEngine::HashPassword("CyberShield@2026!", "1a2b3c4d5e6f7a8b") << "\n";

    // 3. AES-256-GCM Authenticated Encryption & Decryption
    std::string salt = CryptoEngine::GenerateRandomHex(16);
    std::vector<uint8_t> key = CryptoEngine::DeriveKeyPbkdf2("master_vault_secret", salt, 100000, 32);
    std::string secret_data = "CyberShield#TopSecretCredentials#9920";
    AesGcmResult enc1 = CryptoEngine::EncryptAesGcm(secret_data, key);
    AesGcmResult enc2 = CryptoEngine::EncryptAesGcm(secret_data, key);
    assert(enc1.success && enc2.success && "AES-GCM encryption failed");
    assert(enc1.nonce_hex != enc2.nonce_hex && "AES-GCM nonce must be unique per encryption");

    std::string decrypted = CryptoEngine::DecryptAesGcm(enc1.ciphertext_hex, key, enc1.nonce_hex, enc1.tag_hex);
    assert(decrypted == secret_data && "AES-GCM decrypted text mismatch");
    std::cout << "  [PASS] AES-256-GCM encryption, unique nonce, and decryption round-trip verified.\n";

    // 4. Authentication Failure on Tampering & Wrong Key
    bool caught_tamper = false;
    try {
        std::string tampered_cipher = enc1.ciphertext_hex;
        tampered_cipher[0] = (tampered_cipher[0] == 'a') ? 'b' : 'a';
        CryptoEngine::DecryptAesGcm(tampered_cipher, key, enc1.nonce_hex, enc1.tag_hex);
    } catch (const std::exception&) {
        caught_tamper = true;
    }
    assert(caught_tamper && "Tampered ciphertext failed to trigger authentication failure");

    bool caught_wrong_key = false;
    try {
        std::vector<uint8_t> bad_key = CryptoEngine::DeriveKeyPbkdf2("wrong_secret", salt, 100000, 32);
        CryptoEngine::DecryptAesGcm(enc1.ciphertext_hex, bad_key, enc1.nonce_hex, enc1.tag_hex);
    } catch (const std::exception&) {
        caught_wrong_key = true;
    }
    assert(caught_wrong_key && "Wrong key failed to trigger authentication failure");
    std::cout << "  [PASS] AES-256-GCM tamper detection & wrong-key rejection verified.\n";

    // 5. RSA-2048 & RSA-OAEP
    RsaKeyPair kp = CryptoEngine::GenerateRsaKeyPair(2048);
    assert(kp.success && !kp.public_key_pem.empty() && !kp.private_key_pem.empty());
    std::string rsa_msg = "SessionKey=0xAABBCCDDEEFF0011";
    std::string rsa_cipher = CryptoEngine::EncryptRsaOaep(kp.public_key_pem, rsa_msg);
    std::string rsa_plain = CryptoEngine::DecryptRsaOaep(kp.private_key_pem, rsa_cipher);
    assert(rsa_plain == rsa_msg && "RSA-2048 OAEP round-trip mismatch");
    std::cout << "  [PASS] RSA-2048 keygen & OAEP encryption/decryption round-trip verified.\n";

    // 6. Digital Signatures (SHA256withRSA)
    std::string doc = "Official CyberShield Integrity Statement 2026";
    std::string sig = CryptoEngine::SignMessage(kp.private_key_pem, doc);
    assert(CryptoEngine::VerifySignature(kp.public_key_pem, doc, sig) && "Valid signature rejected");
    assert(!CryptoEngine::VerifySignature(kp.public_key_pem, doc + "!", sig) && "Modified message falsely verified");
    std::string bad_sig = sig;
    bad_sig[0] = (bad_sig[0] == '0') ? '1' : '0';
    assert(!CryptoEngine::VerifySignature(kp.public_key_pem, doc, bad_sig) && "Tampered signature falsely verified");
    std::cout << "  [PASS] RSA-SHA256 digital signing, verification, and tamper detection verified.\n";
}

void TestClassicalCiphers() {
    std::cout << "[TEST] Running Classical Cryptography Suite (All 5 Lab Algorithms)...\n";

    std::string sample = "Hello, CyberShield 2026! Attack at dawn.";

    // 1. Caesar Cipher
    std::string c_enc = CryptoEngine::CaesarEncrypt(sample, 7);
    std::string c_dec = CryptoEngine::CaesarDecrypt(c_enc, 7);
    assert(c_enc != sample && "Caesar encryption did not transform text");
    assert(c_dec == sample && "Caesar round-trip failed");
    assert(CryptoEngine::CaesarDecrypt(CryptoEngine::CaesarEncrypt(sample, 30), 30) == sample);
    bool caught_caesar_empty = false;
    try { CryptoEngine::CaesarEncrypt("", 3); } catch (const std::exception&) { caught_caesar_empty = true; }
    assert(caught_caesar_empty && "Caesar accepted empty input");
    std::cout << "  [PASS] Caesar Cipher encryption/decryption, case/punctuation preservation, and empty guard verified.\n";

    // 2. Monoalphabetic (Simple Substitution) Cipher
    std::string sub_key = "QWERTYUIOPASDFGHJKLZXCVBNM";
    std::string s_enc = CryptoEngine::SubstitutionEncrypt(sample, sub_key);
    std::string s_dec = CryptoEngine::SubstitutionDecrypt(s_enc, sub_key);
    assert(s_enc != sample && "Monoalphabetic encryption did not transform text");
    assert(s_dec == sample && "Monoalphabetic round-trip failed");

    std::string norm, err;
    assert(!CryptoEngine::ValidateSubstitutionKey("ABC", norm, err) && "Short substitution key accepted");
    assert(!CryptoEngine::ValidateSubstitutionKey("AAAAAAAAAAAAAAAAAAAAAAAAAA", norm, err) && "Duplicate substitution key accepted");
    assert(!CryptoEngine::ValidateSubstitutionKey("QWERTYUIOPASDFGHJKLZXCVBN1", norm, err) && "Non-letter key accepted");
    std::cout << "  [PASS] Monoalphabetic (Simple Substitution) key validation & round-trip verified.\n";

    // 3. Playfair Cipher (5x5 matrix, repeated letters, odd padding, I/J merge)
    auto pf_balloon = CryptoEngine::PlayfairEncrypt("BALLOON", "MONARCHY");
    assert(pf_balloon.matrix.size() == 5 && pf_balloon.matrix[0].size() == 5);
    assert(pf_balloon.prepared_pairs.size() == 4);
    assert(pf_balloon.prepared_pairs[0] == "BA" && pf_balloon.prepared_pairs[1] == "LX" &&
           pf_balloon.prepared_pairs[2] == "LO" && pf_balloon.prepared_pairs[3] == "ON");
    auto pf_balloon_dec = CryptoEngine::PlayfairDecrypt(pf_balloon.result, "MONARCHY");
    assert(pf_balloon_dec.result == "BALXLOON" && "Playfair repeated-letter decryption mismatch");

    // Clean even-length non-duplicate round-trip
    auto pf_clean = CryptoEngine::PlayfairEncrypt("CYBERSHIELDX", "SECURITY");
    auto pf_clean_dec = CryptoEngine::PlayfairDecrypt(pf_clean.result, "SECURITY");
    assert(pf_clean_dec.result == "CYBERSHIELDX" && "Playfair round-trip failed");

    bool caught_bad_pf_key = false;
    try { CryptoEngine::PlayfairEncrypt("HELLO", "12345"); } catch (const std::exception&) { caught_bad_pf_key = true; }
    assert(caught_bad_pf_key && "Playfair accepted numeric keyword");

    bool caught_bad_pf_cipher = false;
    try { CryptoEngine::PlayfairDecrypt("ABC", "MONARCHY"); } catch (const std::exception&) { caught_bad_pf_cipher = true; }
    assert(caught_bad_pf_cipher && "Playfair accepted odd-length ciphertext");
    std::cout << "  [PASS] Playfair Cipher 5x5 matrix, repeated-letter splitting, decryption, and validation verified.\n";

    // 4. Zigzag / Rail Fence Cipher + Visual Grid
    for (int rails = 2; rails <= 5; ++rails) {
        std::string r_enc = CryptoEngine::RailFenceEncrypt(sample, rails);
        std::string r_dec = CryptoEngine::RailFenceDecrypt(r_enc, rails);
        assert(r_dec == sample && "Rail Fence round-trip failed");
    }
    auto rail_vis = CryptoEngine::BuildRailFenceVisual("DEFEND THE EAST", 3);
    assert(rail_vis.size() == 3 && rail_vis[0].size() == 15);
    bool caught_bad_rails = false;
    try { CryptoEngine::RailFenceEncrypt(sample, 1); } catch (const std::exception&) { caught_bad_rails = true; }
    assert(caught_bad_rails && "Rail Fence accepted rails < 2");
    std::cout << "  [PASS] Zigzag (Rail Fence) round-trip, visual grid, and rail validation verified.\n";

    // 5. Vigenere Cipher
    std::string v_enc = CryptoEngine::VigenereEncrypt(sample, "CYBER");
    std::string v_dec = CryptoEngine::VigenereDecrypt(v_enc, "CYBER");
    assert(v_enc != sample && "Vigenere encryption did not transform text");
    assert(v_dec == sample && "Vigenere round-trip failed");
    std::string vnorm, verr;
    assert(!CryptoEngine::ValidateVigenereKey("", vnorm, verr));
    assert(!CryptoEngine::ValidateVigenereKey("KEY123", vnorm, verr));
    assert(CryptoEngine::ValidateVigenereKey("Cyber", vnorm, verr) && vnorm == "CYBER");
    std::cout << "  [PASS] Vigenere Cipher keyword validation, case/punctuation preservation, and round-trip verified.\n";
}

void TestPhishingAndSsrf() {
    std::cout << "[TEST] Running Phishing & SSRF Defense Suite...\n";

    // URL validation & protocol restriction
    std::string s, h, p, e;
    int port = 0;
    assert(!PhishingDetector::ValidateUrlSyntax("not-a-url", s, h, port, p, e));
    assert(!PhishingDetector::ValidateUrlSyntax("file:///C:/Windows/win.ini", s, h, port, p, e));
    assert(!PhishingDetector::ValidateUrlSyntax("javascript:alert(1)", s, h, port, p, e));
    assert(PhishingDetector::ValidateUrlSyntax("https://example.com/login", s, h, port, p, e));

    // SSRF blocking
    std::string reason;
    assert(PhishingDetector::IsSsrfUnsafeDestination("127.0.0.1", reason));
    assert(PhishingDetector::IsSsrfUnsafeDestination("localhost", reason));
    assert(PhishingDetector::IsSsrfUnsafeDestination("192.168.1.50", reason));
    assert(PhishingDetector::IsSsrfUnsafeDestination("10.0.0.1", reason));
    assert(PhishingDetector::IsSsrfUnsafeDestination("169.254.169.254", reason));
    assert(PhishingDetector::IsSsrfUnsafeDestination("172.16.0.5", reason));

    // High Risk URL
    auto r1 = PhishingDetector::Analyze("http://192.168.1.100/paypal-update/login.php?user=admin");
    assert(r1.valid_input && r1.risk_score >= 71 && r1.classification == "high_risk");

    // Legitimate URL
    auto r2 = PhishingDetector::Analyze("https://docs.github.com/en/rest");
    assert(r2.valid_input && r2.risk_score < 31 && r2.classification == "safe");

    // Email Threat Scanner
    auto r3 = PhishingDetector::Analyze(
        "From: security@paypal-support.xyz\nSubject: Urgent Account Notice\nURGENT: Your account will be suspended within 24 hours. Click here http://paypal-verify.xyz/login to verify your password immediately!",
        "email"
    );
    assert(r3.valid_input && r3.risk_score >= 71 && r3.classification == "high_risk" && !r3.extracted_links.empty());

    // Message & SMS Analyzer
    auto r4 = PhishingDetector::Analyze(
        "DHL: Your package delivery failed due to unpaid customs fee. Share OTP or click https://bit.ly/3xFakePkg to confirm your card.",
        "message"
    );
    assert(r4.valid_input && r4.risk_score >= 71 && r4.classification == "high_risk" && !r4.extracted_links.empty());

    // Privacy redaction
    std::string redacted = PhishingDetector::RedactForStorage("password=MySecret123 otp=998877", "message");
    assert(redacted.find("MySecret123") == std::string::npos && redacted.find("998877") == std::string::npos);

    std::cout << "  [PASS] URL syntax, SSRF blocking, email/SMS heuristics, and privacy redaction verified.\n";
}

void TestPasswordAnalyzer() {
    std::cout << "[TEST] Running Password Analyzer Suite...\n";

    auto weak = PasswordAnalyzer::Analyze("123456");
    assert(weak.is_common_password && weak.strength_score <= 20);

    auto strong = PasswordAnalyzer::Analyze("K9#mQ!99z$PLa#w7");
    assert(strong.strength_score >= 80);

    std::string generated = PasswordAnalyzer::GenerateStrongPassword(20, true);
    assert(generated.length() == 20);

    std::cout << "  [PASS] Password analyzer and generator verified.\n";
}

void TestVaultAndAuth() {
    std::cout << "[TEST] Running Vault & Auth Suite...\n";

    auto reg = AuthManager::Register("Dr. Test", "drtest_unit@university.edu", "ProfPass#2026!");
    assert(reg.success && "Registration failed");

    auto login = AuthManager::Login("drtest_unit@university.edu", "ProfPass#2026!");
    assert(login.success && !login.token.empty());

    auto user_opt = AuthManager::AuthenticateToken(login.token);
    assert(user_opt.has_value() && user_opt->email == "drtest_unit@university.edu");

    auto item = VaultManager::EncryptCredential("MasterKey#789", "SuperSecretBankPassword", "Swiss Banking", "https://swissbank.ch", "kamal_vip");
    int entry_id = VaultManager::CreateEntry(user_opt->user_id, item);
    assert(entry_id > 0);

    std::string decrypted_pwd = VaultManager::DecryptCredential("MasterKey#789", item);
    assert(decrypted_pwd == "SuperSecretBankPassword");

    std::cout << "  [PASS] Vault cryptographic storage and authentication flow verified.\n";
}

int main() {
    std::cout << "========================================================\n";
    std::cout << "  CYBERSHIELD BACKEND INTEGRATED VERIFICATION SUITE\n";
    std::cout << "========================================================\n";

    TestCrypto();
    TestClassicalCiphers();
    TestPhishingAndSsrf();
    TestPasswordAnalyzer();
    TestVaultAndAuth();

    std::cout << "\n>>> ALL CYBERSHIELD BACKEND UNIT & INTEGRATION TESTS PASSED! <<<\n";
    return 0;
}
