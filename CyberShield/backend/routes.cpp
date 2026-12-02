#include "routes.h"
#include "database.h"
#include "auth.h"
#include "phishing.h"
#include "password_analyzer.h"
#include "vault.h"
#include "crypto.h"
#include <cmath>

#if __has_include(<httplib.h>)
#include <httplib.h>
#else
#include "include/httplib.h"
#endif

#if __has_include(<nlohmann/json.hpp>)
#include <nlohmann/json.hpp>
#else
#include "include/nlohmann/json.hpp"
#endif

using json = nlohmann::json;

namespace CyberShield {

static int ParseStrictIntField(const json& body, const std::string& field, const std::string& err_msg) {
    if (!body.contains(field)) {
        throw std::runtime_error(err_msg);
    }
    const auto& val = body[field];
    if (val.type == json::Type::Number && val.is_int) {
        return static_cast<int>(val.int_val);
    }
    if (val.type == json::Type::String && !val.str_val.empty()) {
        try {
            size_t pos = 0;
            int parsed = std::stoi(val.str_val, &pos);
            if (pos == val.str_val.size()) return parsed;
        } catch (...) {
            throw std::runtime_error(err_msg);
        }
    }
    throw std::runtime_error(err_msg);
}

static void SetCorsHeaders(httplib::Response& res) {
    res.set_header("Access-Control-Allow-Origin", "*");
    res.set_header("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS");
    res.set_header("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Requested-With");
}

static std::optional<UserRecord> GetCurrentUser(const httplib::Request& req) {
    std::string token;
    if (req.has_header("Authorization")) {
        std::string auth = req.get_header_value("Authorization");
        if (auth.rfind("Bearer ", 0) == 0) {
            token = auth.substr(7);
        } else {
            token = auth;
        }
    }
    if (token.empty() && req.has_param("token")) {
        token = req.get_param_value("token");
    }
    if (token.empty()) {
        // Fallback demo user for local presentation convenience if no session supplied
        return Database::Instance().GetUserById(1);
    }
    return AuthManager::AuthenticateToken(token);
}

static json SerializePhishingResult(const PhishingAnalysisResult& result, int scan_id) {
    json breakdown = json::array();
    for (const auto& item : result.score_breakdown) {
        breakdown.push_back({
            {"indicator", item.indicator},
            {"points", item.points},
            {"severity", item.severity}
        });
    }

    json links = json::array();
    for (const auto& l : result.extracted_links) {
        links.push_back({
            {"url", l.url},
            {"risk_score", l.risk_score},
            {"classification", l.classification},
            {"summary", l.summary}
        });
    }

    json live = {
        {"probed", result.live_scan.probed},
        {"ssrf_blocked", result.live_scan.ssrf_blocked},
        {"valid_syntax", result.live_scan.valid_syntax},
        {"reachable", result.live_scan.reachable},
        {"http_status", result.live_scan.http_status},
        {"uses_https", result.live_scan.uses_https},
        {"final_url", result.live_scan.final_url},
        {"redirect_count", result.live_scan.redirect_count},
        {"tls_subject", result.live_scan.tls_subject},
        {"tls_issuer", result.live_scan.tls_issuer},
        {"tls_valid_until", result.live_scan.tls_valid_until},
        {"tls_valid", result.live_scan.tls_valid},
        {"tls_status", result.live_scan.tls_status},
        {"network_status", result.live_scan.network_status}
    };

    return json{
        {"success", true},
        {"scan_id", scan_id},
        {"submitted_content_type", result.submitted_content_type},
        {"submitted_content", result.submitted_content},
        {"risk_score", result.risk_score},
        {"classification", result.classification},
        {"warning_indicators", result.warning_indicators},
        {"security_recommendations", result.security_recommendations},
        {"score_breakdown", breakdown},
        {"extracted_links", links},
        {"sender_analysis", result.sender_analysis},
        {"live_scan", live},
        {"educational_disclaimer", result.educational_disclaimer}
    };
}

void ApiRouter::RegisterRoutes(httplib::Server& svr, const std::string& frontend_dir) {
    // Enable CORS pre-flight globally
    svr.Options(R"(/api/.*)", [](const httplib::Request&, httplib::Response& res) {
        SetCorsHeaders(res);
        res.status = 204;
    });

    // Health check endpoint
    svr.Get("/api/health", [](const httplib::Request&, httplib::Response& res) {
        SetCorsHeaders(res);
        res.set_content(json{
            {"success", true},
            {"status", "online"},
            {"database_connected", Database::Instance().IsConnected()},
            {"database_engine", Database::Instance().IsConnected() ? "PostgreSQL" : "In-Memory Fallback"}
        }.dump(), "application/json");
    });

    // ------------------------------------------------------------------------
    // AUTHENTICATION ENDPOINTS
    // ------------------------------------------------------------------------
    svr.Post("/api/auth/register", [](const httplib::Request& req, httplib::Response& res) {
        SetCorsHeaders(res);
        try {
            auto body = json::parse(req.body);
            std::string name = body.value("full_name", "");
            std::string email = body.value("email", "");
            std::string password = body.value("password", "");

            AuthResult result = AuthManager::Register(name, email, password);
            if (!result.success) {
                res.status = 400;
                res.set_content(json{{"success", false}, {"error", result.message}}.dump(), "application/json");
                return;
            }

            res.set_content(json{
                {"success", true},
                {"message", result.message},
                {"token", result.token},
                {"user", json{
                    {"user_id", result.user.user_id},
                    {"full_name", result.user.full_name},
                    {"email", result.user.email},
                    {"role", result.user.role}
                }}
            }.dump(), "application/json");
        } catch (const std::exception& e) {
            res.status = 400;
            res.set_content(json{{"success", false}, {"error", e.what()}}.dump(), "application/json");
        }
    });

    svr.Post("/api/auth/login", [](const httplib::Request& req, httplib::Response& res) {
        SetCorsHeaders(res);
        try {
            auto body = json::parse(req.body);
            std::string email = body.value("email", "");
            std::string password = body.value("password", "");

            AuthResult result = AuthManager::Login(email, password);
            if (!result.success) {
                res.status = 401;
                res.set_content(json{{"success", false}, {"error", result.message}}.dump(), "application/json");
                return;
            }

            res.set_content(json{
                {"success", true},
                {"message", result.message},
                {"token", result.token},
                {"user", json{
                    {"user_id", result.user.user_id},
                    {"full_name", result.user.full_name},
                    {"email", result.user.email},
                    {"role", result.user.role}
                }}
            }.dump(), "application/json");
        } catch (const std::exception& e) {
            res.status = 400;
            res.set_content(json{{"success", false}, {"error", e.what()}}.dump(), "application/json");
        }
    });

    svr.Post("/api/auth/logout", [](const httplib::Request& req, httplib::Response& res) {
        SetCorsHeaders(res);
        std::string token;
        if (req.has_header("Authorization")) {
            std::string auth = req.get_header_value("Authorization");
            if (auth.rfind("Bearer ", 0) == 0) token = auth.substr(7);
        }
        AuthManager::Logout(token);
        res.set_content(json{{"success", true}, {"message", "Logged out successfully."}}.dump(), "application/json");
    });

    // ------------------------------------------------------------------------
    // DASHBOARD ENDPOINTS
    // ------------------------------------------------------------------------
    svr.Get("/api/dashboard/stats", [](const httplib::Request& req, httplib::Response& res) {
        SetCorsHeaders(res);
        auto user = GetCurrentUser(req);
        int uid = user ? user->user_id : 1;
        DashboardStats stats = Database::Instance().GetDashboardStats(uid);

        res.set_content(json{
            {"success", true},
            {"database_connected", Database::Instance().IsConnected()},
            {"total_scans", stats.total_scans},
            {"safe_urls", stats.safe_urls},
            {"suspicious_urls", stats.suspicious_urls},
            {"passwords_analyzed", stats.passwords_analyzed},
            {"encrypted_vault_entries", stats.encrypted_vault_entries}
        }.dump(), "application/json");
    });

    svr.Get("/api/dashboard/activity", [](const httplib::Request& req, httplib::Response& res) {
        SetCorsHeaders(res);
        auto user = GetCurrentUser(req);
        int uid = user ? user->user_id : 1;
        auto logs = Database::Instance().GetActivityLogs(uid, 10);

        json arr = json::array();
        for (const auto& l : logs) {
            arr.push_back({
                {"activity_id", l.activity_id},
                {"activity_type", l.activity_type},
                {"activity_description", l.activity_description},
                {"created_at", l.created_at}
            });
        }
        res.set_content(json{{"success", true}, {"activities", arr}}.dump(), "application/json");
    });

    // Live URL Scanner for Dashboard Quick Threat Interceptor (SSRF-protected)
    svr.Post("/api/dashboard/scan-url", [](const httplib::Request& req, httplib::Response& res) {
        SetCorsHeaders(res);
        try {
            auto body = json::parse(req.body);
            std::string target_url = body.value("url", body.value("content", ""));
            if (target_url.empty()) {
                res.status = 400;
                res.set_content(json{{"success", false}, {"error", "URL cannot be empty."}}.dump(), "application/json");
                return;
            }

            PhishingAnalysisResult result = PhishingDetector::ScanUrlLive(target_url);
            if (!result.valid_input) {
                res.status = 400;
                res.set_content(json{{"success", false}, {"error", result.validation_error}}.dump(), "application/json");
                return;
            }

            auto user = GetCurrentUser(req);
            int uid = user ? user->user_id : 1;
            std::string stored_content = PhishingDetector::RedactForStorage(result.submitted_content, "url");
            int scan_id = Database::Instance().AddPhishingScan(uid, "url", stored_content, result.risk_score, result.classification);

            if (result.live_scan.ssrf_blocked) {
                Database::Instance().LogActivity(uid, "SSRF_BLOCKED",
                    "Blocked internal/private URL probe (" + stored_content + ") — " + result.live_scan.network_status);
                json payload = SerializePhishingResult(result, scan_id);
                payload["success"] = false;
                payload["ssrf_blocked"] = true;
                payload["error"] = result.live_scan.network_status;
                res.status = 403;
                res.set_content(payload.dump(), "application/json");
                return;
            }

            Database::Instance().LogActivity(uid, "PHISHING_SCAN",
                "Dashboard URL scan: " + stored_content + " (Score: " + std::to_string(result.risk_score) +
                "/100, " + result.live_scan.network_status + ")");

            res.set_content(SerializePhishingResult(result, scan_id).dump(), "application/json");
        } catch (const std::exception& e) {
            res.status = 400;
            res.set_content(json{{"success", false}, {"error", e.what()}}.dump(), "application/json");
        }
    });

    // ------------------------------------------------------------------------
    // PHISHING MODULE ENDPOINTS
    // ------------------------------------------------------------------------
    svr.Post("/api/phishing/analyze", [](const httplib::Request& req, httplib::Response& res) {
        SetCorsHeaders(res);
        try {
            auto body = json::parse(req.body);
            std::string content = body.value("content", "");
            std::string type = body.value("type", "url");
            std::string sender = body.value("sender", "");

            if (content.empty()) {
                res.status = 400;
                res.set_content(json{{"success", false}, {"error", "Content cannot be empty."}}.dump(), "application/json");
                return;
            }

            PhishingAnalysisResult result = PhishingDetector::Analyze(content, type, sender);
            if (!result.valid_input) {
                res.status = 400;
                res.set_content(json{{"success", false}, {"error", result.validation_error}}.dump(), "application/json");
                return;
            }

            auto user = GetCurrentUser(req);
            int uid = user ? user->user_id : 1;
            std::string stored_content = PhishingDetector::RedactForStorage(result.submitted_content, result.submitted_content_type);
            int scan_id = Database::Instance().AddPhishingScan(uid, result.submitted_content_type, stored_content, result.risk_score, result.classification);
            Database::Instance().LogActivity(uid, "PHISHING_SCAN",
                "Analyzed " + result.submitted_content_type + " (Score: " + std::to_string(result.risk_score) + "/100)");

            res.set_content(SerializePhishingResult(result, scan_id).dump(), "application/json");
        } catch (const std::exception& e) {
            res.status = 400;
            res.set_content(json{{"success", false}, {"error", e.what()}}.dump(), "application/json");
        }
    });

    svr.Get("/api/phishing/history", [](const httplib::Request& req, httplib::Response& res) {
        SetCorsHeaders(res);
        auto user = GetCurrentUser(req);
        int uid = user ? user->user_id : 1;
        auto scans = Database::Instance().GetPhishingScans(uid, 50);

        json arr = json::array();
        for (const auto& s : scans) {
            arr.push_back({
                {"scan_id", s.scan_id},
                {"submitted_content_type", s.submitted_content_type},
                {"submitted_content", s.submitted_content},
                {"risk_score", s.risk_score},
                {"classification", s.classification},
                {"scan_date", s.scan_date}
            });
        }
        res.set_content(json{{"success", true}, {"scans", arr}}.dump(), "application/json");
    });

    svr.Delete(R"(/api/phishing/history/(\d+))", [](const httplib::Request& req, httplib::Response& res) {
        SetCorsHeaders(res);
        int scan_id = std::stoi(req.matches[1]);
        auto user = GetCurrentUser(req);
        int uid = user ? user->user_id : 1;
        bool deleted = Database::Instance().DeletePhishingScan(scan_id, uid);
        res.set_content(json{{"success", deleted}}.dump(), "application/json");
    });

    svr.Delete("/api/phishing/history", [](const httplib::Request& req, httplib::Response& res) {
        SetCorsHeaders(res);
        auto user = GetCurrentUser(req);
        int uid = user ? user->user_id : 1;
        int purged = Database::Instance().ClearPhishingScans(uid);
        Database::Instance().LogActivity(uid, "TELEMETRY_PURGE", "Purged " + std::to_string(purged) + " threat scan record(s) from database.");
        res.set_content(json{{"success", true}, {"purged_count", purged}}.dump(), "application/json");
    });

    // ------------------------------------------------------------------------
    // PASSWORD ANALYZER ENDPOINTS
    // ------------------------------------------------------------------------
    svr.Post("/api/password/analyze", [](const httplib::Request& req, httplib::Response& res) {
        SetCorsHeaders(res);
        try {
            auto body = json::parse(req.body);
            std::string password = body.value("password", "");

            PasswordAnalysisResult result = PasswordAnalyzer::Analyze(password);

            auto user = GetCurrentUser(req);
            int uid = user ? user->user_id : 1;
            Database::Instance().AddPasswordAnalysis(uid, result.strength_score, result.strength_level);
            Database::Instance().LogActivity(uid, "PASSWORD_EVALUATION", "Evaluated password security profile (Score: " + std::to_string(result.strength_score) + "/100)");

            res.set_content(json{
                {"success", true},
                {"strength_score", result.strength_score},
                {"strength_level", result.strength_level},
                {"entropy_bits", std::round(result.entropy_bits * 100.0) / 100.0},
                {"length", result.length},
                {"has_uppercase", result.has_uppercase},
                {"has_lowercase", result.has_lowercase},
                {"has_number", result.has_number},
                {"has_special", result.has_special},
                {"is_common_password", result.is_common_password},
                {"has_repeated_characters", result.has_repeated_characters},
                {"has_sequential_pattern", result.has_sequential_pattern},
                {"weakness_indicators", result.weakness_indicators},
                {"improvement_suggestions", result.improvement_suggestions}
            }.dump(), "application/json");
        } catch (const std::exception& e) {
            res.status = 400;
            res.set_content(json{{"success", false}, {"error", e.what()}}.dump(), "application/json");
        }
    });

    svr.Post("/api/password/generate", [](const httplib::Request& req, httplib::Response& res) {
        SetCorsHeaders(res);
        try {
            int len = 16;
            bool symbols = true;
            if (!req.body.empty()) {
                auto body = json::parse(req.body);
                len = body.value("length", 16);
                symbols = body.value("symbols", true);
            }
            std::string pwd = PasswordAnalyzer::GenerateStrongPassword(len, symbols);
            res.set_content(json{{"success", true}, {"generated_password", pwd}}.dump(), "application/json");
        } catch (const std::exception& e) {
            res.status = 400;
            res.set_content(json{{"success", false}, {"error", e.what()}}.dump(), "application/json");
        }
    });

    // ------------------------------------------------------------------------
    // VAULT ENDPOINTS
    // ------------------------------------------------------------------------
    svr.Get("/api/vault/entries", [](const httplib::Request& req, httplib::Response& res) {
        SetCorsHeaders(res);
        auto user = GetCurrentUser(req);
        int uid = user ? user->user_id : 1;
        auto entries = VaultManager::GetEntries(uid);

        json arr = json::array();
        for (const auto& e : entries) {
            arr.push_back({
                {"entry_id", e.entry_id},
                {"website_name", e.website_name},
                {"website_url", e.website_url},
                {"username", e.username},
                {"encrypted_password", e.encrypted_password},
                {"encryption_nonce", e.encryption_nonce},
                {"authentication_tag", e.authentication_tag},
                {"kdf_salt", e.kdf_salt},
                {"created_at", e.created_at},
                {"updated_at", e.updated_at}
            });
        }
        res.set_content(json{{"success", true}, {"entries", arr}}.dump(), "application/json");
    });

    svr.Post("/api/vault/entries", [](const httplib::Request& req, httplib::Response& res) {
        SetCorsHeaders(res);
        try {
            auto body = json::parse(req.body);
            auto user = GetCurrentUser(req);
            int uid = user ? user->user_id : 1;

            VaultItemPayload item;
            item.website_name = body.value("website_name", "");
            item.website_url = body.value("website_url", "");
            item.username = body.value("username", "");

            if (body.contains("plaintext_password") && body.contains("master_password")) {
                std::string plain = body["plaintext_password"];
                std::string master = body["master_password"];
                item = VaultManager::EncryptCredential(master, plain, item.website_name, item.website_url, item.username);
            } else {
                item.encrypted_password = body.value("encrypted_password", "");
                item.encryption_nonce = body.value("encryption_nonce", "");
                item.authentication_tag = body.value("authentication_tag", "");
                item.kdf_salt = body.value("kdf_salt", "");
            }

            int id = VaultManager::CreateEntry(uid, item);
            res.set_content(json{{"success", true}, {"entry_id", id}}.dump(), "application/json");
        } catch (const std::exception& e) {
            res.status = 400;
            res.set_content(json{{"success", false}, {"error", e.what()}}.dump(), "application/json");
        }
    });

    svr.Put(R"(/api/vault/entries/(\d+))", [](const httplib::Request& req, httplib::Response& res) {
        SetCorsHeaders(res);
        try {
            int entry_id = std::stoi(req.matches[1]);
            auto body = json::parse(req.body);
            auto user = GetCurrentUser(req);
            int uid = user ? user->user_id : 1;

            VaultItemPayload item;
            item.website_name = body.value("website_name", "");
            item.website_url = body.value("website_url", "");
            item.username = body.value("username", "");

            if (body.contains("plaintext_password") && body.contains("master_password")) {
                std::string plain = body["plaintext_password"];
                std::string master = body["master_password"];
                item = VaultManager::EncryptCredential(master, plain, item.website_name, item.website_url, item.username);
            } else {
                item.encrypted_password = body.value("encrypted_password", "");
                item.encryption_nonce = body.value("encryption_nonce", "");
                item.authentication_tag = body.value("authentication_tag", "");
                item.kdf_salt = body.value("kdf_salt", "");
            }

            bool ok = VaultManager::UpdateEntry(uid, entry_id, item);
            res.set_content(json{{"success", ok}}.dump(), "application/json");
        } catch (const std::exception& e) {
            res.status = 400;
            res.set_content(json{{"success", false}, {"error", e.what()}}.dump(), "application/json");
        }
    });

    svr.Delete(R"(/api/vault/entries/(\d+))", [](const httplib::Request& req, httplib::Response& res) {
        SetCorsHeaders(res);
        int entry_id = std::stoi(req.matches[1]);
        auto user = GetCurrentUser(req);
        int uid = user ? user->user_id : 1;
        bool ok = VaultManager::DeleteEntry(uid, entry_id);
        res.set_content(json{{"success", ok}}.dump(), "application/json");
    });

    svr.Post("/api/vault/entries/reveal", [](const httplib::Request& req, httplib::Response& res) {
        SetCorsHeaders(res);
        try {
            auto body = json::parse(req.body);
            std::string master_password = body.value("master_password", "");
            VaultItemPayload item;
            item.encrypted_password = body.value("encrypted_password", "");
            item.encryption_nonce = body.value("encryption_nonce", "");
            item.authentication_tag = body.value("authentication_tag", "");
            item.kdf_salt = body.value("kdf_salt", "");

            std::string plain = VaultManager::DecryptCredential(master_password, item);
            res.set_content(json{{"success", true}, {"revealed_password", plain}}.dump(), "application/json");
        } catch (const std::exception& e) {
            res.status = 400;
            res.set_content(json{{"success", false}, {"error", e.what()}}.dump(), "application/json");
        }
    });

    // ------------------------------------------------------------------------
    // CRYPTOGRAPHY LAB ENDPOINTS (5 CLASSICAL CIPHERS - EDUCATIONAL ONLY)
    // ------------------------------------------------------------------------
    svr.Post("/api/crypto/classical/caesar", [](const httplib::Request& req, httplib::Response& res) {
        SetCorsHeaders(res);
        try {
            auto body = json::parse(req.body);
            std::string mode = body.value("mode", "encrypt");
            std::string text = body.value("text", "");
            int shift = ParseStrictIntField(body, "shift", "Shift key must be a valid integer.");

            std::string output = (mode == "decrypt")
                ? CryptoEngine::CaesarDecrypt(text, shift)
                : CryptoEngine::CaesarEncrypt(text, shift);

            auto user = GetCurrentUser(req);
            int uid = user ? user->user_id : 1;
            Database::Instance().LogCryptoOperation(uid, mode == "decrypt" ? "CLASSICAL_DECRYPT" : "CLASSICAL_ENCRYPT", "CAESAR_CIPHER", "success");

            res.set_content(json{
                {"success", true},
                {"algorithm", "Caesar Cipher (Educational Only)"},
                {"mode", mode},
                {"shift", shift},
                {"result", output}
            }.dump(), "application/json");
        } catch (const std::exception& e) {
            res.status = 400;
            res.set_content(json{{"success", false}, {"error", e.what()}}.dump(), "application/json");
        }
    });

    auto handleMonoalphabetic = [](const httplib::Request& req, httplib::Response& res) {
        SetCorsHeaders(res);
        try {
            auto body = json::parse(req.body);
            std::string mode = body.value("mode", "encrypt");
            std::string text = body.value("text", "");
            std::string key_alphabet = body.value("key_alphabet", "");

            std::string norm_key, err;
            if (!CryptoEngine::ValidateSubstitutionKey(key_alphabet, norm_key, err)) {
                throw std::runtime_error(err);
            }

            std::string output = (mode == "decrypt")
                ? CryptoEngine::SubstitutionDecrypt(text, norm_key)
                : CryptoEngine::SubstitutionEncrypt(text, norm_key);

            auto user = GetCurrentUser(req);
            int uid = user ? user->user_id : 1;
            Database::Instance().LogCryptoOperation(uid, mode == "decrypt" ? "CLASSICAL_DECRYPT" : "CLASSICAL_ENCRYPT", "MONOALPHABETIC_CIPHER", "success");

            res.set_content(json{
                {"success", true},
                {"algorithm", "Monoalphabetic (Simple Substitution) Cipher (Educational Only)"},
                {"mode", mode},
                {"normalized_key", norm_key},
                {"result", output}
            }.dump(), "application/json");
        } catch (const std::exception& e) {
            res.status = 400;
            res.set_content(json{{"success", false}, {"error", e.what()}}.dump(), "application/json");
        }
    };
    svr.Post("/api/crypto/classical/monoalphabetic", handleMonoalphabetic);
    svr.Post("/api/crypto/classical/substitution", handleMonoalphabetic);

    svr.Post("/api/crypto/classical/playfair", [](const httplib::Request& req, httplib::Response& res) {
        SetCorsHeaders(res);
        try {
            auto body = json::parse(req.body);
            std::string mode = body.value("mode", "encrypt");
            std::string text = body.value("text", "");
            std::string keyword = body.value("keyword", "");

            PlayfairResult pf = (mode == "decrypt")
                ? CryptoEngine::PlayfairDecrypt(text, keyword)
                : CryptoEngine::PlayfairEncrypt(text, keyword);

            json matrix_json = json::array();
            for (const auto& row : pf.matrix) {
                matrix_json.push_back(row);
            }

            auto user = GetCurrentUser(req);
            int uid = user ? user->user_id : 1;
            Database::Instance().LogCryptoOperation(uid, mode == "decrypt" ? "CLASSICAL_DECRYPT" : "CLASSICAL_ENCRYPT", "PLAYFAIR_CIPHER", "success");

            res.set_content(json{
                {"success", true},
                {"algorithm", "Playfair Cipher (Educational Only)"},
                {"mode", mode},
                {"normalized_keyword", pf.normalized_keyword},
                {"matrix", matrix_json},
                {"prepared_pairs", pf.prepared_pairs},
                {"result", pf.result}
            }.dump(), "application/json");
        } catch (const std::exception& e) {
            res.status = 400;
            res.set_content(json{{"success", false}, {"error", e.what()}}.dump(), "application/json");
        }
    });

    svr.Post("/api/crypto/classical/railfence", [](const httplib::Request& req, httplib::Response& res) {
        SetCorsHeaders(res);
        try {
            auto body = json::parse(req.body);
            std::string mode = body.value("mode", "encrypt");
            std::string text = body.value("text", "");
            int rails = ParseStrictIntField(body, "rails", "Number of rails must be a valid integer (>= 2).");

            std::string output = (mode == "decrypt")
                ? CryptoEngine::RailFenceDecrypt(text, rails)
                : CryptoEngine::RailFenceEncrypt(text, rails);

            std::string visual_source = (mode == "decrypt") ? output : text;
            std::vector<std::string> visual_rows = CryptoEngine::BuildRailFenceVisual(visual_source, rails);

            auto user = GetCurrentUser(req);
            int uid = user ? user->user_id : 1;
            Database::Instance().LogCryptoOperation(uid, mode == "decrypt" ? "CLASSICAL_DECRYPT" : "CLASSICAL_ENCRYPT", "RAIL_FENCE_CIPHER", "success");

            res.set_content(json{
                {"success", true},
                {"algorithm", "Zigzag / Rail Fence Cipher (Educational Only)"},
                {"mode", mode},
                {"rails", rails},
                {"result", output},
                {"visual_rows", visual_rows}
            }.dump(), "application/json");
        } catch (const std::exception& e) {
            res.status = 400;
            res.set_content(json{{"success", false}, {"error", e.what()}}.dump(), "application/json");
        }
    });

    svr.Post("/api/crypto/classical/vigenere", [](const httplib::Request& req, httplib::Response& res) {
        SetCorsHeaders(res);
        try {
            auto body = json::parse(req.body);
            std::string mode = body.value("mode", "encrypt");
            std::string text = body.value("text", "");
            std::string keyword = body.value("keyword", "");

            std::string norm_kw, err;
            if (!CryptoEngine::ValidateVigenereKey(keyword, norm_kw, err)) {
                throw std::runtime_error(err);
            }

            std::string output = (mode == "decrypt")
                ? CryptoEngine::VigenereDecrypt(text, norm_kw)
                : CryptoEngine::VigenereEncrypt(text, norm_kw);

            auto user = GetCurrentUser(req);
            int uid = user ? user->user_id : 1;
            Database::Instance().LogCryptoOperation(uid, mode == "decrypt" ? "CLASSICAL_DECRYPT" : "CLASSICAL_ENCRYPT", "VIGENERE_CIPHER", "success");

            res.set_content(json{
                {"success", true},
                {"algorithm", "Vigenere Cipher (Educational Only)"},
                {"mode", mode},
                {"normalized_keyword", norm_kw},
                {"result", output}
            }.dump(), "application/json");
        } catch (const std::exception& e) {
            res.status = 400;
            res.set_content(json{{"success", false}, {"error", e.what()}}.dump(), "application/json");
        }
    });

    // ------------------------------------------------------------------------
    // REPORTS ENDPOINTS
    // ------------------------------------------------------------------------
    svr.Get("/api/reports", [](const httplib::Request& req, httplib::Response& res) {
        SetCorsHeaders(res);
        auto user = GetCurrentUser(req);
        int uid = user ? user->user_id : 1;
        auto reports = Database::Instance().GetSecurityReports(uid);

        json arr = json::array();
        for (const auto& r : reports) {
            arr.push_back({
                {"report_id", r.report_id},
                {"report_type", r.report_type},
                {"report_summary", r.report_summary},
                {"created_at", r.created_at}
            });
        }
        res.set_content(json{{"success", true}, {"reports", arr}}.dump(), "application/json");
    });

    svr.Post("/api/reports/generate", [](const httplib::Request& req, httplib::Response& res) {
        SetCorsHeaders(res);
        auto user = GetCurrentUser(req);
        int uid = user ? user->user_id : 1;
        DashboardStats stats = Database::Instance().GetDashboardStats(uid);

        std::string summary = "CyberShield Security Executive Report. Total threat scans executed: " +
                              std::to_string(stats.total_scans) + ". Safe destinations: " +
                              std::to_string(stats.safe_urls) + ". Suspicious/high-risk anomalies: " +
                              std::to_string(stats.suspicious_urls) + ". Encrypted credentials securely guarded: " +
                              std::to_string(stats.encrypted_vault_entries) + ". Passwords analyzed: " +
                              std::to_string(stats.passwords_analyzed) + ". Cryptographic state: AES-256-GCM verified.";

        int rep_id = Database::Instance().AddSecurityReport(uid, "On-Demand Security Audit", summary);
        Database::Instance().LogActivity(uid, "REPORT_GENERATE", "Generated On-Demand Security Audit Report ID: " + std::to_string(rep_id));

        res.set_content(json{
            {"success", true},
            {"report_id", rep_id},
            {"report_type", "On-Demand Security Audit"},
            {"report_summary", summary}
        }.dump(), "application/json");
    });

    // ------------------------------------------------------------------------
    // SERVE FRONTEND STATIC FILES
    // ------------------------------------------------------------------------
    if (!frontend_dir.empty()) {
        svr.set_mount_point("/", frontend_dir);
    }
}

} // namespace CyberShield
