#include "database.h"
#include "crypto.h"
#include <algorithm>
#include <chrono>
#include <iomanip>
#include <iostream>
#include <sstream>

#if defined(HAVE_LIBPQ)
#include <libpq-fe.h>
#endif

namespace CyberShield {

Database& Database::Instance() {
    static Database instance;
    return instance;
}

Database::Database() {
    SeedDefaultMemoryData();
}

Database::~Database() {
#if defined(HAVE_LIBPQ)
    if (pg_conn_) {
        PQfinish(pg_conn_);
        pg_conn_ = nullptr;
    }
#endif
}

std::string Database::CurrentTimestamp() const {
    auto now = std::chrono::system_clock::now();
    auto in_time_t = std::chrono::system_clock::to_time_t(now);
    std::stringstream ss;
    ss << std::put_time(std::gmtime(&in_time_t), "%Y-%m-%d %H:%M:%SZ");
    return ss.str();
}

void Database::SeedDefaultMemoryData() {
    std::lock_guard<std::mutex> lock(db_mutex_);

    UserRecord admin;
    admin.user_id = next_user_id_++;
    admin.full_name = "CyberShield Administrator";
    admin.email = "admin@cybershield.local";
    admin.password_hash = CryptoEngine::HashPassword("CyberShield@2026!", "04f815a4b791e233");
    admin.role = "admin";
    admin.created_at = CurrentTimestamp();
    admin.account_status = "active";
    users_.push_back(admin);

    UserRecord analyst;
    analyst.user_id = next_user_id_++;
    analyst.full_name = "Security Analyst Demo";
    analyst.email = "analyst@cybershield.local";
    analyst.password_hash = CryptoEngine::HashPassword("CyberShield@2026!", "1a2b3c4d5e6f7a8b");
    analyst.role = "user";
    analyst.created_at = CurrentTimestamp();
    analyst.account_status = "active";
    users_.push_back(analyst);

    VaultRecord v;
    v.vault_id = next_vault_id_++;
    v.user_id = admin.user_id;
    v.vault_name = "Primary Enterprise Vault";
    v.created_at = CurrentTimestamp();
    v.last_unlocked_at = CurrentTimestamp();
    vaults_.push_back(v);

    VaultEntryRecord e1;
    e1.entry_id = next_entry_id_++;
    e1.vault_id = v.vault_id;
    e1.website_name = "GitHub Enterprise";
    e1.website_url = "https://github.com";
    e1.username = "sec-lead-cybershield";
    e1.encrypted_password = "f6d19a3b8417c801e3b5ca90a34ff1b4";
    e1.encryption_nonce = "9a8b7c6d5e4f3a2b1c0d9e8f";
    e1.authentication_tag = "a1b2c3d4e5f60718293a4b5c6d7e8f90";
    e1.kdf_salt = "5f4dcc3b5aa765d61d8327deb882cf99";
    e1.created_at = CurrentTimestamp();
    e1.updated_at = CurrentTimestamp();
    vault_entries_.push_back(e1);

    VaultEntryRecord e2;
    e2.entry_id = next_entry_id_++;
    e2.vault_id = v.vault_id;
    e2.website_name = "Cloudflare Dashboard";
    e2.website_url = "https://dash.cloudflare.com";
    e2.username = "admin@cybershield.local";
    e2.encrypted_password = "8b3c1d9f4a7e2b6c5d0e1f3a9b8c7d6e";
    e2.encryption_nonce = "1f2e3d4c5b6a708192a3b4c5";
    e2.authentication_tag = "c0d1e2f3a4b5c6d7e8f90a1b2c3d4e5f";
    e2.kdf_salt = "25d55ad283aa400af464c76d713c07ad";
    e2.created_at = CurrentTimestamp();
    e2.updated_at = CurrentTimestamp();
    vault_entries_.push_back(e2);

    phishing_scans_.push_back({next_scan_id_++, admin.user_id, "url", "https://secure-login.paypal.account-verify.com/signin", 92, "high_risk", CurrentTimestamp()});
    phishing_scans_.push_back({next_scan_id_++, admin.user_id, "url", "http://192.168.1.50/bank-update/login.html", 88, "high_risk", CurrentTimestamp()});
    phishing_scans_.push_back({next_scan_id_++, admin.user_id, "url", "https://docs.github.com/en/rest", 5, "safe", CurrentTimestamp()});

    password_analyses_.push_back({next_analysis_id_++, admin.user_id, 95, "very_strong", CurrentTimestamp()});
    password_analyses_.push_back({next_analysis_id_++, admin.user_id, 20, "weak", CurrentTimestamp()});
    password_analyses_.push_back({next_analysis_id_++, admin.user_id, 75, "strong", CurrentTimestamp()});

    activity_logs_.push_back({next_activity_id_++, admin.user_id, "USER_LOGIN", "User admin@cybershield.local logged in successfully.", CurrentTimestamp()});
    activity_logs_.push_back({next_activity_id_++, admin.user_id, "VAULT_ACCESS", "Primary Enterprise Vault unlocked via Master Password.", CurrentTimestamp()});
    activity_logs_.push_back({next_activity_id_++, admin.user_id, "PHISHING_SCAN", "Scanned URL: https://secure-login.paypal.account-verify.com (Risk: 92/100)", CurrentTimestamp()});

    security_reports_.push_back({next_report_id_++, admin.user_id, "Weekly Threat Summary", "Threat scans processed: 5. Neutralized high-risk URLs: 2.", CurrentTimestamp()});
}

bool Database::EnsurePgConnection() {
#if defined(HAVE_LIBPQ)
    if (!pg_conn_) return false;
    if (PQstatus(pg_conn_) == CONNECTION_OK) return true;
    PQreset(pg_conn_);
    if (PQstatus(pg_conn_) == CONNECTION_OK) {
        is_connected_pg_ = true;
        return true;
    }
    is_connected_pg_ = false;
    return false;
#else
    return false;
#endif
}

bool Database::Connect(const std::string& conn_str) {
    std::lock_guard<std::mutex> lock(db_mutex_);
    conn_str_ = conn_str;
#if defined(HAVE_LIBPQ)
    if (pg_conn_) {
        PQfinish(pg_conn_);
        pg_conn_ = nullptr;
    }
    pg_conn_ = PQconnectdb(conn_str.c_str());
    if (pg_conn_ && PQstatus(pg_conn_) == CONNECTION_OK) {
        is_connected_pg_ = true;
        std::cout << "[PostgreSQL] Connected to '" << PQdb(pg_conn_) << "' on "
                  << (PQhost(pg_conn_) ? PQhost(pg_conn_) : "localhost") << ":"
                  << (PQport(pg_conn_) ? PQport(pg_conn_) : "5432") << " successfully.\n";
        return true;
    } else {
        std::cerr << "[PostgreSQL Warning] Connection failed: "
                  << (pg_conn_ ? PQerrorMessage(pg_conn_) : "out of memory")
                  << " Operating in thread-safe memory fallback mode.\n";
        if (pg_conn_) {
            PQfinish(pg_conn_);
            pg_conn_ = nullptr;
        }
        is_connected_pg_ = false;
        return false;
    }
#else
    (void)conn_str;
    std::cout << "[Database Engine] libpq not linked; operating in thread-safe memory storage mode.\n";
    return false;
#endif
}

bool Database::IsConnected() const {
    return is_connected_pg_;
}

std::optional<UserRecord> Database::GetUserByEmail(const std::string& email) {
    std::lock_guard<std::mutex> lock(db_mutex_);
#if defined(HAVE_LIBPQ)
    if (EnsurePgConnection()) {
        const char* params[1] = { email.c_str() };
        PGresult* res = PQexecParams(pg_conn_,
            "SELECT user_id, full_name, email, password_hash, role, to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS\"Z\"'), account_status "
            "FROM users WHERE LOWER(email) = LOWER($1) LIMIT 1",
            1, nullptr, params, nullptr, nullptr, 0);
        if (PQresultStatus(res) == PGRES_TUPLES_OK && PQntuples(res) > 0) {
            UserRecord u;
            u.user_id = std::stoi(PQgetvalue(res, 0, 0));
            u.full_name = PQgetvalue(res, 0, 1);
            u.email = PQgetvalue(res, 0, 2);
            u.password_hash = PQgetvalue(res, 0, 3);
            u.role = PQgetvalue(res, 0, 4);
            u.created_at = PQgetvalue(res, 0, 5);
            u.account_status = PQgetvalue(res, 0, 6);
            PQclear(res);
            return u;
        }
        PQclear(res);
        return std::nullopt;
    }
#endif
    for (const auto& u : users_) {
        if (u.email == email) return u;
    }
    return std::nullopt;
}

std::optional<UserRecord> Database::GetUserById(int user_id) {
    std::lock_guard<std::mutex> lock(db_mutex_);
#if defined(HAVE_LIBPQ)
    if (EnsurePgConnection()) {
        std::string uid = std::to_string(user_id);
        const char* params[1] = { uid.c_str() };
        PGresult* res = PQexecParams(pg_conn_,
            "SELECT user_id, full_name, email, password_hash, role, to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS\"Z\"'), account_status "
            "FROM users WHERE user_id = $1 LIMIT 1",
            1, nullptr, params, nullptr, nullptr, 0);
        if (PQresultStatus(res) == PGRES_TUPLES_OK && PQntuples(res) > 0) {
            UserRecord u;
            u.user_id = std::stoi(PQgetvalue(res, 0, 0));
            u.full_name = PQgetvalue(res, 0, 1);
            u.email = PQgetvalue(res, 0, 2);
            u.password_hash = PQgetvalue(res, 0, 3);
            u.role = PQgetvalue(res, 0, 4);
            u.created_at = PQgetvalue(res, 0, 5);
            u.account_status = PQgetvalue(res, 0, 6);
            PQclear(res);
            return u;
        }
        PQclear(res);
        return std::nullopt;
    }
#endif
    for (const auto& u : users_) {
        if (u.user_id == user_id) return u;
    }
    return std::nullopt;
}

int Database::CreateUser(const std::string& full_name, const std::string& email, const std::string& password_hash, const std::string& role) {
    std::lock_guard<std::mutex> lock(db_mutex_);
#if defined(HAVE_LIBPQ)
    if (EnsurePgConnection()) {
        const char* params[4] = { full_name.c_str(), email.c_str(), password_hash.c_str(), role.c_str() };
        PGresult* res = PQexecParams(pg_conn_,
            "INSERT INTO users (full_name, email, password_hash, role) VALUES ($1, $2, $3, $4) RETURNING user_id",
            4, nullptr, params, nullptr, nullptr, 0);
        if (PQresultStatus(res) != PGRES_TUPLES_OK || PQntuples(res) == 0) {
            PQclear(res);
            return -1;
        }
        int new_uid = std::stoi(PQgetvalue(res, 0, 0));
        PQclear(res);

        std::string uid_str = std::to_string(new_uid);
        const char* vparams[2] = { uid_str.c_str(), "My Personal Vault" };
        PGresult* vres = PQexecParams(pg_conn_,
            "INSERT INTO password_vault (user_id, vault_name) VALUES ($1, $2)",
            2, nullptr, vparams, nullptr, nullptr, 0);
        PQclear(vres);
        return new_uid;
    }
#endif
    for (const auto& u : users_) {
        if (u.email == email) return -1;
    }
    UserRecord u;
    u.user_id = next_user_id_++;
    u.full_name = full_name;
    u.email = email;
    u.password_hash = password_hash;
    u.role = role;
    u.created_at = CurrentTimestamp();
    u.account_status = "active";
    users_.push_back(u);

    VaultRecord v;
    v.vault_id = next_vault_id_++;
    v.user_id = u.user_id;
    v.vault_name = "My Personal Vault";
    v.created_at = CurrentTimestamp();
    vaults_.push_back(v);
    return u.user_id;
}

bool Database::CreateSession(int user_id, const std::string& token_hash, int duration_seconds) {
    std::lock_guard<std::mutex> lock(db_mutex_);
#if defined(HAVE_LIBPQ)
    if (EnsurePgConnection()) {
        std::string uid = std::to_string(user_id);
        std::string dur = std::to_string(duration_seconds);
        const char* params[3] = { uid.c_str(), token_hash.c_str(), dur.c_str() };
        PGresult* res = PQexecParams(pg_conn_,
            "INSERT INTO user_sessions (user_id, session_token_hash, expires_at) "
            "VALUES ($1, $2, CURRENT_TIMESTAMP + ($3 || ' seconds')::interval)",
            3, nullptr, params, nullptr, nullptr, 0);
        bool ok = (PQresultStatus(res) == PGRES_COMMAND_OK);
        PQclear(res);
        return ok;
    }
#endif
    SessionRecord s;
    s.session_id = next_session_id_++;
    s.user_id = user_id;
    s.session_token_hash = token_hash;
    s.created_at = CurrentTimestamp();
    auto expire_time = std::chrono::system_clock::now() + std::chrono::seconds(duration_seconds);
    auto in_time_t = std::chrono::system_clock::to_time_t(expire_time);
    std::stringstream ss;
    ss << std::put_time(std::gmtime(&in_time_t), "%Y-%m-%d %H:%M:%SZ");
    s.expires_at = ss.str();
    sessions_.push_back(s);
    return true;
}

std::optional<SessionRecord> Database::GetSession(const std::string& token_hash) {
    std::lock_guard<std::mutex> lock(db_mutex_);
#if defined(HAVE_LIBPQ)
    if (EnsurePgConnection()) {
        const char* params[1] = { token_hash.c_str() };
        PGresult* res = PQexecParams(pg_conn_,
            "SELECT session_id, user_id, session_token_hash, "
            "to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS\"Z\"'), "
            "to_char(expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS\"Z\"') "
            "FROM user_sessions WHERE session_token_hash = $1 AND expires_at > CURRENT_TIMESTAMP LIMIT 1",
            1, nullptr, params, nullptr, nullptr, 0);
        if (PQresultStatus(res) == PGRES_TUPLES_OK && PQntuples(res) > 0) {
            SessionRecord s;
            s.session_id = std::stoi(PQgetvalue(res, 0, 0));
            s.user_id = std::stoi(PQgetvalue(res, 0, 1));
            s.session_token_hash = PQgetvalue(res, 0, 2);
            s.created_at = PQgetvalue(res, 0, 3);
            s.expires_at = PQgetvalue(res, 0, 4);
            PQclear(res);
            return s;
        }
        PQclear(res);
        return std::nullopt;
    }
#endif
    for (const auto& s : sessions_) {
        if (s.session_token_hash == token_hash) return s;
    }
    return std::nullopt;
}

bool Database::DeleteSession(const std::string& token_hash) {
    std::lock_guard<std::mutex> lock(db_mutex_);
#if defined(HAVE_LIBPQ)
    if (EnsurePgConnection()) {
        const char* params[1] = { token_hash.c_str() };
        PGresult* res = PQexecParams(pg_conn_,
            "DELETE FROM user_sessions WHERE session_token_hash = $1",
            1, nullptr, params, nullptr, nullptr, 0);
        bool ok = (PQresultStatus(res) == PGRES_COMMAND_OK);
        PQclear(res);
        return ok;
    }
#endif
    auto it = std::remove_if(sessions_.begin(), sessions_.end(), [&](const SessionRecord& s) {
        return s.session_token_hash == token_hash;
    });
    if (it != sessions_.end()) {
        sessions_.erase(it, sessions_.end());
        return true;
    }
    return false;
}

std::optional<VaultRecord> Database::GetVaultByUserId(int user_id) {
    std::lock_guard<std::mutex> lock(db_mutex_);
#if defined(HAVE_LIBPQ)
    if (EnsurePgConnection()) {
        std::string uid = std::to_string(user_id);
        const char* params[1] = { uid.c_str() };
        PGresult* res = PQexecParams(pg_conn_,
            "SELECT vault_id, user_id, vault_name, "
            "to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS\"Z\"'), "
            "COALESCE(to_char(last_unlocked_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS\"Z\"'), '') "
            "FROM password_vault WHERE user_id = $1 ORDER BY vault_id ASC LIMIT 1",
            1, nullptr, params, nullptr, nullptr, 0);
        if (PQresultStatus(res) == PGRES_TUPLES_OK && PQntuples(res) > 0) {
            VaultRecord v;
            v.vault_id = std::stoi(PQgetvalue(res, 0, 0));
            v.user_id = std::stoi(PQgetvalue(res, 0, 1));
            v.vault_name = PQgetvalue(res, 0, 2);
            v.created_at = PQgetvalue(res, 0, 3);
            v.last_unlocked_at = PQgetvalue(res, 0, 4);
            PQclear(res);
            return v;
        }
        PQclear(res);
        return std::nullopt;
    }
#endif
    for (const auto& v : vaults_) {
        if (v.user_id == user_id) return v;
    }
    return std::nullopt;
}

int Database::CreateVault(int user_id, const std::string& vault_name) {
    std::lock_guard<std::mutex> lock(db_mutex_);
#if defined(HAVE_LIBPQ)
    if (EnsurePgConnection()) {
        std::string uid = std::to_string(user_id);
        const char* params[2] = { uid.c_str(), vault_name.c_str() };
        PGresult* res = PQexecParams(pg_conn_,
            "INSERT INTO password_vault (user_id, vault_name) VALUES ($1, $2) RETURNING vault_id",
            2, nullptr, params, nullptr, nullptr, 0);
        int vid = 0;
        if (PQresultStatus(res) == PGRES_TUPLES_OK && PQntuples(res) > 0) {
            vid = std::stoi(PQgetvalue(res, 0, 0));
        }
        PQclear(res);
        return vid;
    }
#endif
    VaultRecord v;
    v.vault_id = next_vault_id_++;
    v.user_id = user_id;
    v.vault_name = vault_name;
    v.created_at = CurrentTimestamp();
    vaults_.push_back(v);
    return v.vault_id;
}

int Database::AddVaultEntry(const VaultEntryRecord& entry) {
    std::lock_guard<std::mutex> lock(db_mutex_);
#if defined(HAVE_LIBPQ)
    if (EnsurePgConnection()) {
        std::string vid = std::to_string(entry.vault_id);
        const char* params[8] = {
            vid.c_str(),
            entry.website_name.c_str(),
            entry.website_url.c_str(),
            entry.username.c_str(),
            entry.encrypted_password.c_str(),
            entry.encryption_nonce.c_str(),
            entry.authentication_tag.c_str(),
            entry.kdf_salt.c_str()
        };
        PGresult* res = PQexecParams(pg_conn_,
            "INSERT INTO vault_entries (vault_id, website_name, website_url, username, encrypted_password, encryption_nonce, authentication_tag, kdf_salt) "
            "VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING entry_id",
            8, nullptr, params, nullptr, nullptr, 0);
        int eid = 0;
        if (PQresultStatus(res) == PGRES_TUPLES_OK && PQntuples(res) > 0) {
            eid = std::stoi(PQgetvalue(res, 0, 0));
        }
        PQclear(res);
        return eid;
    }
#endif
    VaultEntryRecord e = entry;
    e.entry_id = next_entry_id_++;
    e.created_at = CurrentTimestamp();
    e.updated_at = CurrentTimestamp();
    vault_entries_.push_back(e);
    return e.entry_id;
}

std::vector<VaultEntryRecord> Database::GetVaultEntries(int vault_id) {
    std::lock_guard<std::mutex> lock(db_mutex_);
    std::vector<VaultEntryRecord> res_list;
#if defined(HAVE_LIBPQ)
    if (EnsurePgConnection()) {
        std::string vid = std::to_string(vault_id);
        const char* params[1] = { vid.c_str() };
        PGresult* res = PQexecParams(pg_conn_,
            "SELECT entry_id, vault_id, website_name, COALESCE(website_url, ''), username, encrypted_password, "
            "encryption_nonce, authentication_tag, kdf_salt, "
            "to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS\"Z\"'), "
            "to_char(updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS\"Z\"') "
            "FROM vault_entries WHERE vault_id = $1 ORDER BY entry_id DESC",
            1, nullptr, params, nullptr, nullptr, 0);
        if (PQresultStatus(res) == PGRES_TUPLES_OK) {
            int rows = PQntuples(res);
            for (int i = 0; i < rows; ++i) {
                VaultEntryRecord e;
                e.entry_id = std::stoi(PQgetvalue(res, i, 0));
                e.vault_id = std::stoi(PQgetvalue(res, i, 1));
                e.website_name = PQgetvalue(res, i, 2);
                e.website_url = PQgetvalue(res, i, 3);
                e.username = PQgetvalue(res, i, 4);
                e.encrypted_password = PQgetvalue(res, i, 5);
                e.encryption_nonce = PQgetvalue(res, i, 6);
                e.authentication_tag = PQgetvalue(res, i, 7);
                e.kdf_salt = PQgetvalue(res, i, 8);
                e.created_at = PQgetvalue(res, i, 9);
                e.updated_at = PQgetvalue(res, i, 10);
                res_list.push_back(e);
            }
        }
        PQclear(res);
        return res_list;
    }
#endif
    for (const auto& e : vault_entries_) {
        if (e.vault_id == vault_id) res_list.push_back(e);
    }
    return res_list;
}

bool Database::UpdateVaultEntry(int entry_id, const std::string& website_name, const std::string& website_url, const std::string& username, const std::string& enc_pwd, const std::string& nonce, const std::string& tag, const std::string& salt) {
    std::lock_guard<std::mutex> lock(db_mutex_);
#if defined(HAVE_LIBPQ)
    if (EnsurePgConnection()) {
        std::string eid = std::to_string(entry_id);
        const char* params[8] = {
            website_name.c_str(), website_url.c_str(), username.c_str(),
            enc_pwd.c_str(), nonce.c_str(), tag.c_str(), salt.c_str(), eid.c_str()
        };
        PGresult* res = PQexecParams(pg_conn_,
            "UPDATE vault_entries SET website_name=$1, website_url=$2, username=$3, encrypted_password=$4, "
            "encryption_nonce=$5, authentication_tag=$6, kdf_salt=$7, updated_at=CURRENT_TIMESTAMP WHERE entry_id=$8",
            8, nullptr, params, nullptr, nullptr, 0);
        bool ok = (PQresultStatus(res) == PGRES_COMMAND_OK && std::stoi(PQcmdTuples(res)) > 0);
        PQclear(res);
        return ok;
    }
#endif
    for (auto& e : vault_entries_) {
        if (e.entry_id == entry_id) {
            e.website_name = website_name;
            e.website_url = website_url;
            e.username = username;
            e.encrypted_password = enc_pwd;
            e.encryption_nonce = nonce;
            e.authentication_tag = tag;
            e.kdf_salt = salt;
            e.updated_at = CurrentTimestamp();
            return true;
        }
    }
    return false;
}

bool Database::DeleteVaultEntry(int entry_id) {
    std::lock_guard<std::mutex> lock(db_mutex_);
#if defined(HAVE_LIBPQ)
    if (EnsurePgConnection()) {
        std::string eid = std::to_string(entry_id);
        const char* params[1] = { eid.c_str() };
        PGresult* res = PQexecParams(pg_conn_,
            "DELETE FROM vault_entries WHERE entry_id = $1",
            1, nullptr, params, nullptr, nullptr, 0);
        bool ok = (PQresultStatus(res) == PGRES_COMMAND_OK && std::stoi(PQcmdTuples(res)) > 0);
        PQclear(res);
        return ok;
    }
#endif
    auto it = std::remove_if(vault_entries_.begin(), vault_entries_.end(), [&](const VaultEntryRecord& e) {
        return e.entry_id == entry_id;
    });
    if (it != vault_entries_.end()) {
        vault_entries_.erase(it, vault_entries_.end());
        return true;
    }
    return false;
}

int Database::AddPhishingScan(int user_id, const std::string& type, const std::string& content, int score, const std::string& classification) {
    std::lock_guard<std::mutex> lock(db_mutex_);
#if defined(HAVE_LIBPQ)
    if (EnsurePgConnection()) {
        std::string uid = std::to_string(user_id);
        std::string sc = std::to_string(score);
        const char* params[5] = { uid.c_str(), type.c_str(), content.c_str(), sc.c_str(), classification.c_str() };
        PGresult* res = PQexecParams(pg_conn_,
            "INSERT INTO phishing_scans (user_id, submitted_content_type, submitted_content, risk_score, classification) "
            "VALUES ($1, $2, $3, $4, $5) RETURNING scan_id",
            5, nullptr, params, nullptr, nullptr, 0);
        int sid = 0;
        if (PQresultStatus(res) == PGRES_TUPLES_OK && PQntuples(res) > 0) {
            sid = std::stoi(PQgetvalue(res, 0, 0));
        } else {
            std::cerr << "[PostgreSQL Error] AddPhishingScan: " << PQerrorMessage(pg_conn_) << "\n";
        }
        PQclear(res);
        return sid;
    }
#endif
    PhishingScanRecord r;
    r.scan_id = next_scan_id_++;
    r.user_id = user_id;
    r.submitted_content_type = type;
    r.submitted_content = content;
    r.risk_score = score;
    r.classification = classification;
    r.scan_date = CurrentTimestamp();
    phishing_scans_.push_back(r);
    return r.scan_id;
}

std::vector<PhishingScanRecord> Database::GetPhishingScans(int user_id, int limit) {
    std::lock_guard<std::mutex> lock(db_mutex_);
    std::vector<PhishingScanRecord> list;
#if defined(HAVE_LIBPQ)
    if (EnsurePgConnection()) {
        std::string uid = std::to_string(user_id);
        std::string lim = std::to_string(limit);
        const char* params[2] = { uid.c_str(), lim.c_str() };
        PGresult* res = PQexecParams(pg_conn_,
            "SELECT scan_id, COALESCE(user_id, 1), submitted_content_type, submitted_content, risk_score, classification, "
            "to_char(scan_date AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS\"Z\"') "
            "FROM phishing_scans WHERE ($1 = 0 OR user_id = $1) ORDER BY scan_date DESC, scan_id DESC LIMIT $2",
            2, nullptr, params, nullptr, nullptr, 0);
        if (PQresultStatus(res) == PGRES_TUPLES_OK) {
            int rows = PQntuples(res);
            for (int i = 0; i < rows; ++i) {
                PhishingScanRecord r;
                r.scan_id = std::stoi(PQgetvalue(res, i, 0));
                r.user_id = std::stoi(PQgetvalue(res, i, 1));
                r.submitted_content_type = PQgetvalue(res, i, 2);
                r.submitted_content = PQgetvalue(res, i, 3);
                r.risk_score = std::stoi(PQgetvalue(res, i, 4));
                r.classification = PQgetvalue(res, i, 5);
                r.scan_date = PQgetvalue(res, i, 6);
                list.push_back(r);
            }
        }
        PQclear(res);
        return list;
    }
#endif
    for (auto it = phishing_scans_.rbegin(); it != phishing_scans_.rend(); ++it) {
        if (it->user_id == user_id || user_id == 0) {
            list.push_back(*it);
            if (static_cast<int>(list.size()) >= limit) break;
        }
    }
    return list;
}

bool Database::DeletePhishingScan(int scan_id, int user_id) {
    std::lock_guard<std::mutex> lock(db_mutex_);
#if defined(HAVE_LIBPQ)
    if (EnsurePgConnection()) {
        std::string sid = std::to_string(scan_id);
        std::string uid = std::to_string(user_id);
        const char* params[2] = { sid.c_str(), uid.c_str() };
        PGresult* res = PQexecParams(pg_conn_,
            "DELETE FROM phishing_scans WHERE scan_id = $1 AND ($2 = 0 OR user_id = $2)",
            2, nullptr, params, nullptr, nullptr, 0);
        bool ok = (PQresultStatus(res) == PGRES_COMMAND_OK && std::stoi(PQcmdTuples(res)) > 0);
        PQclear(res);
        return ok;
    }
#endif
    auto it = std::remove_if(phishing_scans_.begin(), phishing_scans_.end(), [&](const PhishingScanRecord& s) {
        return s.scan_id == scan_id && (s.user_id == user_id || user_id == 0);
    });
    if (it != phishing_scans_.end()) {
        phishing_scans_.erase(it, phishing_scans_.end());
        return true;
    }
    return false;
}

int Database::ClearPhishingScans(int user_id) {
    std::lock_guard<std::mutex> lock(db_mutex_);
#if defined(HAVE_LIBPQ)
    if (EnsurePgConnection()) {
        std::string uid = std::to_string(user_id);
        const char* params[1] = { uid.c_str() };
        PGresult* res = PQexecParams(pg_conn_,
            "DELETE FROM phishing_scans WHERE ($1 = 0 OR user_id = $1)",
            1, nullptr, params, nullptr, nullptr, 0);
        int deleted = 0;
        if (PQresultStatus(res) == PGRES_COMMAND_OK) {
            deleted = std::stoi(PQcmdTuples(res));
        }
        PQclear(res);
        return deleted;
    }
#endif
    int count = 0;
    auto it = std::remove_if(phishing_scans_.begin(), phishing_scans_.end(), [&](const PhishingScanRecord& s) {
        if (s.user_id == user_id || user_id == 0) { count++; return true; }
        return false;
    });
    phishing_scans_.erase(it, phishing_scans_.end());
    return count;
}

int Database::AddPasswordAnalysis(int user_id, int score, const std::string& level) {
    std::lock_guard<std::mutex> lock(db_mutex_);
#if defined(HAVE_LIBPQ)
    if (EnsurePgConnection()) {
        std::string uid = std::to_string(user_id);
        std::string sc = std::to_string(score);
        const char* params[3] = { uid.c_str(), sc.c_str(), level.c_str() };
        PGresult* res = PQexecParams(pg_conn_,
            "INSERT INTO password_analysis (user_id, strength_score, strength_level) VALUES ($1, $2, $3) RETURNING analysis_id",
            3, nullptr, params, nullptr, nullptr, 0);
        int aid = 0;
        if (PQresultStatus(res) == PGRES_TUPLES_OK && PQntuples(res) > 0) {
            aid = std::stoi(PQgetvalue(res, 0, 0));
        }
        PQclear(res);
        return aid;
    }
#endif
    PasswordAnalysisRecord r;
    r.analysis_id = next_analysis_id_++;
    r.user_id = user_id;
    r.strength_score = score;
    r.strength_level = level;
    r.analysis_date = CurrentTimestamp();
    password_analyses_.push_back(r);
    return r.analysis_id;
}

std::vector<SecurityReportRecord> Database::GetSecurityReports(int user_id) {
    std::lock_guard<std::mutex> lock(db_mutex_);
    std::vector<SecurityReportRecord> list;
#if defined(HAVE_LIBPQ)
    if (EnsurePgConnection()) {
        std::string uid = std::to_string(user_id);
        const char* params[1] = { uid.c_str() };
        PGresult* res = PQexecParams(pg_conn_,
            "SELECT report_id, COALESCE(user_id, 1), report_type, report_summary, "
            "to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS\"Z\"') "
            "FROM security_reports WHERE ($1 = 0 OR user_id = $1) ORDER BY created_at DESC, report_id DESC",
            1, nullptr, params, nullptr, nullptr, 0);
        if (PQresultStatus(res) == PGRES_TUPLES_OK) {
            int rows = PQntuples(res);
            for (int i = 0; i < rows; ++i) {
                SecurityReportRecord r;
                r.report_id = std::stoi(PQgetvalue(res, i, 0));
                r.user_id = std::stoi(PQgetvalue(res, i, 1));
                r.report_type = PQgetvalue(res, i, 2);
                r.report_summary = PQgetvalue(res, i, 3);
                r.created_at = PQgetvalue(res, i, 4);
                list.push_back(r);
            }
        }
        PQclear(res);
        return list;
    }
#endif
    for (auto it = security_reports_.rbegin(); it != security_reports_.rend(); ++it) {
        if (it->user_id == user_id || user_id == 0) list.push_back(*it);
    }
    return list;
}

int Database::AddSecurityReport(int user_id, const std::string& type, const std::string& summary) {
    std::lock_guard<std::mutex> lock(db_mutex_);
#if defined(HAVE_LIBPQ)
    if (EnsurePgConnection()) {
        std::string uid = std::to_string(user_id);
        const char* params[3] = { uid.c_str(), type.c_str(), summary.c_str() };
        PGresult* res = PQexecParams(pg_conn_,
            "INSERT INTO security_reports (user_id, report_type, report_summary) VALUES ($1, $2, $3) RETURNING report_id",
            3, nullptr, params, nullptr, nullptr, 0);
        int rid = 0;
        if (PQresultStatus(res) == PGRES_TUPLES_OK && PQntuples(res) > 0) {
            rid = std::stoi(PQgetvalue(res, 0, 0));
        }
        PQclear(res);
        return rid;
    }
#endif
    SecurityReportRecord r;
    r.report_id = next_report_id_++;
    r.user_id = user_id;
    r.report_type = type;
    r.report_summary = summary;
    r.created_at = CurrentTimestamp();
    security_reports_.push_back(r);
    return r.report_id;
}

std::vector<ActivityLogRecord> Database::GetActivityLogs(int user_id, int limit) {
    std::lock_guard<std::mutex> lock(db_mutex_);
    std::vector<ActivityLogRecord> list;
#if defined(HAVE_LIBPQ)
    if (EnsurePgConnection()) {
        std::string uid = std::to_string(user_id);
        std::string lim = std::to_string(limit);
        const char* params[2] = { uid.c_str(), lim.c_str() };
        PGresult* res = PQexecParams(pg_conn_,
            "SELECT activity_id, COALESCE(user_id, 1), activity_type, activity_description, "
            "to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS\"Z\"') "
            "FROM activity_logs WHERE ($1 = 0 OR user_id = $1) ORDER BY created_at DESC, activity_id DESC LIMIT $2",
            2, nullptr, params, nullptr, nullptr, 0);
        if (PQresultStatus(res) == PGRES_TUPLES_OK) {
            int rows = PQntuples(res);
            for (int i = 0; i < rows; ++i) {
                ActivityLogRecord r;
                r.activity_id = std::stoi(PQgetvalue(res, i, 0));
                r.user_id = std::stoi(PQgetvalue(res, i, 1));
                r.activity_type = PQgetvalue(res, i, 2);
                r.activity_description = PQgetvalue(res, i, 3);
                r.created_at = PQgetvalue(res, i, 4);
                list.push_back(r);
            }
        }
        PQclear(res);
        return list;
    }
#endif
    for (auto it = activity_logs_.rbegin(); it != activity_logs_.rend(); ++it) {
        if (it->user_id == user_id || user_id == 0) {
            list.push_back(*it);
            if (static_cast<int>(list.size()) >= limit) break;
        }
    }
    return list;
}

void Database::LogActivity(int user_id, const std::string& type, const std::string& description) {
    std::lock_guard<std::mutex> lock(db_mutex_);
#if defined(HAVE_LIBPQ)
    if (EnsurePgConnection()) {
        std::string uid = std::to_string(user_id);
        const char* params[3] = { uid.c_str(), type.c_str(), description.c_str() };
        PGresult* res = PQexecParams(pg_conn_,
            "INSERT INTO activity_logs (user_id, activity_type, activity_description) VALUES ($1, $2, $3)",
            3, nullptr, params, nullptr, nullptr, 0);
        PQclear(res);
        return;
    }
#endif
    ActivityLogRecord r;
    r.activity_id = next_activity_id_++;
    r.user_id = user_id;
    r.activity_type = type;
    r.activity_description = description;
    r.created_at = CurrentTimestamp();
    activity_logs_.push_back(r);
}

void Database::LogCryptoOperation(int user_id, const std::string& type, const std::string& algorithm, const std::string& status) {
    std::lock_guard<std::mutex> lock(db_mutex_);
#if defined(HAVE_LIBPQ)
    if (EnsurePgConnection()) {
        std::string uid = std::to_string(user_id);
        const char* params[4] = { uid.c_str(), type.c_str(), algorithm.c_str(), status.c_str() };
        PGresult* res = PQexecParams(pg_conn_,
            "INSERT INTO cryptography_operations (user_id, operation_type, algorithm_name, operation_status) VALUES ($1, $2, $3, $4)",
            4, nullptr, params, nullptr, nullptr, 0);
        PQclear(res);
        return;
    }
#endif
    CryptoOperationRecord r;
    r.operation_id = next_crypto_op_id_++;
    r.user_id = user_id;
    r.operation_type = type;
    r.algorithm_name = algorithm;
    r.operation_status = status;
    r.created_at = CurrentTimestamp();
    crypto_ops_.push_back(r);
}

DashboardStats Database::GetDashboardStats(int user_id) {
    std::lock_guard<std::mutex> lock(db_mutex_);
    DashboardStats s;
#if defined(HAVE_LIBPQ)
    if (EnsurePgConnection()) {
        std::string uid = std::to_string(user_id);
        const char* params[1] = { uid.c_str() };

        PGresult* res1 = PQexecParams(pg_conn_,
            "SELECT COUNT(*), "
            "COUNT(*) FILTER (WHERE classification = 'safe'), "
            "COUNT(*) FILTER (WHERE classification <> 'safe') "
            "FROM phishing_scans WHERE ($1 = 0 OR user_id = $1)",
            1, nullptr, params, nullptr, nullptr, 0);
        if (PQresultStatus(res1) == PGRES_TUPLES_OK && PQntuples(res1) > 0) {
            s.total_scans = std::stoi(PQgetvalue(res1, 0, 0));
            s.safe_urls = std::stoi(PQgetvalue(res1, 0, 1));
            s.suspicious_urls = std::stoi(PQgetvalue(res1, 0, 2));
        }
        PQclear(res1);

        PGresult* res2 = PQexecParams(pg_conn_,
            "SELECT COUNT(*) FROM password_analysis WHERE ($1 = 0 OR user_id = $1)",
            1, nullptr, params, nullptr, nullptr, 0);
        if (PQresultStatus(res2) == PGRES_TUPLES_OK && PQntuples(res2) > 0) {
            s.passwords_analyzed = std::stoi(PQgetvalue(res2, 0, 0));
        }
        PQclear(res2);

        PGresult* res3 = PQexecParams(pg_conn_,
            "SELECT COUNT(*) FROM vault_entries e "
            "INNER JOIN password_vault v ON e.vault_id = v.vault_id "
            "WHERE ($1 = 0 OR v.user_id = $1)",
            1, nullptr, params, nullptr, nullptr, 0);
        if (PQresultStatus(res3) == PGRES_TUPLES_OK && PQntuples(res3) > 0) {
            s.encrypted_vault_entries = std::stoi(PQgetvalue(res3, 0, 0));
        }
        PQclear(res3);
        return s;
    }
#endif
    for (const auto& scan : phishing_scans_) {
        if (scan.user_id == user_id || user_id == 0) {
            s.total_scans++;
            if (scan.classification == "safe") s.safe_urls++;
            else s.suspicious_urls++;
        }
    }
    for (const auto& pa : password_analyses_) {
        if (pa.user_id == user_id || user_id == 0) s.passwords_analyzed++;
    }
    for (const auto& e : vault_entries_) {
        (void)e;
        s.encrypted_vault_entries++;
    }
    return s;
}

} // namespace CyberShield
