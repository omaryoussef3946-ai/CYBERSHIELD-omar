#include "database.h"
#include "routes.h"
#include <iostream>
#include <fstream>
#include <map>
#include <string>
#include <cstdlib>
#include <filesystem>

#if __has_include(<httplib.h>)
#include <httplib.h>
#else
#include "include/httplib.h"
#endif

static std::map<std::string, std::string> LoadEnvFile() {
    std::map<std::string, std::string> env;
    std::vector<std::string> candidates = {".env", "../.env", "../config/.env", "config/.env"};
    for (const auto& path : candidates) {
        if (!std::filesystem::exists(path)) continue;
        std::ifstream f(path);
        std::string line;
        while (std::getline(f, line)) {
            if (line.empty() || line[0] == '#') continue;
            size_t eq = line.find('=');
            if (eq == std::string::npos) continue;
            std::string k = line.substr(0, eq);
            std::string v = line.substr(eq + 1);
            while (!v.empty() && (v.back() == '\r' || v.back() == '\n' || v.back() == ' ')) v.pop_back();
            env[k] = v;
        }
        break;
    }
    return env;
}

int main(int argc, char* argv[]) {
    int port = 8080;
    std::string host = "0.0.0.0";

    auto env_file = LoadEnvFile();

    std::string frontend_dir = "../frontend";
    if (!std::filesystem::exists(frontend_dir)) {
        if (std::filesystem::exists("frontend")) {
            frontend_dir = "frontend";
        } else if (argc > 0 && argv[0]) {
            std::filesystem::path exe_dir = std::filesystem::path(argv[0]).parent_path();
            if (std::filesystem::exists(exe_dir / "../frontend")) {
                frontend_dir = (exe_dir / "../frontend").string();
            }
        }
    }

    if (const char* env_p = std::getenv("PORT")) {
        port = std::stoi(env_p);
    } else if (env_file.count("PORT")) {
        port = std::stoi(env_file["PORT"]);
    }
    if (const char* env_h = std::getenv("HOST")) {
        host = env_h;
    } else if (env_file.count("HOST")) {
        host = env_file["HOST"];
    }

    std::cout << "========================================================\n";
    std::cout << "  CYBERSHIELD\n";
    std::cout << "  Advanced Cybersecurity & Cryptography Management System\n";
    std::cout << "========================================================\n";

    std::string db_host = env_file.count("DB_HOST") ? env_file["DB_HOST"] : "localhost";
    std::string db_port = env_file.count("DB_PORT") ? env_file["DB_PORT"] : "5432";
    std::string db_name = env_file.count("DB_NAME") ? env_file["DB_NAME"] : "cybershield_db";
    std::string db_user = env_file.count("DB_USER") ? env_file["DB_USER"] : "postgres";
    std::string db_pass = env_file.count("DB_PASSWORD") ? env_file["DB_PASSWORD"] : "postgres";

    std::string conn_str = "host=" + db_host + " port=" + db_port + " dbname=" + db_name +
                           " user=" + db_user + " password=" + db_pass;
    if (const char* env_db = std::getenv("DATABASE_URL")) {
        conn_str = env_db;
    }

    CyberShield::Database::Instance().Connect(conn_str);

    httplib::Server svr;
    CyberShield::ApiRouter::RegisterRoutes(svr, frontend_dir);

    std::cout << "[CyberShield Server] Frontend directory: " << frontend_dir << "\n";
    std::cout << "[CyberShield Server] REST API & UI active on http://localhost:" << port << "\n";
    std::cout << "[CyberShield Server] Press Ctrl+C to terminate.\n";

    if (!svr.listen(host, port)) {
        std::cerr << "[Error] Failed to bind server to " << host << ":" << port << "\n";
        return 1;
    }

    return 0;
}
