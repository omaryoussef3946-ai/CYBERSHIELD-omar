#ifndef HTTPLIB_H
#define HTTPLIB_H

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#pragma comment(lib, "ws2_32.lib")
typedef SOCKET socket_t;
#define INVALID_SOCKET_VALUE INVALID_SOCKET
#define CLOSE_SOCKET(s) closesocket(s)
#else
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <netdb.h>
typedef int socket_t;
#define INVALID_SOCKET_VALUE (-1)
#define CLOSE_SOCKET(s) close(s)
#endif

#include <string>
#include <vector>
#include <map>
#include <functional>
#include <regex>
#include <thread>
#include <fstream>
#include <sstream>
#include <iostream>
#include <algorithm>
#include <mutex>
#include <atomic>

namespace httplib {

struct Request {
    std::string method;
    std::string path;
    std::string body;
    std::smatch matches;
    std::multimap<std::string, std::string> headers;
    std::multimap<std::string, std::string> params;

    bool has_header(const std::string& key) const {
        for (const auto& kv : headers) {
            std::string k1 = kv.first, k2 = key;
            std::transform(k1.begin(), k1.end(), k1.begin(), ::tolower);
            std::transform(k2.begin(), k2.end(), k2.begin(), ::tolower);
            if (k1 == k2) return true;
        }
        return false;
    }

    std::string get_header_value(const std::string& key) const {
        for (const auto& kv : headers) {
            std::string k1 = kv.first, k2 = key;
            std::transform(k1.begin(), k1.end(), k1.begin(), ::tolower);
            std::transform(k2.begin(), k2.end(), k2.begin(), ::tolower);
            if (k1 == k2) return kv.second;
        }
        return "";
    }

    bool has_param(const std::string& key) const {
        return params.find(key) != params.end();
    }

    std::string get_param_value(const std::string& key) const {
        auto it = params.find(key);
        return (it != params.end()) ? it->second : "";
    }
};

struct Response {
    int status{200};
    std::multimap<std::string, std::string> headers;
    std::string body;

    void set_header(const std::string& key, const std::string& val) {
        headers.insert({key, val});
    }

    void set_content(const std::string& s, const std::string& content_type) {
        body = s;
        set_header("Content-Type", content_type);
    }
};

class Server {
public:
    using Handler = std::function<void(const Request&, Response&)>;

    struct Route {
        std::string method;
        std::regex pattern;
        Handler handler;
    };

    Server() {
#ifdef _WIN32
        WSADATA wsaData;
        WSAStartup(MAKEWORD(2, 2), &wsaData);
#endif
    }

    ~Server() {
        stop();
#ifdef _WIN32
        WSACleanup();
#endif
    }

    void Get(const std::string& pattern, Handler handler) {
        add_route("GET", pattern, handler);
    }

    void Post(const std::string& pattern, Handler handler) {
        add_route("POST", pattern, handler);
    }

    void Put(const std::string& pattern, Handler handler) {
        add_route("PUT", pattern, handler);
    }

    void Delete(const std::string& pattern, Handler handler) {
        add_route("DELETE", pattern, handler);
    }

    void Options(const std::string& pattern, Handler handler) {
        add_route("OPTIONS", pattern, handler);
    }

    void set_mount_point(const std::string& mount, const std::string& dir) {
        mount_point_ = mount;
        mount_dir_ = dir;
    }

    void stop() {
        is_running_ = false;
        if (server_sock_ != INVALID_SOCKET_VALUE) {
            CLOSE_SOCKET(server_sock_);
            server_sock_ = INVALID_SOCKET_VALUE;
        }
    }

    bool listen(const std::string& host, int port) {
        server_sock_ = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (server_sock_ == INVALID_SOCKET_VALUE) {
            return false;
        }

        int opt = 1;
        setsockopt(server_sock_, SOL_SOCKET, SO_REUSEADDR, (const char*)&opt, sizeof(opt));

        sockaddr_in server_addr{};
        server_addr.sin_family = AF_INET;
        server_addr.sin_port = htons(static_cast<u_short>(port));
        if (host == "0.0.0.0" || host.empty()) {
            server_addr.sin_addr.s_addr = INADDR_ANY;
        } else {
            inet_pton(AF_INET, host.c_str(), &server_addr.sin_addr);
        }

        if (bind(server_sock_, (sockaddr*)&server_addr, sizeof(server_addr)) != 0) {
            CLOSE_SOCKET(server_sock_);
            server_sock_ = INVALID_SOCKET_VALUE;
            return false;
        }

        if (::listen(server_sock_, SOMAXCONN) != 0) {
            CLOSE_SOCKET(server_sock_);
            server_sock_ = INVALID_SOCKET_VALUE;
            return false;
        }

        is_running_ = true;

        while (is_running_) {
            sockaddr_in client_addr{};
            int client_addr_len = sizeof(client_addr);
            socket_t client_sock = accept(server_sock_, (sockaddr*)&client_addr, &client_addr_len);
            if (client_sock == INVALID_SOCKET_VALUE) {
                if (!is_running_) break;
                continue;
            }

            std::thread([this, client_sock]() {
                this->handle_client(client_sock);
            }).detach();
        }

        return true;
    }

private:
    std::vector<Route> routes_;
    std::string mount_point_;
    std::string mount_dir_;
    socket_t server_sock_{INVALID_SOCKET_VALUE};
    std::atomic<bool> is_running_{false};

    void add_route(const std::string& method, const std::string& pattern, Handler handler) {
        routes_.push_back({method, std::regex(pattern), handler});
    }

    std::string get_mime_type(const std::string& path) {
        if (path.rfind(".html") != std::string::npos) return "text/html; charset=utf-8";
        if (path.rfind(".css") != std::string::npos) return "text/css";
        if (path.rfind(".js") != std::string::npos) return "application/javascript";
        if (path.rfind(".json") != std::string::npos) return "application/json";
        if (path.rfind(".png") != std::string::npos) return "image/png";
        if (path.rfind(".jpg") != std::string::npos || path.rfind(".jpeg") != std::string::npos) return "image/jpeg";
        if (path.rfind(".svg") != std::string::npos) return "image/svg+xml";
        if (path.rfind(".ico") != std::string::npos) return "image/x-icon";
        return "text/plain";
    }

    void handle_client(socket_t sock) {
#ifdef _WIN32
        DWORD timeout_ms = 3000;
        setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (const char*)&timeout_ms, sizeof(timeout_ms));
        setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, (const char*)&timeout_ms, sizeof(timeout_ms));
#endif
        char buffer[8192];
        std::string raw_req;
        int bytes_read = 0;

        while ((bytes_read = recv(sock, buffer, sizeof(buffer) - 1, 0)) > 0) {
            buffer[bytes_read] = '\0';
            raw_req.append(buffer, bytes_read);
            if (raw_req.find("\r\n\r\n") != std::string::npos) {
                break;
            }
        }

        if (raw_req.empty()) {
            CLOSE_SOCKET(sock);
            return;
        }

        size_t header_end = raw_req.find("\r\n\r\n");
        std::string header_part = raw_req.substr(0, header_end);
        std::string body_part = (header_end != std::string::npos) ? raw_req.substr(header_end + 4) : "";

        std::istringstream stream(header_part);
        std::string request_line;
        if (!std::getline(stream, request_line)) {
            CLOSE_SOCKET(sock);
            return;
        }

        if (!request_line.empty() && request_line.back() == '\r') {
            request_line.pop_back();
        }

        std::istringstream req_line_stream(request_line);
        Request req;
        std::string full_path;
        std::string http_version;
        req_line_stream >> req.method >> full_path >> http_version;

        // Parse query params
        size_t query_pos = full_path.find('?');
        if (query_pos != std::string::npos) {
            req.path = full_path.substr(0, query_pos);
            std::string q = full_path.substr(query_pos + 1);
            std::istringstream q_stream(q);
            std::string pair;
            while (std::getline(q_stream, pair, '&')) {
                size_t eq = pair.find('=');
                if (eq != std::string::npos) {
                    req.params.insert({pair.substr(0, eq), pair.substr(eq + 1)});
                } else {
                    req.params.insert({pair, ""});
                }
            }
        } else {
            req.path = full_path;
        }

        // Parse headers
        std::string line;
        size_t content_length = 0;
        while (std::getline(stream, line)) {
            if (!line.empty() && line.back() == '\r') line.pop_back();
            if (line.empty()) continue;
            size_t colon = line.find(':');
            if (colon != std::string::npos) {
                std::string k = line.substr(0, colon);
                std::string v = line.substr(colon + 1);
                while (!v.empty() && v.front() == ' ') v.erase(v.begin());
                req.headers.insert({k, v});
                std::string k_lower = k;
                std::transform(k_lower.begin(), k_lower.end(), k_lower.begin(), ::tolower);
                if (k_lower == "content-length") {
                    try { content_length = std::stoul(v); } catch (...) {}
                }
            }
        }

        // Read remaining body if content-length specified
        while (body_part.size() < content_length) {
            int n = recv(sock, buffer, sizeof(buffer) - 1, 0);
            if (n <= 0) break;
            buffer[n] = '\0';
            body_part.append(buffer, n);
        }
        req.body = body_part;

        Response res;

        // Match routes
        bool matched = false;
        for (const auto& r : routes_) {
            if (r.method == req.method && std::regex_match(req.path, req.matches, r.pattern)) {
                matched = true;
                r.handler(req, res);
                break;
            }
        }

        // If no route matched, check static mount point
        if (!matched && !mount_dir_.empty() && (req.method == "GET" || req.method == "HEAD")) {
            std::string rel_path = req.path;
            if (rel_path == "/" || rel_path.empty()) {
                rel_path = "/index.html";
            }
            std::string file_path = mount_dir_ + rel_path;
            std::ifstream file(file_path, std::ios::binary);
            if (file.is_open()) {
                matched = true;
                std::stringstream buffer_ss;
                buffer_ss << file.rdbuf();
                res.status = 200;
                res.set_content(buffer_ss.str(), get_mime_type(file_path));
            }
        }

        if (!matched) {
            res.status = 404;
            res.set_content("{\"error\":\"Not Found\"}", "application/json");
        }

        // Send HTTP Response
        std::stringstream resp_ss;
        resp_ss << "HTTP/1.1 " << res.status << " ";
        switch (res.status) {
            case 200: resp_ss << "OK\r\n"; break;
            case 204: resp_ss << "No Content\r\n"; break;
            case 400: resp_ss << "Bad Request\r\n"; break;
            case 401: resp_ss << "Unauthorized\r\n"; break;
            case 403: resp_ss << "Forbidden\r\n"; break;
            case 404: resp_ss << "Not Found\r\n"; break;
            case 500: resp_ss << "Internal Server Error\r\n"; break;
            default: resp_ss << "Response\r\n"; break;
        }

        for (const auto& kv : res.headers) {
            resp_ss << kv.first << ": " << kv.second << "\r\n";
        }
        resp_ss << "Content-Length: " << res.body.size() << "\r\n";
        resp_ss << "Connection: close\r\n\r\n";
        resp_ss << res.body;

        std::string resp_str = resp_ss.str();
        send(sock, resp_str.data(), static_cast<int>(resp_str.size()), 0);
#ifdef _WIN32
        shutdown(sock, SD_BOTH);
#else
        shutdown(sock, SHUT_RDWR);
#endif
        CLOSE_SOCKET(sock);
    }
};

} // namespace httplib

#endif // HTTPLIB_H
