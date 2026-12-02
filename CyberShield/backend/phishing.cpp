#include "phishing.h"
#include <algorithm>
#include <cctype>
#include <cstring>
#include <regex>
#include <set>
#include <sstream>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winhttp.h>
#include <wincrypt.h>
#pragma comment(lib, "winhttp.lib")
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "crypt32.lib")
#endif

namespace CyberShield {

namespace {

std::string Trim(const std::string& s) {
    size_t start = 0;
    while (start < s.size() && std::isspace(static_cast<unsigned char>(s[start]))) ++start;
    size_t end = s.size();
    while (end > start && std::isspace(static_cast<unsigned char>(s[end - 1]))) --end;
    return s.substr(start, end - start);
}

std::string ToLower(const std::string& str) {
    std::string lower = str;
    std::transform(lower.begin(), lower.end(), lower.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return lower;
}

std::string StripPortFromHost(const std::string& host_with_port) {
    if (!host_with_port.empty() && host_with_port.front() == '[') {
        size_t close_br = host_with_port.find(']');
        if (close_br != std::string::npos) {
            return host_with_port.substr(1, close_br - 1);
        }
    }
    size_t colon = host_with_port.find(':');
    if (colon != std::string::npos) {
        return host_with_port.substr(0, colon);
    }
    return host_with_port;
}

bool EndsWith(const std::string& str, const std::string& suffix) {
    return str.size() >= suffix.size() &&
           str.compare(str.size() - suffix.size(), suffix.size(), suffix) == 0;
}

#ifdef _WIN32
struct WsaGuard {
    WsaGuard() {
        WSADATA wsa;
        WSAStartup(MAKEWORD(2, 2), &wsa);
    }
    ~WsaGuard() { WSACleanup(); }
};

bool IsBlockedIpv4(uint32_t host_order_ip, std::string& reason) {
    uint8_t o1 = static_cast<uint8_t>((host_order_ip >> 24) & 0xFF);
    uint8_t o2 = static_cast<uint8_t>((host_order_ip >> 16) & 0xFF);

    if (o1 == 0) { reason = "Unspecified/this-network IPv4 (0.0.0.0/8)"; return true; }
    if (o1 == 10) { reason = "Private RFC1918 network (10.0.0.0/8)"; return true; }
    if (o1 == 100 && (o2 >= 64 && o2 <= 127)) { reason = "CGNAT shared address space (100.64.0.0/10)"; return true; }
    if (o1 == 127) { reason = "Loopback address (127.0.0.0/8)"; return true; }
    if (o1 == 169 && o2 == 254) { reason = "Link-local / cloud metadata range (169.254.0.0/16)"; return true; }
    if (o1 == 172 && (o2 >= 16 && o2 <= 31)) { reason = "Private RFC1918 network (172.16.0.0/12)"; return true; }
    if (o1 == 192 && o2 == 168) { reason = "Private RFC1918 network (192.168.0.0/16)"; return true; }
    if (o1 == 192 && o2 == 0) { reason = "Reserved IETF protocol assignment (192.0.0.0/16)"; return true; }
    if (o1 == 198 && (o2 == 18 || o2 == 19)) { reason = "Benchmarking reserved range (198.18.0.0/15)"; return true; }
    if (o1 >= 224) { reason = "Multicast or reserved IPv4 range (224.0.0.0/4+)"; return true; }
    return false;
}

bool IsBlockedIpv6(const uint8_t b[16], std::string& reason) {
    bool all_zero = true;
    for (int i = 0; i < 16; ++i) {
        if (b[i] != 0) { all_zero = false; break; }
    }
    if (all_zero) { reason = "Unspecified IPv6 address (::)"; return true; }

    bool is_loopback = true;
    for (int i = 0; i < 15; ++i) {
        if (b[i] != 0) { is_loopback = false; break; }
    }
    if (is_loopback && b[15] == 1) { reason = "IPv6 loopback address (::1)"; return true; }

    // IPv4-mapped IPv6 ::ffff:a.b.c.d
    bool v4_mapped = true;
    for (int i = 0; i < 10; ++i) if (b[i] != 0) { v4_mapped = false; break; }
    if (v4_mapped && b[10] == 0xFF && b[11] == 0xFF) {
        uint32_t v4 = (static_cast<uint32_t>(b[12]) << 24) |
                      (static_cast<uint32_t>(b[13]) << 16) |
                      (static_cast<uint32_t>(b[14]) << 8) |
                      static_cast<uint32_t>(b[15]);
        return IsBlockedIpv4(v4, reason);
    }

    if ((b[0] & 0xFE) == 0xFC) { reason = "Unique local IPv6 address (fc00::/7)"; return true; }
    if (b[0] == 0xFE && (b[1] & 0xC0) == 0x80) { reason = "Link-local IPv6 address (fe80::/10)"; return true; }
    if (b[0] == 0xFF) { reason = "Multicast IPv6 address (ff00::/8)"; return true; }
    return false;
}

std::wstring Utf8ToWide(const std::string& str) {
    if (str.empty()) return L"";
    int len = MultiByteToWideChar(CP_UTF8, 0, str.c_str(), static_cast<int>(str.size()), nullptr, 0);
    std::wstring w(len, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, str.c_str(), static_cast<int>(str.size()), &w[0], len);
    return w;
}

std::string WideToUtf8(const std::wstring& w) {
    if (w.empty()) return "";
    int len = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    std::string s(len, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), static_cast<int>(w.size()), &s[0], len, nullptr, nullptr);
    return s;
}

std::string FormatFileTimeUtc(const FILETIME& ft) {
    SYSTEMTIME st = {};
    if (!FileTimeToSystemTime(&ft, &st)) return "";
    char buf[64];
    std::snprintf(buf, sizeof(buf), "%04u-%02u-%02u %02u:%02u UTC",
                  st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute);
    return std::string(buf);
}
#endif

} // namespace

bool PhishingDetector::ContainsIpAddress(const std::string& host) {
    std::string h = StripPortFromHost(host);
    static const std::regex ip_regex(R"(^(\d{1,3}\.){3}\d{1,3}$)");
    return std::regex_match(h, ip_regex);
}

bool PhishingDetector::IsSuspiciousTld(const std::string& domain) {
    std::string h = ToLower(StripPortFromHost(domain));
    static const std::vector<std::string> risky_tlds = {
        ".xyz", ".top", ".tk", ".ml", ".ga", ".cf", ".gq", ".buzz",
        ".work", ".click", ".link", ".loan", ".vip", ".icu", ".cam",
        ".rest", ".cfd", ".sbs", ".zip", ".mov"
    };
    for (const auto& tld : risky_tlds) {
        if (EndsWith(h, tld)) return true;
    }
    return false;
}

bool PhishingDetector::IsUrlShortener(const std::string& host) {
    std::string h = ToLower(StripPortFromHost(host));
    static const std::set<std::string> shorteners = {
        "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
        "buff.ly", "rb.gy", "cutt.ly", "shorturl.at", "tiny.cc", "rebrand.ly"
    };
    return shorteners.find(h) != shorteners.end();
}

bool PhishingDetector::ContainsBrandSpoofing(const std::string& host, const std::string& path, std::string& matched_brand) {
    static const std::vector<std::string> targets = {
        "paypal", "apple", "google", "microsoft", "amazon", "netflix",
        "chase", "wellsfargo", "bankofamerica", "binance", "coinbase",
        "facebook", "instagram", "whatsapp", "dhl", "fedex", "usps", "steam"
    };
    std::string clean_host = ToLower(StripPortFromHost(host));
    std::string combined = clean_host + "/" + ToLower(path);
    for (const auto& brand : targets) {
        if (combined.find(brand) != std::string::npos) {
            if (clean_host != brand + ".com" &&
                clean_host != "www." + brand + ".com" &&
                !EndsWith(clean_host, "." + brand + ".com") &&
                !EndsWith(clean_host, "." + brand + ".org") &&
                clean_host != brand + ".org") {
                matched_brand = brand;
                return true;
            }
        }
    }
    return false;
}

std::vector<std::string> PhishingDetector::ExtractUrlsFromText(const std::string& text) {
    std::vector<std::string> urls;
    static const std::regex url_regex(R"((https?://[^\s<>"'\)\]]+))", std::regex::icase);
    std::sregex_iterator it(text.begin(), text.end(), url_regex);
    std::sregex_iterator end;
    std::set<std::string> seen;
    for (; it != end; ++it) {
        std::string u = (*it)[1].str();
        while (!u.empty() && (u.back() == '.' || u.back() == ',' || u.back() == ';' || u.back() == '!' || u.back() == '?')) {
            u.pop_back();
        }
        if (!u.empty() && seen.insert(u).second) {
            urls.push_back(u);
        }
    }
    return urls;
}

bool PhishingDetector::ValidateUrlSyntax(const std::string& raw_url, std::string& scheme_out, std::string& host_out, int& port_out, std::string& path_out, std::string& error_out) {
    std::string url = Trim(raw_url);
    if (url.empty()) {
        error_out = "URL cannot be empty.";
        return false;
    }
    if (url.size() > 2048) {
        error_out = "URL exceeds maximum allowed length (2048 characters).";
        return false;
    }
    for (unsigned char c : url) {
        if (c < 0x20 || c == 0x7F || std::isspace(c)) {
            error_out = "Invalid URL syntax: whitespace or control characters are not allowed inside a URL.";
            return false;
        }
    }

    size_t scheme_sep = url.find("://");
    if (scheme_sep == std::string::npos) {
        // Check for scheme:payload like javascript:alert(1) or data:text/html
        size_t colon_pos = url.find(':');
        if (colon_pos != std::string::npos && colon_pos < 20) {
            std::string maybe_scheme = ToLower(url.substr(0, colon_pos));
            if (maybe_scheme != "http" && maybe_scheme != "https") {
                error_out = "Unsupported protocol '" + maybe_scheme + ":'. Only http:// and https:// URLs are allowed.";
                return false;
            }
        }
        error_out = "Invalid URL syntax: URL must start with http:// or https:// (e.g., https://example.com).";
        return false;
    }

    scheme_out = ToLower(url.substr(0, scheme_sep));
    if (scheme_out != "http" && scheme_out != "https") {
        error_out = "Unsupported protocol '" + scheme_out + "://'. Only http:// and https:// URLs are permitted.";
        return false;
    }

    std::string rest = url.substr(scheme_sep + 3);
    if (rest.empty()) {
        error_out = "Invalid URL syntax: missing hostname after protocol.";
        return false;
    }

    size_t slash_pos = rest.find_first_of("/?#");
    std::string authority = (slash_pos == std::string::npos) ? rest : rest.substr(0, slash_pos);
    path_out = (slash_pos == std::string::npos) ? "/" : rest.substr(slash_pos);
    if (path_out.front() != '/') {
        path_out = "/" + path_out;
    }

    // Strip userinfo if present (keep validation aware of @)
    size_t at_pos = authority.rfind('@');
    std::string hostport = (at_pos != std::string::npos) ? authority.substr(at_pos + 1) : authority;
    if (hostport.empty()) {
        error_out = "Invalid URL syntax: missing host in authority.";
        return false;
    }

    port_out = (scheme_out == "https") ? 443 : 80;
    if (hostport.front() == '[') {
        size_t close_br = hostport.find(']');
        if (close_br == std::string::npos) {
            error_out = "Invalid URL syntax: unclosed IPv6 bracket.";
            return false;
        }
        host_out = ToLower(hostport.substr(1, close_br - 1));
        if (close_br + 1 < hostport.size()) {
            if (hostport[close_br + 1] != ':') {
                error_out = "Invalid URL syntax after IPv6 address.";
                return false;
            }
            std::string pstr = hostport.substr(close_br + 2);
            try {
                port_out = std::stoi(pstr);
            } catch (...) {
                error_out = "Invalid port number in URL.";
                return false;
            }
        }
    } else {
        size_t colon_pos = hostport.find(':');
        if (colon_pos != std::string::npos) {
            host_out = ToLower(hostport.substr(0, colon_pos));
            std::string pstr = hostport.substr(colon_pos + 1);
            if (pstr.empty() || !std::all_of(pstr.begin(), pstr.end(), ::isdigit)) {
                error_out = "Invalid port number in URL.";
                return false;
            }
            try {
                port_out = std::stoi(pstr);
            } catch (...) {
                error_out = "Port number out of range.";
                return false;
            }
        } else {
            host_out = ToLower(hostport);
        }
    }

    if (port_out < 1 || port_out > 65535) {
        error_out = "Invalid port number: must be between 1 and 65535.";
        return false;
    }
    if (host_out.empty() || host_out.size() > 253) {
        error_out = "Invalid hostname length.";
        return false;
    }
    if (host_out.front() == '.' || host_out.back() == '.' || host_out.find("..") != std::string::npos) {
        error_out = "Invalid hostname format.";
        return false;
    }

    // Validate allowed hostname characters (or IPv4/IPv6)
    for (unsigned char c : host_out) {
        if (!(std::isalnum(c) || c == '.' || c == '-' || c == ':')) {
            error_out = "Invalid character in hostname.";
            return false;
        }
    }
    if (host_out != "localhost" && host_out.find('.') == std::string::npos && host_out.find(':') == std::string::npos) {
        error_out = "Invalid hostname: domain must include a top-level domain (e.g. example.com).";
        return false;
    }
    if (ContainsIpAddress(host_out)) {
        // Validate IPv4 octets <= 255
        std::stringstream ss(host_out);
        std::string seg;
        while (std::getline(ss, seg, '.')) {
            int val = std::stoi(seg);
            if (val < 0 || val > 255) {
                error_out = "Invalid IPv4 octet in hostname.";
                return false;
            }
        }
    }

    return true;
}

bool PhishingDetector::IsSsrfUnsafeDestination(const std::string& host, std::string& reason_out) {
    std::string h = ToLower(Trim(StripPortFromHost(host)));
    if (h.empty()) {
        reason_out = "Empty hostname.";
        return true;
    }
    if (h == "localhost" || EndsWith(h, ".localhost") || EndsWith(h, ".local") || EndsWith(h, ".internal") || h == "0.0.0.0" || h == "::1" || h == "::") {
        reason_out = "Localhost or internal domain ('" + h + "') is blocked by SSRF protection.";
        return true;
    }

#ifdef _WIN32
    WsaGuard wsa;

    // Check literal IPv4 first
    struct in_addr ipv4_addr = {};
    if (inet_pton(AF_INET, h.c_str(), &ipv4_addr) == 1) {
        uint32_t host_ip = ntohl(ipv4_addr.s_addr);
        if (IsBlockedIpv4(host_ip, reason_out)) return true;
        return false;
    }

    // Check literal IPv6
    struct in6_addr ipv6_addr = {};
    if (inet_pton(AF_INET6, h.c_str(), &ipv6_addr) == 1) {
        if (IsBlockedIpv6(ipv6_addr.s6_addr, reason_out)) return true;
        return false;
    }

    // Resolve DNS and inspect ALL resolved addresses
    struct addrinfo hints = {};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo* res = nullptr;
    int gai = getaddrinfo(h.c_str(), nullptr, &hints, &res);
    if (gai == 0 && res != nullptr) {
        for (struct addrinfo* p = res; p != nullptr; p = p->ai_next) {
            if (p->ai_family == AF_INET) {
                auto* sin = reinterpret_cast<struct sockaddr_in*>(p->ai_addr);
                uint32_t ip = ntohl(sin->sin_addr.s_addr);
                if (IsBlockedIpv4(ip, reason_out)) {
                    freeaddrinfo(res);
                    reason_out = "DNS resolved to blocked address: " + reason_out;
                    return true;
                }
            } else if (p->ai_family == AF_INET6) {
                auto* sin6 = reinterpret_cast<struct sockaddr_in6*>(p->ai_addr);
                if (IsBlockedIpv6(sin6->sin6_addr.s6_addr, reason_out)) {
                    freeaddrinfo(res);
                    reason_out = "DNS resolved to blocked IPv6 address: " + reason_out;
                    return true;
                }
            }
        }
        freeaddrinfo(res);
    }
#endif
    return false;
}

PhishingAnalysisResult PhishingDetector::Analyze(const std::string& content, const std::string& type, const std::string& sender) {
    std::string clean_type = ToLower(Trim(type));
    if (clean_type == "url") {
        return AnalyzeUrl(content);
    }
    if (clean_type == "email") {
        return AnalyzeEmail(content, sender);
    }
    if (clean_type == "message" || clean_type == "sms") {
        return AnalyzeMessage(content);
    }
    PhishingAnalysisResult invalid;
    invalid.valid_input = false;
    invalid.validation_error = "Unsupported scan type. Use 'url', 'email', or 'message'.";
    return invalid;
}

PhishingAnalysisResult PhishingDetector::AnalyzeUrl(const std::string& raw_url) {
    PhishingAnalysisResult res;
    res.submitted_content_type = "url";
    res.submitted_content = Trim(raw_url);
    res.educational_disclaimer = "Notice: Heuristic analysis evaluates URL structure and indicators. A low risk score or reachability does NOT guarantee absolute safety.";

    std::string scheme, host, path, err;
    int port = 80;
    if (!ValidateUrlSyntax(res.submitted_content, scheme, host, port, path, err)) {
        res.valid_input = false;
        res.validation_error = err;
        return res;
    }

    res.live_scan.valid_syntax = true;
    res.live_scan.uses_https = (scheme == "https");

    std::string url = ToLower(res.submitted_content);
    int score = 0;

    auto addIndicator = [&](const std::string& text, int pts, const std::string& sev, const std::string& rec = "") {
        score += pts;
        res.warning_indicators.push_back(text);
        res.score_breakdown.push_back({text, pts, sev});
        if (!rec.empty()) res.security_recommendations.push_back(rec);
    };

    // 1. HTTPS Protocol Check
    if (scheme != "https") {
        addIndicator(
            "Insecure Protocol (HTTP): URL does not use TLS/HTTPS encryption.",
            25, "medium",
            "Avoid transmitting sensitive personal or financial credentials over unencrypted HTTP."
        );
    } else {
        res.score_breakdown.push_back({"HTTPS Protocol Used (TLS transport present; does not prove domain legitimacy)", 0, "info"});
    }

    // 2. Userinfo @ obfuscation check
    size_t proto_pos = url.find("://");
    std::string after_proto = (proto_pos != std::string::npos) ? url.substr(proto_pos + 3) : url;
    size_t slash_pos = after_proto.find('/');
    std::string authority = (slash_pos == std::string::npos) ? after_proto : after_proto.substr(0, slash_pos);
    if (authority.find('@') != std::string::npos) {
        addIndicator(
            "URL Authority Obfuscation (@ Symbol): Attackers use userinfo '@' to disguise the true destination host.",
            35, "high",
            "Never trust links containing '@' before the domain name."
        );
    }

    // 3. Direct IP Address in URL
    if (ContainsIpAddress(host)) {
        addIndicator(
            "Direct IP Host: Destination uses raw IPv4 address (" + host + ") instead of a registered domain name.",
            35, "high",
            "Legitimate organizations rarely host customer login portals on raw IP addresses."
        );
    }

    // 4. Non-standard port
    if ((scheme == "https" && port != 443) || (scheme == "http" && port != 80)) {
        addIndicator(
            "Non-Standard Port (:" + std::to_string(port) + "): Service runs on an atypical web port.",
            15, "medium"
        );
    }

    // 5. Punycode IDN homograph check
    if (host.find("xn--") != std::string::npos) {
        addIndicator(
            "Punycode / IDN Homograph Indicator (xn--): Domain uses encoded Unicode characters that can mimic trusted brands.",
            30, "high",
            "Inspect the decoded Unicode domain carefully for visually similar characters."
        );
    }

    // 6. Excessive URL Length
    if (res.submitted_content.length() > 75) {
        int pts = (res.submitted_content.length() > 120) ? 20 : 15;
        addIndicator(
            "Excessive URL Length (" + std::to_string(res.submitted_content.length()) + " chars): Long URLs are often used to hide malicious redirects or parameters.",
            pts, "medium"
        );
    }

    // 7. Percent-encoding obfuscation
    size_t pct_count = static_cast<size_t>(std::count(res.submitted_content.begin(), res.submitted_content.end(), '%'));
    if (pct_count >= 5) {
        addIndicator(
            "Heavy Percent-Encoding (" + std::to_string(pct_count) + " encoded sequences): URL may attempt to obfuscate path or parameters.",
            15, "medium"
        );
    }

    // 8. Hyphen Flooding
    int hyphen_count = static_cast<int>(std::count(host.begin(), host.end(), '-'));
    if (hyphen_count >= 2) {
        addIndicator(
            "Suspicious Domain Structuring: Hostname contains " + std::to_string(hyphen_count) + " hyphens, common in typosquatting.",
            20, "medium"
        );
    }

    // 9. Multiple Subdomains
    int dot_count = static_cast<int>(std::count(host.begin(), host.end(), '.'));
    if (dot_count > 3 && !ContainsIpAddress(host)) {
        addIndicator(
            "Abnormal Subdomain Nesting (" + std::to_string(dot_count) + " dots): Deep subdomain chains are frequently used to mimic official domains.",
            15, "medium"
        );
    }

    // 10. Suspicious TLD
    if (IsSuspiciousTld(host)) {
        addIndicator(
            "High-Risk Top-Level Domain (TLD): Domain uses a TLD frequently abused in phishing campaigns.",
            20, "medium"
        );
    }

    // 11. URL Shortener
    if (IsUrlShortener(host)) {
        addIndicator(
            "URL Shortener Service (" + host + "): Final destination is masked behind a redirect service.",
            20, "medium",
            "Expand shortened URLs before visiting them."
        );
    }

    // 12. Brand Impersonation / Spoofing
    std::string matched_brand;
    if (ContainsBrandSpoofing(host, path, matched_brand)) {
        addIndicator(
            "Brand Spoofing Signature: Mentions '" + matched_brand + "' on an unofficial host ('" + host + "').",
            40, "critical",
            "Navigate directly to the official " + matched_brand + " domain via a trusted bookmark."
        );
    }

    // 13. Suspicious Keywords in host/path
    static const std::vector<std::string> suspicious_keywords = {
        "login", "signin", "verify", "secure", "account", "update", "banking", "confirm", "wallet", "suspend", "password", "auth", "webscr"
    };
    std::vector<std::string> matched_kws;
    std::string host_and_path = host + path;
    for (const auto& kw : suspicious_keywords) {
        if (host_and_path.find(kw) != std::string::npos) {
            matched_kws.push_back(kw);
        }
    }
    if (!matched_kws.empty()) {
        int pts = std::min(25, static_cast<int>(matched_kws.size()) * 8);
        std::string kw_list;
        for (size_t i = 0; i < matched_kws.size(); ++i) {
            if (i > 0) kw_list += ", ";
            kw_list += matched_kws[i];
        }
        addIndicator(
            "Credential Harvesting Keywords Detected (" + kw_list + ").",
            pts, "medium"
        );
    }

    res.risk_score = std::max(0, std::min(100, score));

    if (res.risk_score >= 71) {
        res.classification = "high_risk";
        res.security_recommendations.push_back("Do not click, open, or enter any credentials into this destination.");
    } else if (res.risk_score >= 31) {
        res.classification = "suspicious";
        res.security_recommendations.push_back("Exercise heightened caution and independently verify the domain ownership.");
    } else {
        res.classification = "safe";
        if (res.security_recommendations.empty()) {
            res.security_recommendations.push_back("No high-risk URL patterns triggered. Standard browsing verification still applies.");
        }
    }

    return res;
}

PhishingAnalysisResult PhishingDetector::ScanUrlLive(const std::string& raw_url) {
    PhishingAnalysisResult res = AnalyzeUrl(raw_url);
    if (!res.valid_input) {
        return res;
    }

    std::string scheme, host, path, err;
    int port = 80;
    ValidateUrlSyntax(res.submitted_content, scheme, host, port, path, err);

    std::string ssrf_reason;
    if (IsSsrfUnsafeDestination(host, ssrf_reason)) {
        res.live_scan.probed = false;
        res.live_scan.ssrf_blocked = true;
        res.live_scan.reachable = false;
        res.live_scan.network_status = "BLOCKED BY SSRF PROTECTION: " + ssrf_reason;
        res.warning_indicators.insert(res.warning_indicators.begin(),
            "SSRF Protection Triggered: Outbound probe blocked (" + ssrf_reason + ").");
        res.score_breakdown.insert(res.score_breakdown.begin(),
            {"SSRF Guard: Localhost / Private / Internal Destination Blocked", 30, "critical"});
        res.risk_score = std::min(100, res.risk_score + 30);
        if (res.risk_score >= 71) res.classification = "high_risk";
        else if (res.risk_score >= 31) res.classification = "suspicious";
        res.security_recommendations.insert(res.security_recommendations.begin(),
            "Internal/private network destinations cannot be probed from the Threat Interceptor.");
        return res;
    }

#ifdef _WIN32
    res.live_scan.probed = true;
    std::string current_url = res.submitted_content;
    int redirects = 0;
    const int MAX_REDIRECTS = 3;

    HINTERNET hSession = WinHttpOpen(L"CyberShield-URL-Inspector/1.0",
                                     WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                                     WINHTTP_NO_PROXY_NAME,
                                     WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hSession) {
        res.live_scan.reachable = false;
        res.live_scan.network_status = "Failed to initialize HTTP inspection engine.";
        return res;
    }

    // Strict request timeouts (4s resolve/connect/send, 5s receive)
    WinHttpSetTimeouts(hSession, 4000, 4000, 4000, 5000);

    bool done = false;
    while (!done && redirects <= MAX_REDIRECTS) {
        std::string cur_scheme, cur_host, cur_path, cur_err;
        int cur_port = 80;
        if (!ValidateUrlSyntax(current_url, cur_scheme, cur_host, cur_port, cur_path, cur_err)) {
            res.live_scan.reachable = false;
            res.live_scan.network_status = "Redirect target has invalid URL syntax: " + cur_err;
            res.risk_score = std::min(100, res.risk_score + 20);
            res.warning_indicators.push_back("Suspicious Redirect: " + res.live_scan.network_status);
            res.score_breakdown.push_back({"Malformed Redirect Target", 20, "high"});
            break;
        }

        std::string cur_ssrf_reason;
        if (IsSsrfUnsafeDestination(cur_host, cur_ssrf_reason)) {
            res.live_scan.ssrf_blocked = true;
            res.live_scan.reachable = false;
            res.live_scan.network_status = "REDIRECT BLOCKED BY SSRF PROTECTION: " + cur_ssrf_reason;
            res.risk_score = std::min(100, res.risk_score + 40);
            res.warning_indicators.push_back("SSRF Redirect Attack Prevented: Target attempted redirect to " + cur_ssrf_reason);
            res.score_breakdown.push_back({"SSRF Redirect Attempt Blocked", 40, "critical"});
            break;
        }

        std::wstring whost = Utf8ToWide(cur_host);
        std::wstring wpath = Utf8ToWide(cur_path);

        HINTERNET hConnect = WinHttpConnect(hSession, whost.c_str(), static_cast<INTERNET_PORT>(cur_port), 0);
        if (!hConnect) {
            res.live_scan.reachable = false;
            res.live_scan.network_status = "Destination unreachable (connection setup failed).";
            break;
        }

        DWORD flags = (cur_scheme == "https") ? WINHTTP_FLAG_SECURE : 0;
        HINTERNET hRequest = WinHttpOpenRequest(hConnect, L"GET", wpath.c_str(), nullptr,
                                                WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, flags);
        if (!hRequest) {
            WinHttpCloseHandle(hConnect);
            res.live_scan.reachable = false;
            res.live_scan.network_status = "Failed to construct HTTP probe request.";
            break;
        }

        // Disable automatic redirects so every Location hop is SSRF-validated
        DWORD redirectPolicy = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
        WinHttpSetOption(hRequest, WINHTTP_OPTION_REDIRECT_POLICY, &redirectPolicy, sizeof(redirectPolicy));

        BOOL sent = WinHttpSendRequest(hRequest, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0);
        if (!sent) {
            DWORD errCode = GetLastError();
            res.live_scan.reachable = false;
            if (cur_scheme == "https" && (errCode == ERROR_WINHTTP_SECURE_FAILURE || errCode == ERROR_WINHTTP_SECURE_INVALID_CERT ||
                                          errCode == ERROR_WINHTTP_SECURE_CERT_DATE_INVALID || errCode == ERROR_WINHTTP_SECURE_CERT_CN_INVALID)) {
                res.live_scan.tls_valid = false;
                res.live_scan.tls_status = "TLS Handshake / Certificate Verification Failed (Error " + std::to_string(errCode) + ")";
                res.live_scan.network_status = "TLS certificate validation failed — connection aborted safely.";
                res.risk_score = std::min(100, res.risk_score + 30);
                res.warning_indicators.push_back("Invalid or Untrusted TLS Certificate detected during HTTPS handshake.");
                res.score_breakdown.push_back({"TLS Certificate Validation Failure", 30, "high"});
            } else if (errCode == ERROR_WINHTTP_TIMEOUT) {
                res.live_scan.network_status = "Unreachable: Request timed out after 5 seconds.";
            } else if (errCode == ERROR_WINHTTP_NAME_NOT_RESOLVED) {
                res.live_scan.network_status = "Unreachable: Domain name could not be resolved (NXDOMAIN).";
                res.risk_score = std::min(100, res.risk_score + 10);
                res.warning_indicators.push_back("Unresolved Domain: Hostname did not resolve via DNS.");
                res.score_breakdown.push_back({"DNS Resolution Failed", 10, "low"});
            } else {
                res.live_scan.network_status = "Unreachable: Unable to establish TCP connection (WinHTTP error " + std::to_string(errCode) + ").";
            }
            WinHttpCloseHandle(hRequest);
            WinHttpCloseHandle(hConnect);
            break;
        }

        if (!WinHttpReceiveResponse(hRequest, nullptr)) {
            DWORD errCode = GetLastError();
            res.live_scan.reachable = false;
            res.live_scan.network_status = "Unreachable: No HTTP response received (error " + std::to_string(errCode) + ").";
            WinHttpCloseHandle(hRequest);
            WinHttpCloseHandle(hConnect);
            break;
        }

        DWORD statusCode = 0;
        DWORD statusSize = sizeof(statusCode);
        WinHttpQueryHeaders(hRequest, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                            WINHTTP_HEADER_NAME_BY_INDEX, &statusCode, &statusSize, WINHTTP_NO_HEADER_INDEX);

        res.live_scan.reachable = true;
        res.live_scan.http_status = static_cast<int>(statusCode);
        res.live_scan.final_url = current_url;
        res.live_scan.uses_https = (cur_scheme == "https");
        res.live_scan.redirect_count = redirects;

        // Inspect TLS Certificate details if HTTPS
        if (cur_scheme == "https") {
            WINHTTP_CERTIFICATE_INFO certInfo = {};
            DWORD certSize = sizeof(certInfo);
            if (WinHttpQueryOption(hRequest, WINHTTP_OPTION_SECURITY_CERTIFICATE_STRUCT, &certInfo, &certSize)) {
                if (certInfo.lpszSubjectInfo) {
                    res.live_scan.tls_subject = WideToUtf8(certInfo.lpszSubjectInfo);
                    LocalFree(certInfo.lpszSubjectInfo);
                }
                if (certInfo.lpszIssuerInfo) {
                    res.live_scan.tls_issuer = WideToUtf8(certInfo.lpszIssuerInfo);
                    LocalFree(certInfo.lpszIssuerInfo);
                }
                if (certInfo.lpszProtocolName) LocalFree(certInfo.lpszProtocolName);
                if (certInfo.lpszSignatureAlgName) LocalFree(certInfo.lpszSignatureAlgName);
                if (certInfo.lpszEncryptionAlgName) LocalFree(certInfo.lpszEncryptionAlgName);
                res.live_scan.tls_valid_until = FormatFileTimeUtc(certInfo.ftExpiry);
                res.live_scan.tls_valid = true;
                res.live_scan.tls_status = "Valid TLS Certificate";
            } else {
                res.live_scan.tls_valid = true;
                res.live_scan.tls_status = "HTTPS TLS Handshake Succeeded";
            }
        } else {
            res.live_scan.tls_valid = false;
            res.live_scan.tls_status = "None (Unencrypted HTTP)";
        }

        // Handle 3xx redirects safely
        if (statusCode >= 300 && statusCode < 400) {
            DWORD locLen = 0;
            WinHttpQueryHeaders(hRequest, WINHTTP_QUERY_LOCATION, WINHTTP_HEADER_NAME_BY_INDEX, nullptr, &locLen, WINHTTP_NO_HEADER_INDEX);
            if (GetLastError() == ERROR_INSUFFICIENT_BUFFER && locLen > 0) {
                std::wstring wloc(locLen / sizeof(wchar_t), L'\0');
                if (WinHttpQueryHeaders(hRequest, WINHTTP_QUERY_LOCATION, WINHTTP_HEADER_NAME_BY_INDEX, &wloc[0], &locLen, WINHTTP_NO_HEADER_INDEX)) {
                    while (!wloc.empty() && wloc.back() == L'\0') wloc.pop_back();
                    std::string next_loc = WideToUtf8(wloc);
                    if (!next_loc.empty()) {
                        if (next_loc.find("://") == std::string::npos) {
                            if (next_loc.front() == '/') {
                                next_loc = cur_scheme + "://" + cur_host +
                                    ((cur_port != 80 && cur_port != 443) ? (":" + std::to_string(cur_port)) : "") + next_loc;
                            } else {
                                next_loc = cur_scheme + "://" + cur_host + "/" + next_loc;
                            }
                        }
                        redirects++;
                        if (redirects > MAX_REDIRECTS) {
                            res.live_scan.network_status = "Stopped after exceeding maximum redirect hops (" + std::to_string(MAX_REDIRECTS) + ").";
                            res.risk_score = std::min(100, res.risk_score + 15);
                            res.warning_indicators.push_back("Excessive Redirect Chain (> 3 redirects).");
                            res.score_breakdown.push_back({"Excessive Redirect Chain", 15, "medium"});
                            done = true;
                        } else {
                            current_url = next_loc;
                            WinHttpCloseHandle(hRequest);
                            WinHttpCloseHandle(hConnect);
                            continue;
                        }
                    }
                }
            }
        }

        res.live_scan.network_status = "Reachable (HTTP " + std::to_string(statusCode) + ")";
        if (cur_scheme != "https" && scheme == "https") {
            res.risk_score = std::min(100, res.risk_score + 20);
            res.warning_indicators.push_back("HTTPS Downgrade: URL redirected to unencrypted HTTP.");
            res.score_breakdown.push_back({"HTTPS Downgrade on Redirect", 20, "high"});
        }
        done = true;
        WinHttpCloseHandle(hRequest);
        WinHttpCloseHandle(hConnect);
    }

    WinHttpCloseHandle(hSession);
#endif

    // Re-evaluate classification after live probe signals (note: reachability NEVER lowers risk score)
    res.risk_score = std::max(0, std::min(100, res.risk_score));
    if (res.risk_score >= 71) res.classification = "high_risk";
    else if (res.risk_score >= 31) res.classification = "suspicious";
    else res.classification = "safe";

    if (res.live_scan.reachable && res.classification == "safe") {
        res.security_recommendations.push_back("Note: Reachability (HTTP " + std::to_string(res.live_scan.http_status) + ") only confirms the host responded; it does not guarantee website trustworthiness.");
    }
    return res;
}

PhishingAnalysisResult PhishingDetector::AnalyzeEmail(const std::string& text, const std::string& sender_override) {
    PhishingAnalysisResult res;
    res.submitted_content_type = "email";
    res.submitted_content = Trim(text);
    res.educational_disclaimer = "Notice: Email Threat Scanner uses defensive header, link, and linguistic heuristics. Always verify sensitive requests out-of-band.";

    if (res.submitted_content.empty()) {
        res.valid_input = false;
        res.validation_error = "Email content cannot be empty.";
        return res;
    }

    std::string lower = ToLower(res.submitted_content);
    int score = 0;

    auto addIndicator = [&](const std::string& msg, int pts, const std::string& sev) {
        score += pts;
        res.warning_indicators.push_back(msg);
        res.score_breakdown.push_back({msg, pts, sev});
    };

    // Extract sender from header or override
    std::string sender = Trim(sender_override);
    if (sender.empty()) {
        static const std::regex from_regex(R"(From:\s*([^\r\n]+))", std::regex::icase);
        std::smatch m;
        if (std::regex_search(res.submitted_content, m, from_regex)) {
            sender = Trim(m[1].str());
        }
    }

    std::string reply_to;
    {
        static const std::regex rt_regex(R"(Reply-To:\s*([^\r\n]+))", std::regex::icase);
        std::smatch m;
        if (std::regex_search(res.submitted_content, m, rt_regex)) {
            reply_to = Trim(m[1].str());
        }
    }

    auto extractDomain = [](const std::string& field) -> std::string {
        static const std::regex email_re(R"(([A-Za-z0-9._%+\-]+)@([A-Za-z0-9.\-]+\.[A-Za-z]{2,}))");
        std::smatch m;
        if (std::regex_search(field, m, email_re)) {
            return ToLower(m[2].str());
        }
        return "";
    };

    std::string sender_domain = extractDomain(sender);
    std::string reply_domain = extractDomain(reply_to);

    if (!sender.empty()) {
        if (sender_domain.empty()) {
            res.sender_analysis = "Sender provided ('" + sender + "'), but no valid email domain was found.";
            addIndicator("Malformed Sender Address: '" + sender + "' is not a valid email format.", 15, "medium");
        } else {
            res.sender_analysis = "Sender domain analyzed: " + sender_domain;
            if (IsSuspiciousTld(sender_domain)) {
                addIndicator("High-Risk Sender Domain TLD: Sender uses risky TLD (" + sender_domain + ").", 25, "high");
            }
            if (!reply_domain.empty() && reply_domain != sender_domain) {
                addIndicator("Sender vs Reply-To Mismatch: From '" + sender_domain + "' differs from Reply-To '" + reply_domain + "'.", 30, "high");
            }
            static const std::set<std::string> freemail = {"gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "aol.com", "proton.me", "mail.ru"};
            static const std::vector<std::string> orgs = {"paypal", "bank", "microsoft", "apple", "amazon", "irs", "dhl", "fedex", "netflix", "binance"};
            if (freemail.count(sender_domain)) {
                for (const auto& org : orgs) {
                    if (lower.find(org) != std::string::npos || ToLower(sender).find(org) != std::string::npos) {
                        addIndicator("Impersonation Indicator: Claims '" + org + "' authority while sending from public freemail (" + sender_domain + ").", 35, "critical");
                        break;
                    }
                }
            }
        }
    } else {
        res.sender_analysis = "No sender address/header provided; analysis based on email body and embedded links.";
    }

    // 1. Extract & analyze embedded URLs
    std::vector<std::string> urls = ExtractUrlsFromText(res.submitted_content);
    int max_url_risk = 0;
    for (const auto& u : urls) {
        PhishingAnalysisResult ures = AnalyzeUrl(u);
        ExtractedLinkInfo info;
        info.url = u;
        info.risk_score = ures.valid_input ? ures.risk_score : 50;
        info.classification = ures.valid_input ? ures.classification : "suspicious";
        info.summary = (!ures.warning_indicators.empty()) ? ures.warning_indicators.front() : "No structural URL anomalies detected.";
        res.extracted_links.push_back(info);
        max_url_risk = std::max(max_url_risk, info.risk_score);
    }
    if (!urls.empty()) {
        int link_pts = (max_url_risk >= 70) ? 35 : (max_url_risk >= 30 ? 20 : 10);
        addIndicator(
            "Extracted " + std::to_string(urls.size()) + " Embedded URL(s) (highest link risk: " + std::to_string(max_url_risk) + "/100).",
            link_pts, (max_url_risk >= 70 ? "high" : "medium")
        );
    }

    // 2. Urgency / Coercion
    static const std::vector<std::string> urgency_phrases = {
        "immediately", "within 24 hours", "within 48 hours", "account suspended", "urgent action",
        "act now", "immediate attention", "action required", "locked out", "final warning",
        "unauthorized access", "security alert", "will be terminated", "expire today"
    };
    int urgency_hits = 0;
    for (const auto& phrase : urgency_phrases) {
        if (lower.find(phrase) != std::string::npos) {
            if (urgency_hits == 0) {
                addIndicator("Urgency & Coercion: Psychological pressure phrase detected ('" + phrase + "').", 25, "high");
            }
            urgency_hits++;
        }
    }
    if (urgency_hits > 1) {
        addIndicator("Multiple Urgency Triggers (" + std::to_string(urgency_hits) + " pressure phrases).", 10, "medium");
    }

    // 3. Credential / Financial Demands
    static const std::vector<std::string> cred_phrases = {
        "verify your password", "confirm your account", "verify your account", "update billing",
        "enter your ssn", "wire transfer", "verify credit card", "reset your password",
        "login credentials", "gift card", "bank details", "validate your identity"
    };
    for (const auto& phrase : cred_phrases) {
        if (lower.find(phrase) != std::string::npos) {
            addIndicator("Credential / Financial Request: Detected demand involving sensitive info ('" + phrase + "').", 30, "critical");
            break;
        }
    }

    // 4. Suspicious Call-to-action & Attachment Lures
    static const std::vector<std::string> lure_phrases = {
        "click here", "click below", "open attached", "invoice attached", "lottery winner",
        "claim your prize", "refund pending", "tax refund", ".exe", ".scr", ".zip", "macros"
    };
    for (const auto& phrase : lure_phrases) {
        if (lower.find(phrase) != std::string::npos) {
            addIndicator("Suspicious Lure / Action Keyword ('" + phrase + "').", 15, "medium");
            break;
        }
    }

    res.risk_score = std::max(0, std::min(100, score));
    if (res.risk_score >= 71) {
        res.classification = "high_risk";
        res.security_recommendations.push_back("Do not click links or download attachments. Report this email to your security team.");
    } else if (res.risk_score >= 31) {
        res.classification = "suspicious";
        res.security_recommendations.push_back("Verify sender authenticity via an independent official channel before replying or clicking.");
    } else {
        res.classification = "safe";
        res.security_recommendations.push_back("Low heuristic phishing probability. Remain cautious with unexpected requests.");
    }

    return res;
}

PhishingAnalysisResult PhishingDetector::AnalyzeMessage(const std::string& text) {
    PhishingAnalysisResult res;
    res.submitted_content_type = "message";
    res.submitted_content = Trim(text);
    res.educational_disclaimer = "Notice: SMS/Message Analyzer evaluates smishing and fraud indicators using defensive rules. Never share OTP codes or click unverified links.";

    if (res.submitted_content.empty()) {
        res.valid_input = false;
        res.validation_error = "Message text cannot be empty.";
        return res;
    }

    std::string lower = ToLower(res.submitted_content);
    int score = 0;

    auto addIndicator = [&](const std::string& msg, int pts, const std::string& sev) {
        score += pts;
        res.warning_indicators.push_back(msg);
        res.score_breakdown.push_back({msg, pts, sev});
    };

    // 1. Extract URLs & check shorteners
    std::vector<std::string> urls = ExtractUrlsFromText(res.submitted_content);
    int max_url_risk = 0;
    for (const auto& u : urls) {
        PhishingAnalysisResult ures = AnalyzeUrl(u);
        ExtractedLinkInfo info;
        info.url = u;
        info.risk_score = ures.valid_input ? ures.risk_score : 50;
        info.classification = ures.valid_input ? ures.classification : "suspicious";
        info.summary = (!ures.warning_indicators.empty()) ? ures.warning_indicators.front() : "URL inspected.";
        res.extracted_links.push_back(info);
        max_url_risk = std::max(max_url_risk, info.risk_score);
    }
    if (!urls.empty()) {
        int pts = (max_url_risk >= 70) ? 35 : (max_url_risk >= 30 ? 25 : 15);
        addIndicator(
            "Embedded Link(s) in SMS/Message (" + std::to_string(urls.size()) + " link(s), max link risk " + std::to_string(max_url_risk) + "/100).",
            pts, (max_url_risk >= 70 ? "high" : "medium")
        );
    }

    // 2. OTP / 2FA / Credential Fraud
    static const std::vector<std::string> otp_phrases = {
        "otp", "verification code", "one-time password", "pin code", "share this code",
        "confirm your card", "card blocked", "account frozen", "verify identity"
    };
    for (const auto& p : otp_phrases) {
        if (lower.find(p) != std::string::npos) {
            addIndicator("OTP / Financial Credential Lure: Detected pattern '" + p + "'.", 35, "critical");
            break;
        }
    }

    // 3. Delivery / Package / Toll Smishing
    static const std::vector<std::string> delivery_phrases = {
        "package", "parcel", "delivery failed", "customs fee", "redelivery", "tracking",
        "unpaid toll", "post office", "dhl", "fedex", "usps", "aramex"
    };
    for (const auto& p : delivery_phrases) {
        if (lower.find(p) != std::string::npos) {
            addIndicator("Delivery / Impersonation Smishing Pattern ('" + p + "').", 25, "high");
            break;
        }
    }

    // 4. Financial / Prize / Crypto Scam Lures
    static const std::vector<std::string> prize_phrases = {
        "you won", "claim your prize", "lottery", "free crypto", "airdrop",
        "cashback", "refund", "tax rebate", "urgent", "immediately", "suspended"
    };
    for (const auto& p : prize_phrases) {
        if (lower.find(p) != std::string::npos) {
            addIndicator("Fraud / Urgency Lure Keyword ('" + p + "').", 25, "high");
            break;
        }
    }

    // 5. Brand / Institution Impersonation
    static const std::vector<std::string> brands = {
        "paypal", "apple", "google", "microsoft", "amazon", "netflix",
        "bank", "binance", "coinbase", "whatsapp", "telegram"
    };
    for (const auto& b : brands) {
        if (lower.find(b) != std::string::npos && (!urls.empty() || score >= 25)) {
            addIndicator("Brand / Institution Impersonation Indicator ('" + b + "').", 20, "high");
            break;
        }
    }

    res.risk_score = std::max(0, std::min(100, score));
    if (res.risk_score >= 71) {
        res.classification = "high_risk";
        res.security_recommendations.push_back("High probability of SMS/message phishing (smishing). Delete message and do not reply or open links.");
    } else if (res.risk_score >= 31) {
        res.classification = "suspicious";
        res.security_recommendations.push_back("Contact the supposed sender using their official phone number or app instead of replying.");
    } else {
        res.classification = "safe";
        res.security_recommendations.push_back("No significant smishing signatures detected.");
    }

    return res;
}

std::string PhishingDetector::RedactForStorage(const std::string& content, const std::string& type) {
    std::string safe = Trim(content);
    // Redact sensitive credential patterns (passwords, OTPs, card numbers, SSNs) before PostgreSQL persistence
    static const std::regex kv_secret_re(R"(((?:password|passwd|pwd|pass|pin|otp|secret|token|cvv|cvc)\s*[:=]\s*)([^\s,;]+))", std::regex::icase);
    safe = std::regex_replace(safe, kv_secret_re, "$1[REDACTED]");

    static const std::regex ssn_re(R"(\b\d{3}-\d{2}-\d{4}\b)");
    safe = std::regex_replace(safe, ssn_re, "[REDACTED-SSN]");

    static const std::regex card_re(R"(\b(?:\d[ -]*?){13,19}\b)");
    safe = std::regex_replace(safe, card_re, "[REDACTED-CARD]");

    if (type != "url" && safe.size() > 500) {
        safe = safe.substr(0, 497) + "...";
    }
    return safe;
}

} // namespace CyberShield
