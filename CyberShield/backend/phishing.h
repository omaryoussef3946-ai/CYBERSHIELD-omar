#ifndef CYBERSHIELD_PHISHING_H
#define CYBERSHIELD_PHISHING_H

#include <string>
#include <vector>

namespace CyberShield {

struct ScoreIndicator {
    std::string indicator;
    int points{0};
    std::string severity; // info, low, medium, high, critical
};

struct ExtractedLinkInfo {
    std::string url;
    int risk_score{0};
    std::string classification;
    std::string summary;
};

struct LiveUrlScanInfo {
    bool probed{false};
    bool ssrf_blocked{false};
    bool valid_syntax{false};
    bool reachable{false};
    int http_status{0};
    bool uses_https{false};
    std::string final_url;
    int redirect_count{0};
    std::string tls_subject;
    std::string tls_issuer;
    std::string tls_valid_until;
    bool tls_valid{false};
    std::string tls_status;
    std::string network_status;
};

struct PhishingAnalysisResult {
    bool valid_input{true};
    std::string validation_error;
    std::string submitted_content_type;
    std::string submitted_content;
    int risk_score{0}; // 0 - 100
    std::string classification; // safe, suspicious, high_risk
    std::vector<std::string> warning_indicators;
    std::vector<std::string> security_recommendations;
    std::vector<ScoreIndicator> score_breakdown;
    std::vector<ExtractedLinkInfo> extracted_links;
    std::string sender_analysis;
    LiveUrlScanInfo live_scan;
    std::string educational_disclaimer;
};

class PhishingDetector {
public:
    static PhishingAnalysisResult Analyze(const std::string& content, const std::string& type = "url", const std::string& sender = "");
    static PhishingAnalysisResult ScanUrlLive(const std::string& raw_url);
    static std::string RedactForStorage(const std::string& content, const std::string& type);

    static bool ValidateUrlSyntax(const std::string& raw_url, std::string& scheme_out, std::string& host_out, int& port_out, std::string& path_out, std::string& error_out);
    static bool IsSsrfUnsafeDestination(const std::string& host, std::string& reason_out);

private:
    static PhishingAnalysisResult AnalyzeUrl(const std::string& url);
    static PhishingAnalysisResult AnalyzeEmail(const std::string& text, const std::string& sender_override);
    static PhishingAnalysisResult AnalyzeMessage(const std::string& text);

    static bool ContainsIpAddress(const std::string& host);
    static bool IsSuspiciousTld(const std::string& domain);
    static bool IsUrlShortener(const std::string& host);
    static bool ContainsBrandSpoofing(const std::string& host, const std::string& path, std::string& matched_brand);
    static std::vector<std::string> ExtractUrlsFromText(const std::string& text);
};

} // namespace CyberShield

#endif // CYBERSHIELD_PHISHING_H
