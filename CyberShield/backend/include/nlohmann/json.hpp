#ifndef NLOHMANN_JSON_HPP
#define NLOHMANN_JSON_HPP

#include <string>
#include <vector>
#include <map>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <cctype>
#include <iomanip>
#include <initializer_list>
#include <algorithm>

namespace nlohmann {

class json {
public:
    enum class Type {
        Null,
        Boolean,
        Number,
        String,
        Array,
        Object
    };

    Type type{Type::Null};
    bool bool_val{false};
    double num_val{0.0};
    bool is_int{false};
    int64_t int_val{0};
    std::string str_val;
    std::vector<json> arr_val;
    std::vector<std::pair<std::string, json>> obj_val;

    json() : type(Type::Null) {}
    json(std::nullptr_t) : type(Type::Null) {}
    json(bool b) : type(Type::Boolean), bool_val(b) {}
    json(int i) : type(Type::Number), num_val(static_cast<double>(i)), is_int(true), int_val(i) {}
    json(long l) : type(Type::Number), num_val(static_cast<double>(l)), is_int(true), int_val(l) {}
    json(long long ll) : type(Type::Number), num_val(static_cast<double>(ll)), is_int(true), int_val(ll) {}
    json(unsigned int u) : type(Type::Number), num_val(static_cast<double>(u)), is_int(true), int_val(u) {}
    json(unsigned long ul) : type(Type::Number), num_val(static_cast<double>(ul)), is_int(true), int_val(static_cast<int64_t>(ul)) {}
    json(unsigned long long ull) : type(Type::Number), num_val(static_cast<double>(ull)), is_int(true), int_val(static_cast<int64_t>(ull)) {}
    json(double d) : type(Type::Number), num_val(d), is_int(false) {}
    json(const char* s) : type(Type::String), str_val(s ? s : "") {}
    json(const std::string& s) : type(Type::String), str_val(s) {}

    // Key-value constructor for object fields: {"key", value}
    json(const char* key, const json& val) : type(Type::Object) {
        obj_val.push_back({key ? key : "", val});
    }

    json(const std::string& key, const json& val) : type(Type::Object) {
        obj_val.push_back({key, val});
    }

    json(const char* key, std::initializer_list<json> init) : type(Type::Object) {
        json inner(init);
        obj_val.push_back({key ? key : "", inner});
    }

    json(const std::string& key, std::initializer_list<json> init) : type(Type::Object) {
        json inner(init);
        obj_val.push_back({key, inner});
    }

    // Vector constructors
    json(const std::vector<std::string>& vec) : type(Type::Array) {
        for (const auto& s : vec) {
            arr_val.push_back(json(s));
        }
    }

    json(const std::vector<int>& vec) : type(Type::Array) {
        for (int i : vec) {
            arr_val.push_back(json(i));
        }
    }

    json(const std::vector<json>& vec) : type(Type::Array), arr_val(vec) {}

    // Initializer list constructor: supports both objects and arrays
    json(std::initializer_list<json> init) {
        bool all_pairs = (init.size() > 0);
        for (const auto& item : init) {
            bool is_pair = (item.type == Type::Object && item.obj_val.size() > 0) ||
                           (item.type == Type::Array && item.arr_val.size() == 2 && item.arr_val[0].type == Type::String);
            if (!is_pair) {
                all_pairs = false;
                break;
            }
        }

        if (all_pairs) {
            type = Type::Object;
            for (const auto& item : init) {
                if (item.type == Type::Object) {
                    for (const auto& kv : item.obj_val) {
                        obj_val.push_back(kv);
                    }
                } else if (item.type == Type::Array) {
                    obj_val.push_back({item.arr_val[0].str_val, item.arr_val[1]});
                }
            }
        } else {
            type = Type::Array;
            for (const auto& item : init) {
                arr_val.push_back(item);
            }
        }
    }

    static json array() {
        json j;
        j.type = Type::Array;
        return j;
    }

    static json object() {
        json j;
        j.type = Type::Object;
        return j;
    }

    // Implicit conversions
    operator std::string() const { return str_val; }
    operator int() const { return static_cast<int>(is_int ? int_val : num_val); }
    operator bool() const { return bool_val; }
    operator double() const { return num_val; }

    bool is_null() const { return type == Type::Null; }
    bool is_boolean() const { return type == Type::Boolean; }
    bool is_number() const { return type == Type::Number; }
    bool is_string() const { return type == Type::String; }
    bool is_array() const { return type == Type::Array; }
    bool is_object() const { return type == Type::Object; }

    bool empty() const {
        if (type == Type::Null) return true;
        if (type == Type::Array) return arr_val.empty();
        if (type == Type::Object) return obj_val.empty();
        if (type == Type::String) return str_val.empty();
        return false;
    }

    size_t size() const {
        if (type == Type::Array) return arr_val.size();
        if (type == Type::Object) return obj_val.size();
        return 0;
    }

    void push_back(const json& element) {
        if (type != Type::Array) {
            type = Type::Array;
        }
        arr_val.push_back(element);
    }

    bool contains(const std::string& key) const {
        if (type != Type::Object) return false;
        for (const auto& kv : obj_val) {
            if (kv.first == key) return true;
        }
        return false;
    }

    json& operator[](const std::string& key) {
        if (type != Type::Object) {
            type = Type::Object;
            obj_val.clear();
        }
        for (auto& kv : obj_val) {
            if (kv.first == key) return kv.second;
        }
        obj_val.push_back({key, json()});
        return obj_val.back().second;
    }

    const json& operator[](const std::string& key) const {
        static const json null_instance;
        if (type != Type::Object) return null_instance;
        for (const auto& kv : obj_val) {
            if (kv.first == key) return kv.second;
        }
        return null_instance;
    }

    json& operator[](size_t index) {
        if (type != Type::Array) throw std::runtime_error("Not an array");
        return arr_val.at(index);
    }

    const json& operator[](size_t index) const {
        if (type != Type::Array) throw std::runtime_error("Not an array");
        return arr_val.at(index);
    }

    std::vector<json>::iterator begin() { return arr_val.begin(); }
    std::vector<json>::iterator end() { return arr_val.end(); }
    std::vector<json>::const_iterator begin() const { return arr_val.begin(); }
    std::vector<json>::const_iterator end() const { return arr_val.end(); }

    std::string value(const std::string& key, const char* default_val) const {
        return value(key, std::string(default_val ? default_val : ""));
    }

    std::string value(const std::string& key, const std::string& default_val) const {
        if (type != Type::Object) return default_val;
        for (const auto& kv : obj_val) {
            if (kv.first == key) {
                if (kv.second.type == Type::String) return kv.second.str_val;
                return kv.second.dump();
            }
        }
        return default_val;
    }

    int value(const std::string& key, int default_val) const {
        if (type != Type::Object) return default_val;
        for (const auto& kv : obj_val) {
            if (kv.first == key) {
                if (kv.second.type == Type::Number) return static_cast<int>(kv.second.is_int ? kv.second.int_val : kv.second.num_val);
                if (kv.second.type == Type::String) {
                    try { return std::stoi(kv.second.str_val); } catch (...) {}
                }
            }
        }
        return default_val;
    }

    bool value(const std::string& key, bool default_val) const {
        if (type != Type::Object) return default_val;
        for (const auto& kv : obj_val) {
            if (kv.first == key) {
                if (kv.second.type == Type::Boolean) return kv.second.bool_val;
                if (kv.second.type == Type::Number) return kv.second.num_val != 0;
            }
        }
        return default_val;
    }

    double value(const std::string& key, double default_val) const {
        if (type != Type::Object) return default_val;
        for (const auto& kv : obj_val) {
            if (kv.first == key) {
                if (kv.second.type == Type::Number) return kv.second.num_val;
            }
        }
        return default_val;
    }

    template <typename T>
    T get() const;

    static std::string escape_string(const std::string& s) {
        std::stringstream ss;
        ss << '"';
        for (char c : s) {
            switch (c) {
                case '"': ss << "\\\""; break;
                case '\\': ss << "\\\\"; break;
                case '\b': ss << "\\b"; break;
                case '\f': ss << "\\f"; break;
                case '\n': ss << "\\n"; break;
                case '\r': ss << "\\r"; break;
                case '\t': ss << "\\t"; break;
                default:
                    if (static_cast<unsigned char>(c) < 0x20) {
                        ss << "\\u" << std::hex << std::setw(4) << std::setfill('0') << static_cast<int>(c);
                    } else {
                        ss << c;
                    }
            }
        }
        ss << '"';
        return ss.str();
    }

    std::string dump(int indent = -1) const {
        std::stringstream ss;
        serialize(ss, indent, 0);
        return ss.str();
    }

    static json parse(const std::string& str) {
        size_t idx = 0;
        skip_ws(str, idx);
        json result = parse_value(str, idx);
        return result;
    }

private:
    void serialize(std::stringstream& ss, int indent, int current_indent) const {
        switch (type) {
            case Type::Null:
                ss << "null";
                break;
            case Type::Boolean:
                ss << (bool_val ? "true" : "false");
                break;
            case Type::Number:
                if (is_int) {
                    ss << int_val;
                } else {
                    ss << num_val;
                }
                break;
            case Type::String:
                ss << escape_string(str_val);
                break;
            case Type::Array: {
                ss << "[";
                for (size_t i = 0; i < arr_val.size(); ++i) {
                    if (i > 0) ss << ",";
                    if (indent >= 0) {
                        ss << "\n" << std::string(current_indent + indent, ' ');
                    }
                    arr_val[i].serialize(ss, indent, current_indent + (indent >= 0 ? indent : 0));
                }
                if (indent >= 0 && !arr_val.empty()) {
                    ss << "\n" << std::string(current_indent, ' ');
                }
                ss << "]";
                break;
            }
            case Type::Object: {
                ss << "{";
                for (size_t i = 0; i < obj_val.size(); ++i) {
                    if (i > 0) ss << ",";
                    if (indent >= 0) {
                        ss << "\n" << std::string(current_indent + indent, ' ');
                    }
                    ss << escape_string(obj_val[i].first) << ":";
                    if (indent >= 0) ss << " ";
                    obj_val[i].second.serialize(ss, indent, current_indent + (indent >= 0 ? indent : 0));
                }
                if (indent >= 0 && !obj_val.empty()) {
                    ss << "\n" << std::string(current_indent, ' ');
                }
                ss << "}";
                break;
            }
        }
    }

    static void skip_ws(const std::string& s, size_t& idx) {
        while (idx < s.size() && (s[idx] == ' ' || s[idx] == '\t' || s[idx] == '\n' || s[idx] == '\r')) {
            idx++;
        }
    }

    static json parse_value(const std::string& s, size_t& idx) {
        skip_ws(s, idx);
        if (idx >= s.size()) return json();

        char c = s[idx];
        if (c == 'n') {
            idx += 4;
            return json();
        }
        if (c == 't') {
            idx += 4;
            return json(true);
        }
        if (c == 'f') {
            idx += 5;
            return json(false);
        }
        if (c == '"') {
            return json(parse_string(s, idx));
        }
        if (c == '[') {
            return parse_array(s, idx);
        }
        if (c == '{') {
            return parse_object(s, idx);
        }
        if (c == '-' || std::isdigit(static_cast<unsigned char>(c))) {
            return parse_number(s, idx);
        }
        return json();
    }

    static std::string parse_string(const std::string& s, size_t& idx) {
        idx++; // skip opening quote
        std::string res;
        while (idx < s.size()) {
            char c = s[idx++];
            if (c == '"') break;
            if (c == '\\' && idx < s.size()) {
                char esc = s[idx++];
                switch (esc) {
                    case '"': res += '"'; break;
                    case '\\': res += '\\'; break;
                    case '/': res += '/'; break;
                    case 'b': res += '\b'; break;
                    case 'f': res += '\f'; break;
                    case 'n': res += '\n'; break;
                    case 'r': res += '\r'; break;
                    case 't': res += '\t'; break;
                    case 'u':
                        if (idx + 4 <= s.size()) {
                            idx += 4;
                            res += '?';
                        }
                        break;
                    default: res += esc; break;
                }
            } else {
                res += c;
            }
        }
        return res;
    }

    static json parse_number(const std::string& s, size_t& idx) {
        size_t start = idx;
        if (s[idx] == '-') idx++;
        bool is_floating = false;
        while (idx < s.size() && (std::isdigit(static_cast<unsigned char>(s[idx])) || s[idx] == '.' || s[idx] == 'e' || s[idx] == 'E' || s[idx] == '+' || s[idx] == '-')) {
            if (s[idx] == '.' || s[idx] == 'e' || s[idx] == 'E') is_floating = true;
            idx++;
        }
        std::string num_str = s.substr(start, idx - start);
        if (is_floating) {
            return json(std::stod(num_str));
        } else {
            return json(static_cast<long long>(std::stoll(num_str)));
        }
    }

    static json parse_array(const std::string& s, size_t& idx) {
        idx++; // skip '['
        json res = json::array();
        while (idx < s.size()) {
            skip_ws(s, idx);
            if (idx < s.size() && s[idx] == ']') {
                idx++;
                break;
            }
            res.push_back(parse_value(s, idx));
            skip_ws(s, idx);
            if (idx < s.size() && s[idx] == ',') {
                idx++;
            } else if (idx < s.size() && s[idx] == ']') {
                idx++;
                break;
            }
        }
        return res;
    }

    static json parse_object(const std::string& s, size_t& idx) {
        idx++; // skip '{'
        json res = json::object();
        while (idx < s.size()) {
            skip_ws(s, idx);
            if (idx < s.size() && s[idx] == '}') {
                idx++;
                break;
            }
            if (s[idx] != '"') break;
            std::string key = parse_string(s, idx);
            skip_ws(s, idx);
            if (idx < s.size() && s[idx] == ':') {
                idx++;
            }
            skip_ws(s, idx);
            json val = parse_value(s, idx);
            res[key] = val;
            skip_ws(s, idx);
            if (idx < s.size() && s[idx] == ',') {
                idx++;
            } else if (idx < s.size() && s[idx] == '}') {
                idx++;
                break;
            }
        }
        return res;
    }
};

template <>
inline std::string json::get<std::string>() const {
    return str_val;
}

template <>
inline int json::get<int>() const {
    return static_cast<int>(is_int ? int_val : num_val);
}

template <>
inline bool json::get<bool>() const {
    return bool_val;
}

template <>
inline double json::get<double>() const {
    return num_val;
}

} // namespace nlohmann

#endif // NLOHMANN_JSON_HPP
