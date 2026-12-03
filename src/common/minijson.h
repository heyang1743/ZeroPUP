#pragma once

#include <cctype>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <map>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace minijson {

class Value;
using Array = std::vector<Value>;
using Object = std::map<std::string, Value>;

class Value
{
public:
    enum class Type { Null, Bool, Number, String, Array, Object };

    Value() = default;
    Value(std::nullptr_t) : m_data(std::monostate {}) { }
    Value(bool b) : m_data(b) { }
    Value(int n) : m_data(static_cast<double>(n)) { }
    Value(int64_t n) : m_data(static_cast<double>(n)) { }
    Value(uint64_t n) : m_data(static_cast<double>(n)) { }
    Value(double d) : m_data(d) { }
    Value(const char *s) : m_data(std::string(s ? s : "")) { }
    Value(std::string s) : m_data(std::move(s)) { }
    Value(Array a) : m_data(std::move(a)) { }
    Value(Object o) : m_data(std::move(o)) { }

    Type type() const { return static_cast<Type>(m_data.index()); }
    bool isNull() const { return std::holds_alternative<std::monostate>(m_data); }
    bool isBool() const { return std::holds_alternative<bool>(m_data); }
    bool isNumber() const { return std::holds_alternative<double>(m_data); }
    bool isString() const { return std::holds_alternative<std::string>(m_data); }
    bool isArray() const { return std::holds_alternative<Array>(m_data); }
    bool isObject() const { return std::holds_alternative<Object>(m_data); }

    bool asBool(bool def = false) const
    {
        return isBool() ? std::get<bool>(m_data) : def;
    }

    double asDouble(double def = 0.0) const
    {
        return isNumber() ? std::get<double>(m_data) : def;
    }

    int64_t asInt64(int64_t def = 0) const
    {
        return isNumber() ? static_cast<int64_t>(std::get<double>(m_data)) : def;
    }

    int asInt(int def = 0) const { return static_cast<int>(asInt64(def)); }

    std::string asString(const std::string &def = {}) const
    {
        return isString() ? std::get<std::string>(m_data) : def;
    }

    const Array &asArray() const
    {
        static const Array empty;
        return isArray() ? std::get<Array>(m_data) : empty;
    }

    const Object &asObject() const
    {
        static const Object empty;
        return isObject() ? std::get<Object>(m_data) : empty;
    }

    const Value &get(const std::string &key) const
    {
        static const Value nullVal;
        if (!isObject()) {
            return nullVal;
        }
        const auto &obj = std::get<Object>(m_data);
        auto it = obj.find(key);
        return (it != obj.end()) ? it->second : nullVal;
    }

    bool contains(const std::string &key) const
    {
        if (!isObject()) {
            return false;
        }
        return std::get<Object>(m_data).count(key) > 0;
    }

    static Value object() { return Value(Object {}); }
    static Value array() { return Value(Array {}); }

    void set(const std::string &key, Value v)
    {
        if (!isObject()) {
            m_data = Object {};
        }
        std::get<Object>(m_data)[key] = std::move(v);
    }

    void push(Value v)
    {
        if (!isArray()) {
            m_data = Array {};
        }
        std::get<Array>(m_data).push_back(std::move(v));
    }

    std::string dump() const
    {
        std::string out;
        out.reserve(128);
        dumpTo(out);
        return out;
    }

private:
    static void escapeString(const std::string &s, std::string &out)
    {
        out.push_back('"');
        for (unsigned char c : s) {
            switch (c) {
            case '"':
                out += "\\\"";
                break;
            case '\\':
                out += "\\\\";
                break;
            case '\b':
                out += "\\b";
                break;
            case '\f':
                out += "\\f";
                break;
            case '\n':
                out += "\\n";
                break;
            case '\r':
                out += "\\r";
                break;
            case '\t':
                out += "\\t";
                break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
            }
        }
        out.push_back('"');
    }

    void dumpTo(std::string &out) const
    {
        switch (type()) {
        case Type::Null:
            out += "null";
            break;
        case Type::Bool:
            out += std::get<bool>(m_data) ? "true" : "false";
            break;
        case Type::Number: {
            double d = std::get<double>(m_data);
            if (!std::isfinite(d)) {
                out += "0";
            } else if (std::floor(d) == d && std::fabs(d) < 9e15) {
                out += std::to_string(static_cast<int64_t>(d));
            } else {
                char buf[64];
                std::snprintf(buf, sizeof(buf), "%.12g", d);
                out += buf;
            }
            break;
        }
        case Type::String:
            escapeString(std::get<std::string>(m_data), out);
            break;
        case Type::Array: {
            out.push_back('[');
            const auto &arr = std::get<Array>(m_data);
            for (size_t i = 0; i < arr.size(); ++i) {
                if (i > 0) {
                    out.push_back(',');
                }
                arr[i].dumpTo(out);
            }
            out.push_back(']');
            break;
        }
        case Type::Object: {
            out.push_back('{');
            const auto &obj = std::get<Object>(m_data);
            bool first = true;
            for (const auto &[k, v] : obj) {
                if (!first) {
                    out.push_back(',');
                }
                first = false;
                escapeString(k, out);
                out.push_back(':');
                v.dumpTo(out);
            }
            out.push_back('}');
            break;
        }
        }
    }

    std::variant<std::monostate, bool, double, std::string, Array, Object> m_data;
};

class Parser
{
public:
    explicit Parser(std::string_view input) : m_in(input) { }

    bool parse(Value &out)
    {
        skipWs();
        if (!parseValue(out)) {
            return false;
        }
        skipWs();
        return m_pos == m_in.size();
    }

private:
    void skipWs()
    {
        while (m_pos < m_in.size()
                && (m_in[m_pos] == ' ' || m_in[m_pos] == '\t' || m_in[m_pos] == '\r'
                        || m_in[m_pos] == '\n')) {
            ++m_pos;
        }
    }

    bool parseValue(Value &out)
    {
        skipWs();
        if (m_pos >= m_in.size()) {
            return false;
        }
        char c = m_in[m_pos];
        if (c == '{')
            return parseObject(out);
        if (c == '[')
            return parseArray(out);
        if (c == '"') {
            std::string s;
            if (!parseString(s))
                return false;
            out = Value(std::move(s));
            return true;
        }
        if (c == 't' && m_in.substr(m_pos, 4) == "true") {
            m_pos += 4;
            out = Value(true);
            return true;
        }
        if (c == 'f' && m_in.substr(m_pos, 5) == "false") {
            m_pos += 5;
            out = Value(false);
            return true;
        }
        if (c == 'n' && m_in.substr(m_pos, 4) == "null") {
            m_pos += 4;
            out = Value(nullptr);
            return true;
        }
        return parseNumber(out);
    }

    bool parseObject(Value &out)
    {
        ++m_pos; // '{'
        Object obj;
        skipWs();
        if (m_pos < m_in.size() && m_in[m_pos] == '}') {
            ++m_pos;
            out = Value(std::move(obj));
            return true;
        }
        while (m_pos < m_in.size()) {
            skipWs();
            std::string key;
            if (!parseString(key))
                return false;
            skipWs();
            if (m_pos >= m_in.size() || m_in[m_pos] != ':')
                return false;
            ++m_pos;
            Value val;
            if (!parseValue(val))
                return false;
            obj[std::move(key)] = std::move(val);
            skipWs();
            if (m_pos >= m_in.size())
                return false;
            if (m_in[m_pos] == '}') {
                ++m_pos;
                out = Value(std::move(obj));
                return true;
            }
            if (m_in[m_pos] != ',')
                return false;
            ++m_pos;
        }
        return false;
    }

    bool parseArray(Value &out)
    {
        ++m_pos; // '['
        Array arr;
        skipWs();
        if (m_pos < m_in.size() && m_in[m_pos] == ']') {
            ++m_pos;
            out = Value(std::move(arr));
            return true;
        }
        while (m_pos < m_in.size()) {
            Value val;
            if (!parseValue(val))
                return false;
            arr.push_back(std::move(val));
            skipWs();
            if (m_pos >= m_in.size())
                return false;
            if (m_in[m_pos] == ']') {
                ++m_pos;
                out = Value(std::move(arr));
                return true;
            }
            if (m_in[m_pos] != ',')
                return false;
            ++m_pos;
        }
        return false;
    }

    static void appendUtf8(std::string &out, uint32_t cp)
    {
        if (cp <= 0x7F) {
            out.push_back(static_cast<char>(cp));
        } else if (cp <= 0x7FF) {
            out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else if (cp <= 0xFFFF) {
            out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else if (cp <= 0x10FFFF) {
            out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        }
    }

    bool parseHex4(uint32_t &out)
    {
        if (m_pos + 4 > m_in.size())
            return false;
        uint32_t val = 0;
        for (int i = 0; i < 4; ++i) {
            char c = m_in[m_pos++];
            val <<= 4;
            if (c >= '0' && c <= '9')
                val |= static_cast<uint32_t>(c - '0');
            else if (c >= 'a' && c <= 'f')
                val |= static_cast<uint32_t>(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F')
                val |= static_cast<uint32_t>(c - 'A' + 10);
            else
                return false;
        }
        out = val;
        return true;
    }

    bool parseString(std::string &out)
    {
        if (m_pos >= m_in.size() || m_in[m_pos] != '"')
            return false;
        ++m_pos;
        out.clear();
        while (m_pos < m_in.size()) {
            char c = m_in[m_pos++];
            if (c == '"')
                return true;
            if (c != '\\') {
                out.push_back(c);
                continue;
            }
            if (m_pos >= m_in.size())
                return false;
            char esc = m_in[m_pos++];
            switch (esc) {
            case '"':
            case '\\':
            case '/':
                out.push_back(esc);
                break;
            case 'b':
                out.push_back('\b');
                break;
            case 'f':
                out.push_back('\f');
                break;
            case 'n':
                out.push_back('\n');
                break;
            case 'r':
                out.push_back('\r');
                break;
            case 't':
                out.push_back('\t');
                break;
            case 'u': {
                uint32_t cp = 0;
                if (!parseHex4(cp))
                    return false;
                if (cp >= 0xD800 && cp <= 0xDBFF && m_pos + 6 <= m_in.size()
                        && m_in[m_pos] == '\\' && m_in[m_pos + 1] == 'u') {
                    m_pos += 2;
                    uint32_t low = 0;
                    if (!parseHex4(low))
                        return false;
                    cp = 0x10000 + (((cp - 0xD800) << 10) | (low - 0xDC00));
                }
                appendUtf8(out, cp);
                break;
            }
            default:
                return false;
            }
        }
        return false;
    }

    bool parseNumber(Value &out)
    {
        size_t start = m_pos;
        if (m_pos < m_in.size() && m_in[m_pos] == '-') {
            ++m_pos;
        }
        if (m_pos >= m_in.size() || !std::isdigit(static_cast<unsigned char>(m_in[m_pos]))) {
            return false;
        }
        while (m_pos < m_in.size() && std::isdigit(static_cast<unsigned char>(m_in[m_pos]))) {
            ++m_pos;
        }
        if (m_pos < m_in.size() && m_in[m_pos] == '.') {
            ++m_pos;
            while (m_pos < m_in.size() && std::isdigit(static_cast<unsigned char>(m_in[m_pos]))) {
                ++m_pos;
            }
        }
        if (m_pos < m_in.size() && (m_in[m_pos] == 'e' || m_in[m_pos] == 'E')) {
            ++m_pos;
            if (m_pos < m_in.size() && (m_in[m_pos] == '+' || m_in[m_pos] == '-')) {
                ++m_pos;
            }
            while (m_pos < m_in.size() && std::isdigit(static_cast<unsigned char>(m_in[m_pos]))) {
                ++m_pos;
            }
        }
        std::string tmp(m_in.substr(start, m_pos - start));
        char *endPtr = nullptr;
        double d = std::strtod(tmp.c_str(), &endPtr);
        if (!endPtr || *endPtr != '\0') {
            return false;
        }
        out = Value(d);
        return true;
    }

    std::string_view m_in;
    size_t m_pos = 0;
};

inline bool parse(std::string_view input, Value &out)
{
    Parser p(input);
    return p.parse(out);
}

} // namespace minijson
