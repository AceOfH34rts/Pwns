#ifndef STACK_BOF_POC_LAB_CYCLIC_HPP
#define STACK_BOF_POC_LAB_CYCLIC_HPP

#include <cstdint>
#include <stdexcept>
#include <string>
#include <vector>

namespace lab {

using Bytes = std::vector<std::uint8_t>;

inline Bytes cyclic(std::size_t length) {
    static const std::uint64_t place[] = {1u, 26u, 26u * 26u, 26u * 26u * 26u};
    static const char alphabet[] = "abcdefghijklmnopqrstuvwxyz";

    Bytes out;
    out.reserve(length);
    for (std::uint64_t n = 0; out.size() < length; ++n) {
        for (unsigned shift = 0; shift < 4 && out.size() < length; ++shift)
            out.push_back(static_cast<std::uint8_t>(alphabet[(n / place[shift]) % 26u]));
    }
    return out;
}

inline long long cyclicFind(const Bytes &needle, const Bytes &haystack) {
    if (needle.empty()) return -1;
    for (std::size_t i = 0; i + needle.size() <= haystack.size(); ++i) {
        bool match = true;
        for (std::size_t j = 0; j < needle.size(); ++j) {
            if (haystack[i + j] != needle[j]) { match = false; break; }
        }
        if (match) return static_cast<long long>(i);
    }
    return -1;
}

inline int hexDigit(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

inline Bytes fromHex(const std::string &text) {
    std::string s;
    for (char c : text) {
        if (c == ' ' || c == ':' || c == '\t') continue;
        s.push_back(c);
    }
    if (s.size() >= 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) s.erase(0, 2);
    if (s.size() % 2 != 0) throw std::runtime_error("hex string has odd length");

    Bytes out;
    out.reserve(s.size() / 2);
    for (std::size_t i = 0; i < s.size(); i += 2) {
        const int hi = hexDigit(s[i]);
        const int lo = hexDigit(s[i + 1]);
        if (hi < 0 || lo < 0) throw std::runtime_error("invalid hex digit");
        out.push_back(static_cast<std::uint8_t>((hi << 4) | lo));
    }
    return out;
}

}

#endif
