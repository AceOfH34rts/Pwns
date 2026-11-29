#ifndef ELFUTIL_HPP
#define ELFUTIL_HPP

#include <cstdint>
#include <string>

bool resolve_symbol_address(const std::string &path, const std::string &name, std::uint64_t &address);

#endif
