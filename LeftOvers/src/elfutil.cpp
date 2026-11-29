#include "elfutil.hpp"

#include <cstddef>
#include <cstdint>
#include <fstream>
#include <string>
#include <vector>

namespace {

struct Elf64Header {
    unsigned char ident[16];
    std::uint16_t type;
    std::uint16_t machine;
    std::uint32_t version;
    std::uint64_t entry;
    std::uint64_t phoff;
    std::uint64_t shoff;
    std::uint32_t bits;
    std::uint16_t ehsize;
    std::uint16_t phentsize;
    std::uint16_t phnum;
    std::uint16_t shentsize;
    std::uint16_t shnum;
    std::uint16_t shstrndx;
};

struct Elf64Section {
    std::uint32_t name;
    std::uint32_t type;
    std::uint64_t bits;
    std::uint64_t addr;
    std::uint64_t offset;
    std::uint64_t size;
    std::uint32_t link;
    std::uint32_t info;
    std::uint64_t addralign;
    std::uint64_t entsize;
};

struct Elf64Symbol {
    std::uint32_t name;
    unsigned char info;
    unsigned char other;
    std::uint16_t shndx;
    std::uint64_t value;
    std::uint64_t size;
};

bool read_exact(std::ifstream &in, char *data, std::size_t size) {
    in.read(data, static_cast<std::streamsize>(size));
    return in.good();
}

bool read_header(std::ifstream &in, Elf64Header &h) {
    if (!read_exact(in, reinterpret_cast<char *>(&h), sizeof(h))) {
        return false;
    }
    if (h.ident[0] != 0x7f || h.ident[1] != 'E' || h.ident[2] != 'L' || h.ident[3] != 'F') {
        return false;
    }
    if (h.ident[4] != 2 || h.ident[5] != 1) {
        return false;
    }
    return true;
}

bool read_section(std::ifstream &in, std::uint64_t shoff, std::uint16_t shentsize, std::uint16_t index, Elf64Section &s) {
    std::uint64_t off = shoff + static_cast<std::uint64_t>(index) * static_cast<std::uint64_t>(shentsize);
    in.seekg(static_cast<std::streamoff>(off), std::ios::beg);
    if (!in.good()) {
        return false;
    }
    if (shentsize < sizeof(Elf64Section)) {
        Elf64Section tmp{};
        if (!read_exact(in, reinterpret_cast<char *>(&tmp), shentsize)) {
            return false;
        }
        s = tmp;
        return true;
    }
    return read_exact(in, reinterpret_cast<char *>(&s), sizeof(s));
}

bool read_sections(std::ifstream &in, const Elf64Header &h, std::vector<Elf64Section> &sections) {
    sections.clear();
    sections.resize(h.shnum);
    for (std::uint16_t i = 0; i < h.shnum; ++i) {
        if (!read_section(in, h.shoff, h.shentsize, i, sections[i])) {
            return false;
        }
    }
    return true;
}

bool read_string_table(std::ifstream &in, const Elf64Section &section, std::vector<char> &table) {
    if (section.size == 0) {
        table.clear();
        return true;
    }
    table.assign(static_cast<std::size_t>(section.size), '\0');
    in.seekg(static_cast<std::streamoff>(section.offset), std::ios::beg);
    if (!in.good()) {
        return false;
    }
    return read_exact(in, table.data(), table.size());
}

std::string get_string(const std::vector<char> &table, std::uint32_t offset) {
    if (offset >= table.size()) {
        return std::string();
    }
    std::size_t start = static_cast<std::size_t>(offset);
    std::size_t end = start;
    while (end < table.size() && table[end] != '\0') {
        ++end;
    }
    return std::string(table.data() + start, end - start);
}

bool find_in_symtab(std::ifstream &in, const Elf64Section &symtab, const std::vector<char> &strtab, const std::string &name, std::uint64_t &address) {
    if (symtab.entsize == 0) {
        return false;
    }
    std::uint64_t count = symtab.size / symtab.entsize;
    for (std::uint64_t i = 0; i < count; ++i) {
        std::uint64_t off = symtab.offset + i * symtab.entsize;
        in.seekg(static_cast<std::streamoff>(off), std::ios::beg);
        if (!in.good()) {
            return false;
        }
        Elf64Symbol sym{};
        if (symtab.entsize < sizeof(Elf64Symbol)) {
            if (!read_exact(in, reinterpret_cast<char *>(&sym), symtab.entsize)) {
                return false;
            }
        } else {
            if (!read_exact(in, reinterpret_cast<char *>(&sym), sizeof(sym))) {
                return false;
            }
        }
        if (sym.shndx == 0 || sym.value == 0) {
            continue;
        }
        std::string sym_name = get_string(strtab, sym.name);
        if (sym_name == name) {
            address = sym.value;
            return true;
        }
    }
    return false;
}

}

bool resolve_symbol_address(const std::string &path, const std::string &name, std::uint64_t &address) {
    std::ifstream in(path.c_str(), std::ios::binary);
    if (!in) {
        return false;
    }
    Elf64Header h{};
    if (!read_header(in, h)) {
        return false;
    }
    if (h.shoff == 0 || h.shnum == 0 || h.shentsize == 0) {
        return false;
    }
    std::vector<Elf64Section> sections;
    if (!read_sections(in, h, sections)) {
        return false;
    }

    for (const Elf64Section &section : sections) {
        if (section.type != 2 && section.type != 11) {
            continue;
        }
        if (section.link >= sections.size()) {
            continue;
        }
        std::vector<char> strtab;
        if (!read_string_table(in, sections[section.link], strtab)) {
            continue;
        }
        if (find_in_symtab(in, section, strtab, name, address)) {
            return true;
        }
    }
    return false;
}
