#ifndef STACK_BOF_POC_LAB_BINFMT_HPP
#define STACK_BOF_POC_LAB_BINFMT_HPP

#include <algorithm>
#include <cstdint>
#include <cstddef>
#include <fstream>
#include <initializer_list>
#include <iterator>
#include <map>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace lab {

using Bytes = std::vector<std::uint8_t>;

inline std::uint16_t rd16(const Bytes &d, std::size_t o) {
    if (o + 2 > d.size()) throw std::runtime_error("truncated binary (u16)");
    return static_cast<std::uint16_t>(d[o]) | (static_cast<std::uint16_t>(d[o + 1]) << 8);
}

inline std::uint32_t rd32(const Bytes &d, std::size_t o) {
    if (o + 4 > d.size()) throw std::runtime_error("truncated binary (u32)");
    return static_cast<std::uint32_t>(d[o]) |
           (static_cast<std::uint32_t>(d[o + 1]) << 8) |
           (static_cast<std::uint32_t>(d[o + 2]) << 16) |
           (static_cast<std::uint32_t>(d[o + 3]) << 24);
}

inline std::uint64_t rd64(const Bytes &d, std::size_t o) {
    return static_cast<std::uint64_t>(rd32(d, o)) |
           (static_cast<std::uint64_t>(rd32(d, o + 4)) << 32);
}

inline std::string cstr(const Bytes &d, std::size_t o) {
    if (o >= d.size()) return {};
    std::string s;
    for (std::size_t i = o; i < d.size() && d[i] != 0; ++i)
        s.push_back(static_cast<char>(d[i]));
    return s;
}

struct Section {
    std::uint64_t va = 0;
    Bytes code;
};

struct BinaryInfo {
    enum class Format { PE32, PE32PLUS, ELF64 };

    Format format = Format::ELF64;
    std::string path;
    unsigned bits = 0;
    std::uint64_t imageBase = 0;
    std::uint16_t characteristics = 0;
    bool hasCharacteristics = false;
    std::map<std::string, std::uint64_t> symbols;
    std::map<std::string, std::uint64_t> imports;
    std::vector<Section> executable;

    bool aslr() const { return hasCharacteristics && (characteristics & 0x0020U) != 0; }
    bool dep() const { return hasCharacteristics && (characteristics & 0x0040U) != 0; }

    std::uint64_t symbol(const std::string &name) const {
        auto it = symbols.find(name);
        if (it == symbols.end()) it = symbols.find("_" + name);
        if (it == symbols.end()) throw std::runtime_error("symbol not found: " + name);
        return it->second;
    }

    std::uint64_t imported(const std::string &name) const {
        auto it = imports.find(name);
        if (it == imports.end()) throw std::runtime_error("import not found: " + name);
        return it->second;
    }

    bool bytesAt(std::uint64_t va, std::initializer_list<std::uint8_t> pattern) const {
        const std::size_t n = pattern.size();
        for (const Section &sec : executable) {
            if (va < sec.va) continue;
            const std::uint64_t delta = va - sec.va;
            if (delta + n > sec.code.size()) continue;
            std::size_t i = 0;
            for (std::uint8_t byte : pattern) {
                if (sec.code[static_cast<std::size_t>(delta) + i] != byte) break;
                ++i;
            }
            if (i == n) return true;
        }
        return false;
    }

    std::uint64_t findPivot() const {
        for (const Section &sec : executable) {
            for (std::size_t i = 0; i + 2 <= sec.code.size(); ++i) {
                if (sec.code[i] == 0xff && sec.code[i + 1] == 0xe4)
                    return sec.va + i;
            }
        }
        throw std::runtime_error("no jmp rsp/esp gadget found");
    }
};

inline Bytes readFile(const std::string &path) {
    std::ifstream f(path, std::ios::binary);
    if (!f) throw std::runtime_error("cannot open " + path);
    return Bytes(std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>());
}

inline BinaryInfo readPE(const Bytes &d, const std::string &path) {
    if (d.size() < 64 || d[0] != 'M' || d[1] != 'Z') throw std::runtime_error("not a PE image");
    const std::size_t pe = rd32(d, 0x3c);
    if (rd32(d, pe) != 0x00004550U) throw std::runtime_error("bad PE signature");

    const std::uint16_t nsections = rd16(d, pe + 6);
    const std::uint32_t symptr = rd32(d, pe + 12);
    const std::uint32_t nsyms = rd32(d, pe + 16);
    const std::uint16_t optsize = rd16(d, pe + 20);
    const std::size_t opt = pe + 24;
    const std::uint16_t magic = rd16(d, opt);

    BinaryInfo info;
    info.path = path;
    info.hasCharacteristics = true;
    info.characteristics = rd16(d, opt + 70);
    if (magic == 0x10b) {
        info.format = BinaryInfo::Format::PE32;
        info.bits = 32;
        info.imageBase = rd32(d, opt + 28);
    } else if (magic == 0x20b) {
        info.format = BinaryInfo::Format::PE32PLUS;
        info.bits = 64;
        info.imageBase = rd64(d, opt + 24);
    } else {
        throw std::runtime_error("unsupported PE optional header");
    }

    struct PeSection { std::uint32_t va, vsize, rawSize, rawPtr; };
    std::vector<PeSection> sections;
    const std::size_t table = opt + optsize;
    for (std::size_t i = 0; i < nsections; ++i) {
        const std::size_t off = table + i * 40;
        sections.push_back({rd32(d, off + 12), rd32(d, off + 8),
                            rd32(d, off + 16), rd32(d, off + 20)});
        const std::uint32_t flags = rd32(d, off + 36);
        if ((flags & 0x20000000U) && sections.back().rawSize &&
            static_cast<std::size_t>(sections.back().rawPtr) + sections.back().rawSize <= d.size()) {
            Section sec;
            sec.va = info.imageBase + sections.back().va;
            sec.code.assign(d.begin() + sections.back().rawPtr,
                            d.begin() + sections.back().rawPtr + sections.back().rawSize);
            info.executable.push_back(std::move(sec));
        }
    }

    auto rvaToOffset = [&](std::uint32_t rva) -> std::size_t {
        for (const PeSection &s : sections) {
            const std::uint32_t span = std::max(s.vsize, s.rawSize);
            if (rva >= s.va && span && rva - s.va < span)
                return static_cast<std::size_t>(s.rawPtr) + (rva - s.va);
        }
        throw std::runtime_error("RVA not mapped by any section: " + std::to_string(rva));
    };

    const std::size_t dd = opt + (info.bits == 32 ? 96 : 112);
    const std::uint32_t importRva = rd32(d, dd + 8);
    const std::uint32_t importSize = rd32(d, dd + 12);
    if (importRva && importSize) {
        std::size_t desc = rvaToOffset(importRva);
        for (;;) {
            if (desc + 20 > d.size()) break;
            const std::uint32_t iltRva = rd32(d, desc);
            const std::uint32_t iatRva = rd32(d, desc + 16);
            const std::uint32_t dllRva = rd32(d, desc + 12);
            if (!iltRva && !iatRva && !dllRva) break;

            const std::uint32_t lookupRva = iltRva ? iltRva : iatRva;
            const std::size_t lookupOff = rvaToOffset(lookupRva);
            const std::size_t stride = info.bits / 8;
            const std::uint64_t ordinalFlag = info.bits == 32 ? 0x80000000ULL
                                                              : 0x8000000000000000ULL;

            for (std::size_t idx = 0;; ++idx) {
                const std::uint64_t entry = info.bits == 32
                    ? rd32(d, lookupOff + idx * stride)
                    : rd64(d, lookupOff + idx * stride);
                if (entry == 0) break;
                if (entry & ordinalFlag) continue;

                const std::uint32_t hintRva = static_cast<std::uint32_t>(entry & 0x7fffffffULL);
                const std::string name = cstr(d, rvaToOffset(hintRva) + 2);
                if (!name.empty())
                    info.imports[name] = info.imageBase + iatRva + idx * stride;
            }
            desc += 20;
        }
    }

    if (symptr && nsyms) {
        const std::size_t strtab = static_cast<std::size_t>(symptr) + nsyms * 18;
        std::size_t i = 0;
        while (i < nsyms) {
            const std::size_t off = static_cast<std::size_t>(symptr) + i * 18;
            std::string name;
            if (rd32(d, off) == 0) name = cstr(d, strtab + rd32(d, off + 4));
            else name = cstr(d, off);
            const std::uint32_t value = rd32(d, off + 8);
            const std::int16_t secnum = static_cast<std::int16_t>(rd16(d, off + 12));
            const std::uint8_t naux = d[off + 17];
            if (!name.empty() && secnum >= 1 && static_cast<std::size_t>(secnum) <= sections.size())
                info.symbols[name] = info.imageBase + sections[secnum - 1].va + value;
            i += 1 + naux;
        }
    }
    return info;
}

inline BinaryInfo readELF64(const Bytes &d, const std::string &path) {
    if (d.size() < 64 || d[0] != 0x7f || d[1] != 'E' || d[2] != 'L' || d[3] != 'F' ||
        d[4] != 2 || d[5] != 1)
        throw std::runtime_error("only little-endian 64-bit ELF is supported");

    const std::uint64_t shoff = rd64(d, 0x28);
    const std::uint16_t shentsize = rd16(d, 0x3a);
    const std::uint16_t shnum = rd16(d, 0x3c);

    struct RawSection { std::uint32_t type; std::uint64_t flags, addr, offset, size, link, entsize; };
    std::vector<RawSection> raw;
    for (std::size_t i = 0; i < shnum; ++i) {
        const std::size_t off = static_cast<std::size_t>(shoff) + i * shentsize;
        raw.push_back({rd32(d, off + 4), rd64(d, off + 8), rd64(d, off + 16),
                       rd64(d, off + 24), rd64(d, off + 32), rd32(d, off + 40),
                       rd64(d, off + 56)});
    }

    BinaryInfo info;
    info.path = path;
    info.format = BinaryInfo::Format::ELF64;
    info.bits = 64;

    for (const RawSection &s : raw) {
        if ((s.flags & 0x4U) && s.type == 1 && s.size &&
            s.offset + s.size <= d.size()) {
            Section sec;
            sec.va = s.addr;
            sec.code.assign(d.begin() + s.offset, d.begin() + s.offset + s.size);
            info.executable.push_back(std::move(sec));
        }
    }

    auto symtab = std::find_if(raw.begin(), raw.end(),
                               [](const RawSection &s) { return s.type == 2; });
    if (symtab == raw.end()) return info;
    if (symtab->link >= raw.size()) throw std::runtime_error("bad .symtab sh_link");
    const RawSection &strs = raw[symtab->link];
    const std::size_t stride = symtab->entsize ? symtab->entsize : 24;
    for (std::uint64_t pos = symtab->offset; pos + stride <= symtab->offset + symtab->size;
         pos += stride) {
        const std::uint32_t nameoff = rd32(d, static_cast<std::size_t>(pos));
        const std::uint16_t shndx = rd16(d, static_cast<std::size_t>(pos + 6));
        const std::uint64_t value = rd64(d, static_cast<std::size_t>(pos + 8));
        if (shndx && nameoff < strs.size) {
            const std::string name = cstr(d, static_cast<std::size_t>(strs.offset + nameoff));
            if (!name.empty()) info.symbols[name] = value;
        }
    }
    return info;
}

inline BinaryInfo inspect(const std::string &path) {
    const Bytes d = readFile(path);
    if (d.size() >= 2 && d[0] == 'M' && d[1] == 'Z') return readPE(d, path);
    if (d.size() >= 4 && d[0] == 0x7f && d[1] == 'E' && d[2] == 'L' && d[3] == 'F')
        return readELF64(d, path);
    throw std::runtime_error("unrecognised binary format: " + path);
}

}

#endif
