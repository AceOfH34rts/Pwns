

#include "binfmt.hpp"

#include <cstdint>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>

namespace {

std::size_t characteristicsOffset(const lab::Bytes &d) {
    if (d.size() < 64 || d[0] != 'M' || d[1] != 'Z')
        throw std::runtime_error("not a PE image");
    const std::size_t pe = lab::rd32(d, 0x3c);
    if (lab::rd32(d, pe) != 0x00004550U) throw std::runtime_error("bad PE signature");
    return pe + 24 + 70;
}

void usage(const char *argv0) {
    std::cerr << "usage: " << argv0
              << " FILE [--show] [--set-nx] [--clear-nx] [--set-aslr] [--clear-aslr]\n";
}

}

int main(int argc, char **argv) {
    if (argc < 2) { usage(argv[0]); return 2; }
    const std::string path = argv[1];
    bool setNx = false, clearNx = false, setAslr = false, clearAslr = false, show = false;
    for (int i = 2; i < argc; ++i) {
        const std::string a = argv[i];
        if (a == "--set-nx") setNx = true;
        else if (a == "--clear-nx") clearNx = true;
        else if (a == "--set-aslr") setAslr = true;
        else if (a == "--clear-aslr") clearAslr = true;
        else if (a == "--show") show = true;
        else { usage(argv[0]); return 2; }
    }

    try {
        lab::Bytes data = lab::readFile(path);
        const std::size_t off = characteristicsOffset(data);
        const std::uint16_t before = lab::rd16(data, off);
        std::uint16_t after = before;
        if (setNx) after |= 0x0040U;
        if (clearNx) after = static_cast<std::uint16_t>(after & ~0x0040U);
        if (setAslr) after |= 0x0020U;
        if (clearAslr) after = static_cast<std::uint16_t>(after & ~0x0020U);

        if (after != before) {
            data[off] = static_cast<std::uint8_t>(after & 0xffU);
            data[off + 1] = static_cast<std::uint8_t>(after >> 8);
            std::ofstream f(path, std::ios::binary | std::ios::trunc);
            if (!f) throw std::runtime_error("cannot write " + path);
            f.write(reinterpret_cast<const char *>(data.data()),
                    static_cast<std::streamsize>(data.size()));
        }
        std::cout << path << ": 0x" << std::hex << before << " -> 0x" << after << std::dec
                  << " (DYNAMIC_BASE=" << ((after & 0x0020U) ? "on" : "off")
                  << ", NX_COMPAT=" << ((after & 0x0040U) ? "on" : "off") << ")\n";
        (void)show;
        return 0;
    } catch (const std::exception &e) {
        std::cerr << "[-] " << e.what() << '\n';
        return 2;
    }
}
