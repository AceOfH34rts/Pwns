

#include "binfmt.hpp"
#include "cyclic.hpp"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>

namespace {

void usage(const char *argv0) {
    std::cerr << "usage:\n"
              << "  " << argv0 << " gen LENGTH [FILE]\n"
              << "  " << argv0 << " find HEX FILE\n";
}

void writeBinary(const std::string &path, const lab::Bytes &data) {
    if (path.empty()) {
        if (std::fwrite(data.data(), 1, data.size(), stdout) != data.size())
            throw std::runtime_error("short write to stdout");
        return;
    }
    std::ofstream f(path, std::ios::binary | std::ios::trunc);
    if (!f) throw std::runtime_error("cannot write " + path);
    f.write(reinterpret_cast<const char *>(data.data()), static_cast<std::streamsize>(data.size()));
}

}

int main(int argc, char **argv) {
    if (argc < 2) { usage(argv[0]); return 2; }
    const std::string command = argv[1];

    try {
        if (command == "gen") {
            if (argc < 3 || argc > 4) { usage(argv[0]); return 2; }
            const unsigned long length = std::strtoul(argv[2], nullptr, 0);
            const std::string path = argc == 4 ? argv[3] : std::string();
            writeBinary(path, lab::cyclic(static_cast<std::size_t>(length)));
            return 0;
        }
        if (command == "find") {
            if (argc != 4) { usage(argv[0]); return 2; }
            const lab::Bytes needle = lab::fromHex(argv[2]);
            const lab::Bytes haystack = lab::readFile(argv[3]);
            const long long offset = lab::cyclicFind(needle, haystack);
            std::cout << offset << '\n';
            return offset >= 0 ? 0 : 1;
        }
        usage(argv[0]);
        return 2;
    } catch (const std::exception &e) {
        std::cerr << "[-] " << e.what() << '\n';
        return 2;
    }
}
