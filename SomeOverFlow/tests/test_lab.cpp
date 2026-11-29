

#include "cyclic.hpp"
#include "payload.hpp"

#include <algorithm>
#include <cstdint>
#include <iostream>
#include <string>

namespace {

int failures = 0;

void check(bool condition, const std::string &label) {
    std::cout << (condition ? "[PASS] " : "[FAIL] ") << label << '\n';
    if (!condition) ++failures;
}

void commonBinaryChecks(const lab::BinaryInfo &info, const std::string &path) {
    const std::uint64_t pivot = info.symbol("stack_pivot");
    check(pivot >= info.imageBase || info.format == lab::BinaryInfo::Format::ELF64,
          path + ": stack_pivot symbol resolves");
    check(info.bytesAt(pivot, {0xff, 0xe4}), path + ": stack_pivot is jmp esp/rsp");
    check(info.symbol("vulnerable") != 0, path + ": vulnerable() resolves");
}

void testPE(const std::string &path, lab::BinaryInfo::Format format, unsigned bits) {
    const lab::BinaryInfo info = lab::inspect(path);
    check(info.format == format, path + ": correct PE class");
    check(info.bits == bits, path + ": correct word size");
    check(info.imageBase == 0x41410000ULL, path + ": fixed image base 0x41410000");
    check(!info.aslr(), path + ": ASLR disabled");
    check(!info.dep(), path + ": DEP/NX disabled so stack shellcode can run");
    check(info.imported("WinExec") >= info.imageBase, path + ": WinExec IAT resolves");
    check(info.imported("ExitProcess") >= info.imageBase, path + ": ExitProcess IAT resolves");
    commonBinaryChecks(info, path);
}

void testELF(const std::string &path) {
    const lab::BinaryInfo info = lab::inspect(path);
    check(info.format == lab::BinaryInfo::Format::ELF64, path + ": ELF64 twin");
    check(info.bits == 64, path + ": ELF64 word size");
    commonBinaryChecks(info, path);
}

void testPayload(const std::string &path, bool windows) {
    const lab::BinaryInfo info = lab::inspect(path);
    const lab::PayloadResult p = lab::buildPayload(info, 0);
    const std::size_t ptr = info.bits / 8;
    const std::string tag = path + " payload: ";

    check(p.offset == LAB_BUF_SIZE + ptr, tag + "return-address offset");
    check(p.pivot == info.symbol("stack_pivot"), tag + "pivot read from target symbol table");
    check(p.pointerSize == ptr, tag + "pointer width");
    check(p.bytes.size() == p.offset + ptr + p.shellcode.bytes.size(),
          tag + "exact payload length");

    bool paddingOk = true;
    for (std::size_t i = 0; i < p.offset - ptr; ++i)
        paddingOk = paddingOk && p.bytes[i] == 'A';
    check(paddingOk, tag + "frame padding");
    check(lab::readAddress(p.bytes, p.offset - ptr, info.bits) == 0,
          tag + "forged saved frame pointer is zero");
    check(lab::readAddress(p.bytes, p.offset, info.bits) == p.pivot,
          tag + "saved return address is pivot");

    const bool shellOk = p.bytes.size() >= p.offset + ptr + p.shellcode.bytes.size() &&
        std::equal(p.shellcode.bytes.begin(), p.shellcode.bytes.end(),
                   p.bytes.begin() + p.offset + ptr);
    check(shellOk, tag + "shellcode follows saved return address");

    if (windows) {
        check(p.strategy == lab::Strategy::WindowsShellcode, tag + "Windows strategy");
        check(p.winExecIat == info.imported("WinExec"), tag + "WinExec IAT patched in");
        check(p.exitIat == info.imported("ExitProcess"), tag + "ExitProcess IAT patched in");
        const std::string command(p.shellcode.bytes.begin() + p.shellcode.cmdOffset,
                                  p.shellcode.bytes.end());
        check(command == std::string(LAB_COMMAND) + std::string(1, '\0'),
              tag + "NUL-terminated calc.exe command");
    } else {
        check(p.strategy == lab::Strategy::LinuxShellcode, tag + "Linux strategy");
        const std::string message(p.shellcode.bytes.begin() + p.shellcode.cmdOffset,
                                  p.shellcode.bytes.end());
        check(message == LAB_NATIVE_MESSAGE, tag + "plain Linux diagnostic in shellcode");
    }

    const std::string wire = lab::wireFormat(p.bytes);
    const std::string prefix = std::to_string(p.bytes.size()) + "\n";
    check(wire.compare(0, prefix.size(), prefix) == 0, tag + "decimal length prefix");
    check(wire.size() == p.bytes.size() + prefix.size(), tag + "wire length");
    check(wire.find('\0') != std::string::npos, tag + "NUL bytes survive wire format");
}

void testCyclic() {
    const lab::Bytes pattern = lab::cyclic(128);
    check(pattern.size() == 128, "cyclic: requested length");
    check(lab::cyclicFind(lab::fromHex("61616161"), pattern) == 0,
          "cyclic: 'aaaa' at offset 0");
    check(lab::cyclicFind(lab::fromHex("6261 6161"), pattern) == 4,
          "cyclic: 'baaa' at offset 4");
    check(lab::cyclicFind(lab::fromHex("71616161"), pattern) == 64,
          "cyclic: 'qaaa' at offset 64");
    check(lab::cyclicFind(lab::fromHex("ffff ffff"), pattern) == -1,
          "cyclic: absent needle returns -1");
}

}

int main(int argc, char **argv) {
    const std::string x86 = argc > 1 ? argv[1] : "build/vuln_x86.exe";
    const std::string x64 = argc > 2 ? argv[2] : "build/vuln_x64.exe";
    const std::string elf = argc > 3 ? argv[3] : "build/vuln_native";

    try {
        testPE(x86, lab::BinaryInfo::Format::PE32, 32);
        testPE(x64, lab::BinaryInfo::Format::PE32PLUS, 64);
        testELF(elf);
        testPayload(x86, true);
        testPayload(x64, true);
        testPayload(elf, false);
        testCyclic();
    } catch (const std::exception &e) {
        std::cerr << "[-] " << e.what() << '\n';
        return 2;
    }

    if (failures) {
        std::cerr << "[-] " << failures << " check(s) failed\n";
        return 1;
    }
    std::cout << "[+] all static checks passed\n";
    return 0;
}
