SHELL   := /bin/sh
CC      ?= gcc
CXX     ?= g++
CC32    ?= i686-w64-mingw32-gcc
CC64    ?= x86_64-w64-mingw32-gcc
BUILD   ?= build

CFLAGS   = -O0 -g -fno-stack-protector -fno-omit-frame-pointer -Iinclude
CXXFLAGS = -O2 -Wall -Wextra -Iinclude

TOOL_HEADERS = include/binfmt.hpp include/payload.hpp include/shellcode.hpp include/cyclic.hpp include/lab_config.h

MINGW_CXXFLAGS = -O2 -Wall -Wextra -Iinclude -static -static-libgcc -static-libstdc++
MINGW_LIBS     = -lws2_32

.PHONY: all test test-remote clean
all: $(BUILD)/vuln_x86.exe $(BUILD)/vuln_x64.exe $(BUILD)/vuln_native \
     $(BUILD)/pe_flags $(BUILD)/cyclic $(BUILD)/exploit $(BUILD)/server \
     $(BUILD)/exploit_x64.exe $(BUILD)/server_x64.exe $(BUILD)/tests

$(BUILD):
	mkdir -p $(BUILD)

$(BUILD)/vuln_x86.exe: src/vuln.c include/lab_config.h | $(BUILD)
	$(CC32) $(CFLAGS) -Wl,--image-base,0x41410000 -Wl,--disable-dynamicbase -Wl,--disable-nxcompat -o $@ $<

$(BUILD)/pe_flags: src/pe_flags.cpp include/binfmt.hpp | $(BUILD)
	$(CXX) $(CXXFLAGS) -o $@ $<

$(BUILD)/vuln_x64.exe: src/vuln.c include/lab_config.h $(BUILD)/pe_flags | $(BUILD)
	$(CC64) $(CFLAGS) -Wl,--image-base,0x41410000 -Wl,--disable-dynamicbase -Wl,--disable-nxcompat -o $@ $<
	./$(BUILD)/pe_flags $@ --clear-nx --clear-aslr

$(BUILD)/vuln_native: src/vuln.c include/lab_config.h | $(BUILD)
	$(CC) $(CFLAGS) -no-pie -z execstack -o $@ $<

$(BUILD)/cyclic: src/cyclic.cpp $(TOOL_HEADERS) | $(BUILD)
	$(CXX) $(CXXFLAGS) -o $@ $<

$(BUILD)/exploit: src/exploit.cpp $(TOOL_HEADERS) | $(BUILD)
	$(CXX) $(CXXFLAGS) -o $@ $<

$(BUILD)/server: src/server.cpp | $(BUILD)
	$(CXX) $(CXXFLAGS) -o $@ $<

$(BUILD)/exploit_x64.exe: src/exploit.cpp $(TOOL_HEADERS) | $(BUILD)
	x86_64-w64-mingw32-g++ $(MINGW_CXXFLAGS) -o $@ $< $(MINGW_LIBS)

$(BUILD)/server_x64.exe: src/server.cpp | $(BUILD)
	x86_64-w64-mingw32-g++ $(MINGW_CXXFLAGS) -o $@ $< $(MINGW_LIBS)

$(BUILD)/tests: tests/test_lab.cpp $(TOOL_HEADERS) | $(BUILD)
	$(CXX) $(CXXFLAGS) -o $@ $<

test: all
	./$(BUILD)/tests
	./$(BUILD)/exploit $(BUILD)/vuln_native

test-remote: all
	@timeout 20s ./$(BUILD)/server $(BUILD)/vuln_native 4444 127.0.0.1 & srv=$$!; \
	sleep 1; \
	./$(BUILD)/exploit $(BUILD)/vuln_native --host 127.0.0.1 --port 4444; rc=$$?; \
	wait $$srv 2>/dev/null || true; \
	exit $$rc

clean:
	rm -rf $(BUILD)
