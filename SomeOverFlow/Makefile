CXX = x86_64-w64-mingw32-g++
CXXFLAGS = -O0 -Wall -Wextra -fno-stack-protector
LDFLAGS = -Wl,--no-dynamicbase,--no-nxcompat,--image-base,0x140000000

all: vuln.exe exploit.exe

vuln.exe: vuln.cpp
	$(CXX) $(CXXFLAGS) $(LDFLAGS) -o $@ $<

exploit.exe: exploit.cpp
	$(CXX) -O2 -Wall -Wextra -o $@ $<

run: all
	./exploit.exe

clean:
	rm -f vuln.exe exploit.exe payload.bin

.PHONY: all run clean
