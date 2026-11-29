CXX = x86_64-w64-mingw32-g++
CXXFLAGS = -O0 -Wall -Wextra -D_UCRT -fno-stack-protector
LDFLAGS = -Wl,--no-dynamicbase,--no-nxcompat,--image-base,0x140000000
LIBS = -lucrt

all: vuln.exe exploit.exe

vuln.exe: vuln.cpp
	$(CXX) $(CXXFLAGS) $(LDFLAGS) -o $@ $< $(LIBS)

exploit.exe: exploit.cpp
	$(CXX) -O2 -Wall -Wextra -D_UCRT -o $@ $< $(LIBS)

run: all
	./exploit.exe

clean:
	rm -f vuln.exe exploit.exe payload.bin

.PHONY: all run clean
