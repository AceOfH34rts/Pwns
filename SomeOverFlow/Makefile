CXX = x86_64-w64-mingw32-g++
CXXFLAGS = -O0 -Wall -Wextra -fno-stack-protector
LDLIBS = -lws2_32

all: vuln.exe exploit.exe

vuln.exe: vuln.cpp
	$(CXX) $(CXXFLAGS) $< $(LDLIBS) -o $@

exploit.exe: exploit.cpp
	$(CXX) $(CXXFLAGS) $< $(LDLIBS) -o $@

clean:
	rm -f vuln.exe exploit.exe
