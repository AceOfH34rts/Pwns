CC := cc
CXX := c++
CCOPTS := -Wall -Wextra -Wpedantic -O0 -g -no-pie -fno-stack-protector
CXXOPTS := -Wall -Wextra -Wpedantic -O0 -g
BUILD := build

TARGET := $(BUILD)/vuln
DRIVER := $(BUILD)/exploit
TESTER := $(BUILD)/test_lab

.PHONY: all clean test policy

all: $(TARGET) $(DRIVER) $(TESTER)

$(BUILD):
	mkdir -p $(BUILD)

$(TARGET): src/vuln.c | $(BUILD)
	$(CC) $(CCOPTS) -o $@ $<

$(DRIVER): src/exploit.cpp src/lab_io.hpp | $(BUILD)
	$(CXX) $(CXXOPTS) -o $@ src/exploit.cpp

$(TESTER): tests/test_lab.cpp src/lab_io.hpp | $(BUILD)
	$(CXX) $(CXXOPTS) -o $@ tests/test_lab.cpp

test: all
	$(DRIVER)
	$(DRIVER) --dump
	$(DRIVER) --dry-run
	$(TESTER)

policy:
	@test ! -d $(BUILD) || { echo "build output present"; exit 1; }
	@test -z "$$(find . -type f -name '*.o' -print)" || { echo "object present"; exit 1; }
	@! grep -n -e '/[/]' -e '/[*]' src/vuln.c src/exploit.cpp src/lab_io.hpp tests/test_lab.cpp || { echo "source comment present"; exit 1; }

clean:
	rm -rf $(BUILD)
