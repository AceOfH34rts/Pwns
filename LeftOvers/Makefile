CC := gcc
CXX := g++
CFLAGS := -O0 -g -Wall -Wextra -Wpedantic -Werror -no-pie
CXXFLAGS := -O0 -g -Wall -Wextra -Wpedantic -Werror

BUILD_DIR := build
SRC_DIR := src
TEST_DIR := tests

VULN := $(BUILD_DIR)/vuln
EXPLOIT := $(BUILD_DIR)/exploit
TEST_BIN := $(BUILD_DIR)/test_lab

.PHONY: all clean test

all: $(VULN) $(EXPLOIT) $(TEST_BIN)

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

$(BUILD_DIR)/elfutil.o: $(SRC_DIR)/elfutil.cpp $(SRC_DIR)/elfutil.hpp | $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) -c $(SRC_DIR)/elfutil.cpp -o $@

$(VULN): $(SRC_DIR)/vuln.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -o $@ $(SRC_DIR)/vuln.c

$(EXPLOIT): $(SRC_DIR)/exploit.cpp $(BUILD_DIR)/elfutil.o $(SRC_DIR)/elfutil.hpp | $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) -o $@ $(SRC_DIR)/exploit.cpp $(BUILD_DIR)/elfutil.o

$(TEST_BIN): $(TEST_DIR)/test_lab.cpp $(BUILD_DIR)/elfutil.o $(SRC_DIR)/elfutil.hpp | $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) -I$(SRC_DIR) -o $@ $(TEST_DIR)/test_lab.cpp $(BUILD_DIR)/elfutil.o

test: all
	$(TEST_BIN)

clean:
	rm -rf $(BUILD_DIR)
