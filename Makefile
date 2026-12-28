CC = gcc
PYTHON ?= python3
CFLAGS ?= -O2

LIB := build/libhids.so
OBJECTS := build/hids.o build/proc.o build/tcp.o

.PHONY: all native test-native test-memory clean

all: native

native: $(LIB)

$(LIB): $(OBJECTS)
	$(CC) -shared $(LDFLAGS) -o $@ $^ $(LDLIBS)

build/%.o: native/%.c native/hids.h Makefile | build
	$(CC) $(CPPFLAGS) $(CFLAGS) -std=c11 -Wall -Wextra -fPIC -c $< -o $@

build:
	mkdir -p $@

# The test calls "make native" so direct unittest discovery works too.
test-native:
	$(PYTHON) -B -m unittest discover -s tests -p 'test_native*.py' -v

MEMORY_TEST := tests/native_memory.c
MEMORY_FLAGS := -std=c11 -Wall -Wextra -g -O1 -Inative

build/native-memory: $(MEMORY_TEST) $(LIB) native/hids.h Makefile | build
	$(CC) $(CPPFLAGS) $(MEMORY_FLAGS) $< -Lbuild -lhids -Wl,-rpath,'$$ORIGIN' -o $@

# Instrument all C sources without changing the library loaded by ctypes.
build/native-sanitized: $(MEMORY_TEST) $(OBJECTS:build/%.o=native/%.c) native/hids.h Makefile | build
	$(CC) $(CPPFLAGS) $(MEMORY_FLAGS) -fno-omit-frame-pointer -fsanitize=address,undefined \
		-fno-sanitize-recover=all $(filter %.c,$^) -o $@

test-memory: build/native-memory build/native-sanitized
	valgrind --leak-check=full --show-leak-kinds=all --errors-for-leak-kinds=all \
		--track-origins=yes --error-exitcode=1 ./build/native-memory
	ASAN_OPTIONS=detect_leaks=1 ./build/native-sanitized

clean:
	$(RM) $(OBJECTS) $(LIB) build/native-memory build/native-sanitized
