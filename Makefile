CC = gcc
PYTHON ?= python3
CFLAGS ?= -O2

LIB := build/libhids.so
OBJECTS := build/hids.o build/proc.o build/tcp.o

.PHONY: all native test-native clean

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

clean:
	$(RM) $(OBJECTS) $(LIB)
