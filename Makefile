CC ?= gcc
CFLAGS ?= -std=c17 -O2 -Wall -Wextra -Wpedantic -Wconversion -Wshadow
LDFLAGS ?=

BIN := picoreplicate
LIB := libpicoreplicate.a
OBJ := picoreplicate.o
SRC := src/picoreplicate.c
HDR := src/picoreplicate.h

.PHONY: all clean test

all: $(BIN) $(LIB)

$(BIN): $(SRC) $(HDR)
	$(CC) $(CFLAGS) -o $@ $(SRC) $(LDFLAGS)

$(OBJ): $(SRC) $(HDR)
	$(CC) $(CFLAGS) -DPICOREPLICATE_NO_MAIN -c -o $@ $(SRC)

$(LIB): $(OBJ)
	ar rcs $@ $(OBJ)

test: $(SRC) $(HDR)
	$(CC) $(CFLAGS) -DPICOREPLICATE_TEST -o picoreplicate_test $(SRC) $(LDFLAGS)
	./picoreplicate_test
	$(CC) $(CFLAGS) -DPICOREPLICATE_NO_MAIN -c -o picoreplicate_api_test.o $(SRC)

clean:
	rm -f $(BIN) $(LIB) $(OBJ) picoreplicate_test picoreplicate_api_test.o
