CC ?= cc
CPPFLAGS += -I../include -I../include/linux/x86_64
CFLAGS ?= -O1 -g -Wall -Wextra -Wno-unused-parameter
SANITIZERS ?= -fsanitize=address,undefined

.PHONY: check clean
check: protocol
	ASAN_OPTIONS=detect_leaks=1 ./protocol

protocol: protocol.c ../src/kvmi.c
	$(CC) $(CPPFLAGS) $(CFLAGS) $(SANITIZERS) -pthread -o $@ protocol.c

clean:
	rm -f protocol
