# KVMI interface examples
CFLAGS  ?= -O2 -Wall -Wextra
CPPFLAGS += -I../kvmi

all: kvmi-client kvmi-test

kvmi-client: kvmi-client.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $<

kvmi-test: kvmi-test.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $<

clean:
	rm -f kvmi-client kvmi-test

.PHONY: all clean
