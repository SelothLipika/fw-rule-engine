CC      = clang
CFLAGS  = -Wall -Wextra -Wpedantic -g -fsanitize=address,undefined

all: dpid dpictl

dpid: src/dpid.c src/rule.c src/rule.h src/engine.c src/engine.h
	$(CC) $(CFLAGS) -o dpid src/dpid.c src/rule.c src/engine.c -pthread -lpcap

dpictl: src/dpictl.c
	$(CC) $(CFLAGS) -o dpictl src/dpictl.c

test: tests/test_rule.c src/rule.c src/rule.h
	$(CC) $(CFLAGS) -o test_rule tests/test_rule.c src/rule.c
	./test_rule

.PHONY: all clean test

clean:
	rm -f dpid dpictl test_rule
	rm -rf *.dSYM
