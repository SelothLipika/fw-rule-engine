CC      = clang
CFLAGS  = -Wall -Wextra -Wpedantic -g -fsanitize=address,undefined

all: dpid dpictl

dpid: src/dpid.c src/rule.c src/rule.h src/engine.c src/engine.h src/pkt.c src/pkt.h
	$(CC) $(CFLAGS) -o dpid src/dpid.c src/rule.c src/engine.c src/pkt.c -pthread -lpcap

dpictl: src/dpictl.c
	$(CC) $(CFLAGS) -o dpictl src/dpictl.c

test: tests/test_rule.c src/rule.c src/rule.h tests/test_pkt.c src/pkt.c src/pkt.h
	$(CC) $(CFLAGS) -o test_rule tests/test_rule.c src/rule.c
	./test_rule
	$(CC) $(CFLAGS) -o test_pkt tests/test_pkt.c src/pkt.c
	./test_pkt

.PHONY: all clean test lint fuzz

clean:
	rm -f dpid dpictl test_rule test_pkt fuzz_random
	rm -rf *.dSYM

lint:
	cppcheck --inline-suppr --enable=warning,style,performance,portability --inconclusive --std=c11 src/ tests/

fuzz: tests/fuzz_random.c src/rule.c src/pkt.c src/rule.h src/pkt.h
	$(CC) $(CFLAGS) -O1 -o fuzz_random tests/fuzz_random.c src/rule.c src/pkt.c
	./fuzz_random 300000
