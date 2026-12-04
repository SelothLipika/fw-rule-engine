CC      = clang
CFLAGS  = -Wall -Wextra -Wpedantic -g -fsanitize=address,undefined

all: dpid dpictl

dpid: src/dpid.c src/rule.c src/rule.h
	$(CC) $(CFLAGS) -o dpid src/dpid.c src/rule.c

dpictl: src/dpictl.c
	$(CC) $(CFLAGS) -o dpictl src/dpictl.c

clean:
	rm -f dpid dpictl
	rm -rf *.dSYM
