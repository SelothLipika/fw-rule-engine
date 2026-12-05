# minidpi (fw-rule-engine)

One or two lines: a learning project, a mini firewall/DPI rule engine in C.
Built from public specs only. It replays pcap files and does not capture live traffic.

## Build and run

```
make
./dpid            # terminal 1
./dpictl ping     # terminal 2
```

## Example session

```
$ ./dpictl add-rule deny tcp 10.0.0.0/24 any 502 modbus func=write
OK rule 1
$ ./dpictl add-rule allow tcp any any 502
OK rule 2
$ ./dpictl add-rule allow tcp any any 70000
ERR invalid port '70000'
$ ./dpictl show
OK 2 rules
1 deny tcp 10.0.0.0/24 any 502 modbus func=write
2 allow tcp any any 502
$ ./dpictl del-rule 1
OK rule deleted
$ ./dpictl stats
OK packets=0 dropped=0
```

## Progress

- Phase 1: Unix socket ping/pong (done)
- Phase 2: command protocol (done)
- Phase 3: rule validation with unit tests (done)
- Phase 4: engine starts on the first valid rule, stops on the last (done)
- Phase 5: packet engine with pcap, Ethernet/IP/TCP parsing (in progress)
- Phase 6: Modbus inspection (planned)
- Phase 7: fuzzing, CI (planned)

## Limits

- Replays pcap files only
- One client at a time
- Rules are kept in memory and lost on restart
