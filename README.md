# minidpi (fw-rule-engine)

[![CI](https://github.com/SelothLipika/fw-rule-engine/actions/workflows/ci.yml/badge.svg)](https://github.com/SelothLipika/fw-rule-engine/actions/workflows/ci.yml)

A learning project, a mini firewall/DPI rule engine in C.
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
```
The engine replays `tests/sample.pcap` (4 packets, one of them truncated) and applies the rules:

```
$ ./dpictl add-rule deny tcp any any 502
OK rule 1
$ ./dpictl stats
OK engine=on packets=4 malformed=1 allowed=1 dropped=2
$ ./dpictl del-rule 1
OK rule deleted
$ ./dpictl add-rule allow tcp any any 502
OK rule 2
$ ./dpictl stats
OK engine=on packets=4 malformed=1 allowed=3 dropped=0
$ ./dpictl del-rule 2
OK rule deleted
```
A rule that matches only Modbus writes (function codes 5, 6, 15 and 16):

```
$ ./dpictl add-rule deny tcp any any 502 modbus func=write
OK rule 1
$ ./dpictl stats
OK engine=on packets=4 malformed=1 allowed=2 dropped=1
$ ./dpictl del-rule 1
OK rule deleted
```

## Progress

- Phase 1: Unix socket ping/pong (done)
- Phase 2: command protocol (done)
- Phase 3: rule validation with unit tests (done)
- Phase 4: engine starts on the first valid rule, stops on the last (done)
- Phase 5: packet engine reads a pcap, parses Ethernet/IP/TCP, matches rules (done)
- Phase 6: Modbus inspection (done)
- Phase 7: Hardening: sanitizers, static analysis (cppcheck), random-input stress test, CI, threat model (done)

## Testing

```
make test    # unit tests for the rule, packet and Modbus parsers
make lint    # static analysis with cppcheck
make fuzz    # random-input stress test: 300,000 random rules and packets
             # through the parsers, with AddressSanitizer and UBSan on
```
## Threat model

![Threat model](docs/threat_model.svg)

Inputs, validators and known gaps are listed in [docs/threat_model.md](docs/threat_model.md).

## Limits

- Replays one pcap file (`tests/sample.pcap`); no live capture
- IPv4 and TCP only; other traffic is allowed, because no rule can describe it
- Traffic that matches no rule is allowed (default policy)
- The engine reads the capture once when it starts; rules added afterwards apply on the next start
- Only the first Modbus message in a packet is inspected
- One client at a time; at most 64 rules
- Rules are kept in memory and lost on restart
- Start `dpid` from the project folder, since the capture path is relative

