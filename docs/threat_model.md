# minidpi threat model

A lightweight data-flow threat model for a learning project. It lists where
untrusted data enters, which check guards each step, how each check is
tested, and what is still open.

![Threat model](threat_model.svg)

## Inputs and checks

| # | Input | Threat | Check in the code | Evidence |
|---|-------|--------|-------------------|----------|
| 1 | Command line on the Unix socket | Over-long line, overflow, half-sent line | `read_line()` reads up to a newline, never past 512 bytes, replies `ERR line too long` | Manual run with a 600-character line and a line with no newline |
| 2 | Command word | Unknown or empty command | Fixed set of commands, anything else gets `ERR unknown command` | Manual run with bogus and empty commands |
| 3 | `add-rule` text and `del-rule` id | Malformed rule, bad address or port, integer overflow, extra words | `parse_rule()` checks every field; `del-rule` uses `strtol` with a range check | 45 unit tests, 300,000-iteration random-input stress test under AddressSanitizer and UBSan |
| 4 | Shared rule list and counters | Race between the command thread and the engine thread, too many rules | Rule list protected by a mutex, counters are atomic, at most 64 rules | 100 start/stop cycles with no leaked thread |
| 5 | Packet bytes: Ethernet, IPv4, TCP | Truncated or corrupt packets causing out-of-bounds reads | Every length is checked before the bytes it covers are read; damaged packets are counted as malformed | 25 packet tests, stress test with packets allocated at exact length |
| 6 | Modbus message in the TCP payload | Bad protocol id, wrong length field | Protocol id must be 0, length must be 2 to 254 and fit in the captured bytes | Packet tests and stress test |

## Known gaps

- **No authentication.** The protocol has no login. Access control relies on
  the permissions of the socket file `/tmp/dpid.sock`.
- **One client at a time, no read timeout.** A client that connects and sends
  nothing blocks the daemon.
- **No TCP reassembly.** A Modbus message split across packets, or a second
  message in the same packet, is not inspected, so a rule can be evaded.
- **Default policy is allow.** Traffic that matches no rule passes.
- **Rules are kept in memory only** and are lost on restart.
- **Replays one capture file.** There is no live capture.

## Not covered

This is a data-flow review of the inputs the code accepts. It is not a full
STRIDE analysis and it has not had an outside security review.
