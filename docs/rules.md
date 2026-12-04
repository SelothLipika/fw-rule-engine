# minidpi rule format

    <action> <proto> <src> <dst> <dport> [modbus func=<name|number>]

Examples:

    deny  tcp 10.0.0.0/24 any 502 modbus func=write
    allow tcp any any 502

| Field  | Allowed values |
|--------|----------------|
| action | allow, deny |
| proto  | tcp |
| src, dst | `any`, an IPv4 address a.b.c.d, or a.b.c.d/0-32 |
| dport  | 1 to 65535 |
| func   | read, write, or a number 1 to 127 |

Anything else is rejected with an error message. Traffic that matches
no rule is allowed (default policy).