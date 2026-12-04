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