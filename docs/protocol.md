# minidpi command protocol

One text line per request, ending in a newline. The reply starts with
OK or ERR.

| Request           | Success reply           | Error reply            |
|-------------------|-------------------------|------------------------|
| ping              | pong                    |                        |
| add-rule <text>   | OK rule <id>            | ERR <reason>           |
| del-rule <id>     | OK                      | ERR no such rule       |
| show              | OK <n> rules, then one line per rule |           |
| stats             | OK packets=0 dropped=0  |                        |

Unknown command: ERR unknown command
