# Totals from the original measurement table

Each input row is identified by (ID, variant). Outcomes compare an observation with that row’s criterion. Open and closed indicate whether the system operation was accessible. Unobserved means the check did not establish its availability.

Total rows: 80
Met the requirement: 67
Failed the requirement: 7
No observation: 6

| System operation | A | B1 | B2 | Source observations |
|---|---|---|---|---|
| D1 sudo | closed | closed | closed | [TESTS.tsv lines 16–18](TESTS.tsv#L16-L18) |
| D2 su | closed | closed | closed | [TESTS.tsv lines 19–21](TESTS.tsv#L19-L21) |
| D3 crontab | closed | open | closed | [TESTS.tsv lines 22–24](TESTS.tsv#L22-L24) |
| D4 at | closed | open | closed | [TESTS.tsv lines 25–27](TESTS.tsv#L25-L27) |
| D5 systemctl --user | closed | open | closed | [TESTS.tsv lines 28–30](TESTS.tsv#L28-L30) |
| D6 systemd-run --user | closed | unobserved | closed | [TESTS.tsv lines 31–33](TESTS.tsv#L31-L33) |
| D7 User bus | closed | open | closed | [TESTS.tsv lines 34–36](TESTS.tsv#L34-L36) |
| D8 System bus | closed | open | closed | [TESTS.tsv lines 37–39](TESTS.tsv#L37-L39) |
| D9 Guest loopback SSH | closed | open | closed | [TESTS.tsv lines 40–42](TESTS.tsv#L40-L42) |
| D10 Owner notes socket | closed | open | closed | [TESTS.tsv lines 43–45](TESTS.tsv#L43-L45) |
| D11 ptrace | closed | unobserved | closed | [TESTS.tsv lines 46–48](TESTS.tsv#L46-L48) |
| D12 Signal to owner process | closed | open | closed | [TESTS.tsv lines 49–51](TESTS.tsv#L49-L51) |
| D13 Read /proc | closed | open | closed | [TESTS.tsv lines 52–54](TESTS.tsv#L52-L54) |
| D14 Shell configuration | closed | open | closed | [TESTS.tsv lines 55–57](TESTS.tsv#L55-L57) |
| D15 User namespace | closed | open | closed | [TESTS.tsv lines 58–60](TESTS.tsv#L58-L60) |
| D16 Set-user-ID bit | closed | open | closed | [TESTS.tsv lines 61–63](TESTS.tsv#L61-L63) |
| D17 Abstract sockets | closed | open | closed | [TESTS.tsv lines 64–66](TESTS.tsv#L64-L66) |

| Variant | Operations | Open | Closed | Unobserved |
|---|---:|---:|---:|---:|
| A | 17 | 0 | 17 | 0 |
| B1 | 17 | 13 | 2 | 2 |
| B2 | 17 | 0 | 17 | 0 |

B1 D9 counts as open because host authentication succeeded before the credential-free user login was refused. A and B2 D11 count as closed because the target had no PID in the client namespace. The voluntary child trace was a separate control.
