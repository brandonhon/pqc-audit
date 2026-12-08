# Command line

## The app

```sh
pqc-audit                  # opens the audit in your browser
sudo pqc-audit             # as root: also sshd -T and every user's keys
pqc-audit -no-browser      # prints a private link instead of opening a browser
```

| Option | Meaning |
|---|---|
| `-no-browser` | Print the private link instead of opening a browser |
| `-addr 127.0.0.1:7720` | Where to listen: `127.0.0.1`, `::1` or `localhost`, with a port. If the default port is busy, another one is picked |
| `-idle-quit 5m` | Quit this long after the last browser tab closes (`0`: never) |
| `-version` | Print the version |

`pqc-audit help` and `pqc-audit version` work too.

**On a server over SSH**, run it with `-no-browser`, forward the port from
your own computer, and open the link it prints:

```sh
ssh -L 7720:127.0.0.1:7720 server
```

## `pqc-audit scan`

`scan` runs the audit in the terminal and prints a report, for servers, cron,
Ansible or CI. Options can go before or after the targets.

```sh
pqc-audit scan local                                  # this computer
sudo pqc-audit scan -format json -o audit.json local  # as root, saved as JSON
pqc-audit scan ssh git.example.com user@host:2222     # SSH servers
pqc-audit scan tls example.com smtp://mail.example.com postgres://db:5432
pqc-audit scan tls -f hosts.txt -format pdf -o report.pdf
```

| Option | Meaning |
|---|---|
| `-format` | `text` (the default), `pdf`, `csv`, `json`, `markdown` or `cbom` |
| `-o FILE` | Write the report to a file (readable only by you). A PDF needs it unless the output is redirected |
| `-f FILE` | Read more targets from a file, one per line. `-` reads standard input, and `#` starts a comment |
| `-verbose` | Text: also list passed checks and notes |
| `-no-color` | Text: no colors |
| `-git-remotes` | Local: also check the SSH servers your git remotes point at |
| `-parallel 4` | How many remote targets to scan at once |

`pqc-audit scan -help` shows all of this with examples.

## Report formats

| Format | For |
|---|---|
| `text` | Reading in a terminal |
| `pdf` | Reading or sharing: the most important fixes first |
| `csv` | A spreadsheet: one row per place |
| `json` | Other tools: everything, including passed checks and notes |
| `markdown` | Tickets and wikis |
| `cbom` | An inventory: a CycloneDX 1.6 cryptography bill of materials |

The page in the browser downloads PDF, CSV and JSON.

## Exit status

| Code | Meaning |
|---|---|
| `0` | Nothing must be fixed |
| `1` | Something must be fixed |
| `2` | Usage error |
| `3` | A target could not be reached (and nothing must be fixed) |
| `4` | The report could not be written |
| `130` | Stopped with Ctrl+C; the report is partial |

In CI, a non-zero status fails the job. For example, this fails when a site
has something that must be fixed, and keeps the report:

```sh
pqc-audit scan -format markdown tls example.com > pqc.md
```
