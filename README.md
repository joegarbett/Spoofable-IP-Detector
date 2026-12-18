# Spoofable IP Detector

Spoofable IP Detector is a static source scanner for access controls that may
trust a client IP header without checking the address of the connecting proxy.
It runs on Kali Linux with Python 3.9 or newer and Git. The scanner itself uses
only the Python standard library.

It reports **candidates for manual review**. It reads source files and does not
send requests to the software being scanned. It cannot establish whether an
application is exploitable from the internet.

## Why this check matters

Cloudflare can pass a visitor's IP address to an origin in `CF-Connecting-IP`
or `True-Client-IP`. An application can use that address for an IP allowlist or
blocklist after confirming that the network connection came from a trusted
Cloudflare proxy. If the origin also accepts direct requests and trusts the
header without checking the connecting peer, a client may be able to supply
its own header value.

The scanner also recognizes `X-Original-IP`, `X-Original-Forwarded-For`,
`X-Forwarded-For`, and `X-Real-IP`. These headers are used by other proxies as
well. Their presence alone does not imply that a project uses Cloudflare.

## Install on Kali Linux

Install Git and pipx, clone this repository, then install the CLI.

```sh
sudo apt update
sudo apt install git pipx
git clone https://github.com/joegarbett/Spoofable-IP-Detector.git
cd Spoofable-IP-Detector
pipx install .
spoofable-ip-detector --help
```

If the command is unavailable after installation, run `pipx ensurepath` and
start a new shell. You can also run from the checkout without installing it.

```sh
PYTHONPATH=src python3 -m spoofable_ip_detector.cli --help
```

## Scan source code

Pass a local directory, a source file, or a public HTTPS Git repository URL.
Multiple targets can be supplied in one command.

```sh
spoofable-ip-detector ./my-app
spoofable-ip-detector ./service/api.py
spoofable-ip-detector https://github.com/OWNER/REPO.git
spoofable-ip-detector ./my-app https://github.com/OWNER/REPO.git
```

For a longer set of targets, put one path or URL on each line of a UTF-8 file.
Blank lines and lines beginning with `#` are ignored.

```text
./my-app
https://github.com/OWNER/REPO.git
```

```sh
spoofable-ip-detector --repo-list repos.txt
```

For HTTPS targets, the CLI makes a shallow Git clone in a temporary directory
and removes it after the scan. The scan reads the cloned source. It does not
contact the repository's running application.

## Discover repositories with GitHub code search

The optional `--github-query` argument searches GitHub code for a term, then
scans distinct public repositories in the results. GitHub requires an API token
for code search. Supply it through the `GITHUB_TOKEN` environment variable.
Keep the token out of repository files and shell history.

```sh
spoofable-ip-detector --github-query 'CF-Connecting-IP' --max-repos 20
spoofable-ip-detector --github-query 'X-Original-IP' --max-repos 10 --format json
```

`--max-repos` defaults to 20 and accepts values from 1 to 100. GitHub search
ranking, indexing, and API limits affect which repositories are scanned. Search
is a discovery aid and does not provide a complete inventory of affected
software.

## Read the findings

The text output identifies the header read and the nearest IP restriction
marker in the same file. A typical result looks like this.

```text
./my-app: 1 candidate(s)
  api.py:12 CF-Connecting-IP near IP restriction at line 13
    header: client_ip = request.headers.get("CF-Connecting-IP")
    restriction: if client_ip not in ALLOWED_IPS:
```

Start at the reported lines and trace how `client_ip` reaches the access check.
Then inspect the route's proxy configuration and determine whether the
application checks the **network peer address** against the trusted proxy
ranges before using the header. For Cloudflare, use its
[published IPv4 and IPv6 ranges](https://www.cloudflare.com/ips/) and keep
them current. Also check whether an origin can receive direct traffic that
bypasses the expected proxy path.

The `severity` value is `medium` for every current finding. It is a review
priority, not a measured exploitability rating.

## JSON output and exit codes

Use JSON for scripts or CI. `--fail-on-findings` makes a completed scan return
status 1 when it finds at least one candidate.

```sh
spoofable-ip-detector ./my-app --format json --fail-on-findings
```

The JSON object contains `results`, `errors`, and `finding_count`. Each result
has a `target` and a `findings` array. A finding includes `path`, `line`,
`header`, `restriction_line`, `header_source`, `restriction_source`, `rule`, and
`severity`. Paths are relative to the scanned directory. An error records the
target and an error message.

| Exit code | Meaning |
| --- | --- |
| `0` | Scan completed. This also covers findings unless `--fail-on-findings` is set. |
| `1` | Scan completed with candidates and `--fail-on-findings` was set. |
| `2` | At least one target or GitHub search failed. Other targets may still have results. |

## How detection works

The scanner checks supported source files for a recognized header name and an
IP restriction marker within 40 lines of one another. Markers include names
such as `ALLOWED_IPS`, `ip_allowlist`, `blocked_ips`, and `denylist`. It reports
the closest restriction marker for each matching header occurrence.

A candidate is omitted when the nearby code before the restriction contains
all three of these signals.

1. A peer address reference such as `remote_addr` or `RemoteAddr`.
2. A proxy range reference such as `CLOUDFLARE_CIDRS` or `trusted_proxies`.
3. An address or range check such as `ip_address`, `cidr`, or `contains`.

This is a text heuristic. The three signals do not prove that the correct
validation runs on every request. Code that validates the proxy in another
file, middleware, web server, or network layer may still produce a finding.
Code that uses different names, splits the relevant logic across files, or
falls outside the 40-line window may be missed. Comments on the same line as
code and test fixtures can also affect results. Review the full request path
before treating a finding as a vulnerability.

The scanner reads Python, JavaScript, TypeScript, Go, PHP, Ruby, Java, Kotlin,
Rust, C#, C, C++, Lua, shell, Elixir, Perl, and Swift source extensions. It
skips symlinked files, common dependency and build directories, and directories
named `test`, `tests`, `__tests__`, or `spec`. Files larger than 1,000,000 bytes
are skipped by default. Use `--max-file-bytes` to change the file limit.

## Command options

| Option | Use |
| --- | --- |
| `targets` | One or more local paths or HTTPS Git repository URLs. |
| `--repo-list FILE` | Add targets from a UTF-8 file. |
| `--github-query QUERY` | Discover public repositories through GitHub code search. Requires `GITHUB_TOKEN`. |
| `--max-repos N` | Limit repositories discovered by GitHub search. Default 20, maximum 100. |
| `--format text\|json` | Select output format. Default `text`. |
| `--max-file-bytes N` | Set the largest source file to read. Default 1,000,000. |
| `--fail-on-findings` | Return status 1 for a completed scan with candidates. |

## Troubleshooting

- If an HTTPS target fails to clone, check its URL and Git access. Clone
  failures appear in `errors` or on standard error.
- If GitHub search returns HTTP 401 or 403, check that `GITHUB_TOKEN` is valid
  and can use the code search API. Search errors do not stop local targets from
  being scanned.
- If no candidates appear, check whether the relevant source file extension
  and directory are included. Zero findings do not establish that the access
  control is safe.

## Develop and test

Run the tests from the repository root.

```sh
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

The CLI lives in `src/spoofable_ip_detector/cli.py`. Detection rules and file
selection live in `src/spoofable_ip_detector/scanner.py`.

## License

MIT. See [LICENSE](LICENSE).
