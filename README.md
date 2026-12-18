# Spoofable IP Detector

A static source scanner for possible IP access controls that read a client IP
from a request header without a visible check of the connecting proxy. It runs
on Kali Linux with Python 3.9+ and Git. It uses only the Python standard library.

The scan recognizes `CF-Connecting-IP`, `True-Client-IP`, `X-Original-IP`,
`X-Original-Forwarded-For`, `X-Forwarded-For`, and `X-Real-IP`. The latter
headers are common outside Cloudflare too. A finding is a **candidate for
manual review**. A load balancer, web server, or another source file may
validate the peer before this code runs. A missing finding does not establish
that an application is safe.

## Install on Kali

```sh
sudo apt install git pipx
pipx install .
```

For a checkout without installation, run `PYTHONPATH=src python3 -m spoofable_ip_detector.cli`.

## Scan

```sh
spoofable-ip-detector ./my-app
spoofable-ip-detector https://github.com/OWNER/REPO.git
spoofable-ip-detector --repo-list repos.txt --format json
spoofable-ip-detector ./my-app --fail-on-findings
```

`repos.txt` contains one local path or public HTTPS Git repository URL per
line. Blank lines and lines beginning with `#` are ignored. The tool clones
HTTPS targets into a temporary directory and removes the clone afterward.
It scans source files up to 1 MB by default and skips dependencies and build
directories, including test directories. Use `--max-file-bytes` to change the
file size limit.

GitHub code search can find public repositories to scan. Supply a GitHub token
with access to code search as `GITHUB_TOKEN` in your environment. Keep the token
out of shell history and repository files.

```sh
spoofable-ip-detector --github-query 'CF-Connecting-IP' --max-repos 20
```

GitHub API limits, search ranking, and repository size affect coverage. The
search queries code, then clones each distinct public repository returned.

## Interpreting results

Each result shows the header read and the nearest IP restriction marker within
40 lines. The scanner omits a candidate if it sees a nearby combination of a
peer address, proxy range data, and an address range check. It does not perform
full data flow analysis or validate a running service. Review the complete
request path, including ingress and proxy configuration.

For Cloudflare, the relevant source check uses the network peer address and
Cloudflare's [published IPv4 and IPv6 ranges](https://www.cloudflare.com/ips/).
Only after that check should an application use `CF-Connecting-IP` or
`True-Client-IP` for access control. Keep the range list current, and ensure
direct requests cannot bypass the trusted proxy path.

Exit codes are `0` for a completed scan, `1` when `--fail-on-findings` finds a
candidate, and `2` when one or more targets could not be scanned. JSON output
includes both successful results and errors.

## Test

```sh
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

## License

MIT. See [LICENSE](LICENSE).
