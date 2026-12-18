"""Command line entry point."""

import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import os
from urllib.parse import urlparse
from urllib.parse import urlencode
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError
from typing import List, Optional

from .scanner import MAX_FILE_BYTES, Finding, scan_path


def _is_public_git_url(value: str) -> bool:
    parsed = urlparse(value)
    return parsed.scheme == "https" and bool(parsed.hostname) and bool(parsed.path.strip("/"))


def _search_github(query: str, limit: int) -> List[str]:
    token = os.environ.get("GITHUB_TOKEN")
    if not token:
        raise ValueError("--github-query requires GITHUB_TOKEN for GitHub code search")
    found: List[str] = []
    page = 1
    while len(found) < limit:
        url = "https://api.github.com/search/code?" + urlencode({
            "q": query + " in:file", "per_page": min(100, limit), "page": page,
        })
        request = Request(url, headers={
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {token}",
            "User-Agent": "spoofable-ip-detector/0.1",
        })
        try:
            with urlopen(request, timeout=30) as response:
                payload = json.load(response)
        except HTTPError as error:
            raise ValueError(f"GitHub code search returned HTTP {error.code}") from error
        except URLError as error:
            raise ValueError(f"GitHub code search failed: {error.reason}") from error
        items = payload.get("items", [])
        for item in items:
            repository = item.get("repository", {})
            url = repository.get("clone_url")
            if not repository.get("private") and isinstance(url, str) and url not in found:
                found.append(url)
                if len(found) >= limit:
                    break
        if len(items) < min(100, limit) or page >= 10:
            break
        page += 1
    return found


def _scan_target(target: str, max_bytes: int) -> List[Finding]:
    local = Path(target).expanduser()
    if local.exists():
        return scan_path(local, max_bytes)
    if not _is_public_git_url(target):
        raise ValueError(f"target is neither an existing path nor an HTTPS repository URL: {target}")
    with tempfile.TemporaryDirectory(prefix="spoofable-ip-detector-") as directory:
        destination = Path(directory) / "repo"
        result = subprocess.run(
            ["git", "clone", "--quiet", "--depth", "1", "--", target, str(destination)],
            text=True, capture_output=True, timeout=120, check=False,
        )
        if result.returncode:
            raise ValueError(f"cannot clone {target}: {result.stderr.strip()[:500]}")
        return scan_path(destination, max_bytes)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="spoofable-ip-detector",
        description="Find possible IP access controls that trust client IP headers without a visible proxy check.",
    )
    parser.add_argument("targets", nargs="*", help="local source paths or public HTTPS Git repository URLs")
    parser.add_argument("--repo-list", type=Path, help="UTF-8 file with one path or HTTPS repository URL per line")
    parser.add_argument("--github-query", help="discover public repositories using a GitHub code search query (needs GITHUB_TOKEN)")
    parser.add_argument("--max-repos", type=int, default=20, help="maximum repositories from GitHub search (default: 20)")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    parser.add_argument("--max-file-bytes", type=int, default=MAX_FILE_BYTES)
    parser.add_argument("--fail-on-findings", action="store_true", help="exit 1 when candidates are found")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.max_file_bytes < 1:
        parser.error("--max-file-bytes must be positive")
    if args.max_repos < 1 or args.max_repos > 100:
        parser.error("--max-repos must be between 1 and 100")
    targets = list(args.targets)
    if args.repo_list:
        try:
            targets.extend(line.strip() for line in args.repo_list.read_text(encoding="utf-8").splitlines()
                           if line.strip() and not line.lstrip().startswith("#"))
        except OSError as error:
            parser.error(str(error))
    results = []
    errors = []
    if args.github_query:
        try:
            targets.extend(_search_github(args.github_query, args.max_repos))
        except ValueError as error:
            errors.append({"target": "GitHub search", "error": str(error)})
    targets = list(dict.fromkeys(targets))
    if not targets and not errors:
        parser.error("provide a target, --repo-list, or --github-query")
    for target in targets:
        try:
            findings = _scan_target(target, args.max_file_bytes)
            results.append({"target": target, "findings": [item.to_dict() for item in findings]})
        except (ValueError, OSError, subprocess.TimeoutExpired) as error:
            errors.append({"target": target, "error": str(error)})

    count = sum(len(result["findings"]) for result in results)
    if args.format == "json":
        print(json.dumps({"results": results, "errors": errors, "finding_count": count}, indent=2))
    else:
        for result in results:
            print(f"{result['target']}: {len(result['findings'])} candidate(s)")
            for finding in result["findings"]:
                print(f"  {finding['path']}:{finding['line']} {finding['header']} "
                      f"near IP restriction at line {finding['restriction_line']}")
                print(f"    header: {finding['header_source']}")
                print(f"    restriction: {finding['restriction_source']}")
        for error in errors:
            print(f"{error['target']}: {error['error']}", file=sys.stderr)
    if errors:
        return 2
    return 1 if count and args.fail_on_findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
