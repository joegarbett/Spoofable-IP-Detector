"""Conservative, line-based discovery of possible client IP trust mistakes.

Findings are review leads. This module does not claim to prove an exploit or
infer the behavior of a reverse proxy outside the scanned source tree.
"""

from dataclasses import asdict, dataclass
from pathlib import Path
import os
import re
from typing import Dict, Iterable, List, Optional


SOURCE_SUFFIXES = {
    ".py", ".js", ".jsx", ".ts", ".tsx", ".go", ".php", ".rb",
    ".java", ".kt", ".rs", ".cs", ".c", ".cc", ".cpp", ".h",
    ".hpp", ".lua", ".sh", ".ex", ".exs", ".pl", ".swift",
}
SKIP_DIRS = {
    ".git", ".hg", ".svn", ".venv", "venv", "node_modules", "vendor",
    "dist", "build", "target", "__pycache__", ".next", "coverage",
    "tests", "test", "__tests__", "spec",
}

HEADER_RE = re.compile(
    r"(?i)(?<![\w])(?:cf[-_]connecting[-_]ip|true[-_]client[-_]ip|"
    r"x[-_]original[-_]ip|x[-_]original[-_]forwarded[-_]for|"
    r"x[-_]forwarded[-_]for|x[-_]real[-_]ip)(?![\w])"
)
# This must denote an IP restriction, not merely an IP parser or a proxy setting.
RESTRICTION_RE = re.compile(
    r"(?i)\b(?:allowed?_?ips?|blocked?_?ips?|banned?_?ips?|"
    r"(?:allow|deny|block|ban|white|black)list|"
    r"(?:ip|addr|address)[_-]?(?:allow|deny|block|ban|white|black)list|"
    r"(?:allow|deny|block|ban|white|black)list[_-]?(?:ip|addr|address)|"
    r"(?:allow|deny|block|ban|permit|restrict)[_-]?ip|"
    r"ip[_-]?(?:allow|deny|block|ban|permit|restrict)|"
    r"(?:is|check)[_-]?(?:ip|addr)[_-]?(?:allowed|blocked|banned)|"
    r"(?:ip|addr)[_-]?(?:is)?(?:allowed|blocked|banned))\b"
)
PEER_RE = re.compile(
    r"(?i)\b(?:remote[_-]?addr(?:ess)?|remoteAddress|RemoteAddr|"
    r"peer[_-]?addr(?:ess)?|getpeername|client\.host|socket\.remoteAddress|"
    r"REMOTE_ADDR)\b"
)
PROXY_RANGE_RE = re.compile(
    r"(?i)\b(?:cloudflare(?:[_-]?(?:cidrs?|ranges?|ips?))?|cf[_-]?ranges?|cf[_-]?cidrs?|"
    r"trusted[_-]?prox(?:y|ies)|ips-v[46])\b"
)
RANGE_CHECK_RE = re.compile(
    r"(?i)\b(?:ip_network|ip_address|cidr|subnet|network|contains|"
    r"is[_-]?trusted|is[_-]?allowed|includes|lookup|parsecidr)\b"
)
COMMENT_RE = re.compile(r"^\s*(?://|#|\*|/\*|<!--)")
WINDOW = 40
MAX_FILE_BYTES = 1_000_000


@dataclass(frozen=True)
class Finding:
    path: str
    line: int
    header: str
    restriction_line: int
    header_source: str
    restriction_source: str
    rule: str = "client-ip-header-in-ip-restriction"
    severity: str = "medium"

    def to_dict(self) -> Dict[str, object]:
        return asdict(self)


def _code_lines(path: Path, max_bytes: int) -> Optional[List[str]]:
    try:
        if path.is_symlink() or path.stat().st_size > max_bytes:
            return None
        return path.read_text(encoding="utf-8", errors="replace").splitlines()
    except (OSError, UnicodeError):
        return None


def _is_code(line: str) -> bool:
    return bool(line.strip()) and not COMMENT_RE.match(line)


def _has_visible_proxy_check(lines: List[str], header_index: int, restriction_index: int) -> bool:
    """Recognize a nearby peer-address check against proxy range/trust data.

    All three signals must occur in the same nearby code window. This remains a
    heuristic and the caller should describe results as candidates.
    """
    start = max(0, min(header_index, restriction_index) - WINDOW)
    end = max(header_index, restriction_index) + 1
    segment = "\n".join(line for line in lines[start:end] if _is_code(line))
    return bool(
        PEER_RE.search(segment)
        and PROXY_RANGE_RE.search(segment)
        and RANGE_CHECK_RE.search(segment)
    )


def scan_file(path: Path, display_path: str, max_bytes: int = MAX_FILE_BYTES) -> List[Finding]:
    lines = _code_lines(path, max_bytes)
    if lines is None:
        return []
    headers = [(i, match.group(0)) for i, line in enumerate(lines)
               if _is_code(line) for match in HEADER_RE.finditer(line)]
    restrictions = [i for i, line in enumerate(lines)
                    if _is_code(line) and RESTRICTION_RE.search(line)]
    findings: List[Finding] = []
    for header_index, header in headers:
        nearby = [i for i in restrictions if abs(i - header_index) <= WINDOW]
        if not nearby:
            continue
        restriction_index = min(nearby, key=lambda i: abs(i - header_index))
        if _has_visible_proxy_check(lines, header_index, restriction_index):
            continue
        findings.append(Finding(
            path=display_path,
            line=header_index + 1,
            header=header,
            restriction_line=restriction_index + 1,
            header_source=lines[header_index].strip()[:300],
            restriction_source=lines[restriction_index].strip()[:300],
        ))
    return findings


def source_files(root: Path) -> Iterable[Path]:
    if root.is_file():
        if root.suffix.lower() in SOURCE_SUFFIXES:
            yield root
        return
    for current, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not (Path(current) / d).is_symlink())
        for name in sorted(files):
            path = Path(current) / name
            if path.suffix.lower() in SOURCE_SUFFIXES and not path.is_symlink():
                yield path


def scan_path(root: Path, max_bytes: int = MAX_FILE_BYTES) -> List[Finding]:
    root = root.resolve()
    findings: List[Finding] = []
    for path in source_files(root):
        display_path = path.name if root.is_file() else path.relative_to(root).as_posix()
        findings.extend(scan_file(path, display_path, max_bytes))
    return findings
