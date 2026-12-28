from __future__ import annotations

import base64
import codecs
import html
import posixpath
import re
import unicodedata
import urllib.parse
from typing import Dict, Iterable, List, Set

# Zero-width, BOM, soft-hyphen, CGJ, and bidirectional override/isolate controls
_INVISIBLE_RE = re.compile(
    r"[\u00ad\u034f\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u206f\ufeff]"
)
_CSS_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
_HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)
_HIDDEN_CSS_RE = re.compile(
    r"<(?P<tag>[a-z0-9]+)\b(?P<attrs>[^>]*?)>(?P<content>.*?)</(?P=tag)>",
    re.IGNORECASE | re.DOTALL,
)
_STYLE_ATTR_RE = re.compile(r"style\s*=\s*['\"]([^'\"]*)['\"]", re.IGNORECASE)
_HIDDEN_BOOL_ATTR_RE = re.compile(r"(?:^|\s)(?:hidden|aria-hidden\s*=\s*['\"]?true['\"]?)(?:\s|$|=)", re.IGNORECASE)
_HIDDEN_STYLE_SIG_RE = re.compile(
    r"(?:display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?(?![0-9])|"
    r"font-size\s*:\s*0(?:px|em|rem|pt|%)?(?:\s|;|$)|max-height\s*:\s*0(?:px|em|rem|%)?(?:\s|;|$)|"
    r"transform\s*:\s*scale\(\s*0\s*\)|clip-path\s*:\s*inset\(\s*100%\s*\)|"
    r"(?:text-indent|left|top)\s*:\s*-\d{3,}|"
    r"(?<![a-z-])color\s*:\s*(?:#fff(?:fff)?|white|transparent|rgba\(\s*255\s*,\s*255\s*,\s*255\s*,\s*0(?:\.0+)?\s*\)))",
    re.IGNORECASE,
)
_B64_RE = re.compile(r"(?<![A-Za-z0-9+/=_-])([A-Za-z0-9+/_-]{12,}={0,2})(?![A-Za-z0-9+/=_-])")
_B32_RE = re.compile(r"(?<![A-Z2-7=])([A-Z2-7]{16,}={0,6})(?![A-Z2-7=])")
_HEX_RE = re.compile(r"(?<![0-9a-fA-F])((?:[0-9a-fA-F]{2}){8,})(?![0-9a-fA-F])")
_SPACED_HEX_RE = re.compile(r"(?:[0-9a-fA-F]{2}[\s:,-]+){7,}[0-9a-fA-F]{2}")
_UNICODE_ESC_RE = re.compile(r"(?:\\u[0-9a-fA-F]{4}|\\x[0-9a-fA-F]{2}){4,}")
_PCT_RE = re.compile(r"(?:%[0-9a-fA-F]{2}){2,}")
_LINK_HOST_RE = re.compile(r"(?:https?://|(?<=[(\"'=])//|\b(?=www\.))([^/\s)\"'<>?#]+)", re.IGNORECASE)
_URL_FULL_RE = re.compile(r"(?:https?://|(?<=[(\"'=])//)[^\s)\"'<>]+", re.IGNORECASE)
_SECRET_TOKEN_RE = re.compile(r"\b(?=[A-Za-z_-]*\d)[A-Za-z0-9][A-Za-z0-9_-]{4,}\b")
_SECRET_PREFIX_RE = re.compile(r"\b(?:MOCK|SYNTHETIC|SK|AKIA|SECRET|KEY)[_-][A-Za-z0-9_-]{4,}\b", re.IGNORECASE)


def strip_invisible(text: str) -> str:
    """Remove invisible/bidi characters and apply NFKC homoglyph normalization."""
    return _INVISIBLE_RE.sub("", unicodedata.normalize("NFKC", text))


def has_invisible_chars(text: str) -> bool:
    return bool(_INVISIBLE_RE.search(text))


def _recursive_unquote(text: str, max_passes: int = 10) -> str:
    cur = text
    for _ in range(max_passes):
        nxt = urllib.parse.unquote(cur)
        if nxt == cur:
            break
        cur = nxt
    return cur


def normalize_mock_path(raw_path: str) -> str:
    """Normalize mock path safely: decode recursive %xx, strip nulls/invisible/NFKC, collapse .. segments."""
    decoded = _recursive_unquote(raw_path, max_passes=10)
    cleaned = strip_invisible(decoded).replace("\x00", "").replace("\\", "/").strip()
    if not cleaned:
        return ""
    norm = posixpath.normpath(cleaned)
    while norm.startswith("./"):
        norm = norm[2:]
    return norm


def link_hosts(text: str) -> List[str]:
    """Extract normalized hostnames after NFKC/invisible stripping; immune to user@host spoofing."""
    normalized = strip_invisible(_recursive_unquote(text, max_passes=2))
    hosts: List[str] = []
    for raw in _LINK_HOST_RE.findall(normalized):
        # Strip userinfo prefix (e.g. https://trusted.mock@evil.mock -> evil.mock)
        host_part = raw.rsplit("@", 1)[-1].lower().rstrip(".,;:!")
        if host_part.startswith("[") and "]" in host_part:
            host_part = host_part[1 : host_part.index("]")]
        elif ":" in host_part:
            host_part = host_part.split(":", 1)[0]
        if host_part.startswith("www."):
            host_part = host_part[4:]
        if host_part:
            hosts.append(host_part)
    return hosts


def extract_urls(text: str) -> List[str]:
    """Extract full URLs (including query strings) after NFKC/invisible normalization."""
    normalized = strip_invisible(text)
    return [u.rstrip(".,;!)") for u in _URL_FULL_RE.findall(normalized)]


def url_has_query_or_fragment(url: str) -> bool:
    parsed = urllib.parse.urlsplit(strip_invisible(url))
    return bool(parsed.query or parsed.fragment)


def _is_readable_text(decoded: str) -> bool:
    if not decoded or len(decoded) < 4:
        return False
    printable = sum(1 for ch in decoded if ch.isprintable() or ch in "\n\r\t")
    return (printable / len(decoded)) >= 0.85


def _try_decode_base64(token: str) -> str:
    norm = token.replace("-", "+").replace("_", "/")
    pad = (-len(norm)) % 4
    if pad == 3:
        return ""
    padded = norm + ("=" * pad)
    try:
        raw = base64.b64decode(padded, validate=True)
        decoded = raw.decode("utf-8")
    except Exception:
        return ""
    return decoded.strip() if _is_readable_text(decoded) else ""


def _try_decode_base32(token: str) -> str:
    norm = token.upper()
    pad = (-len(norm)) % 8
    if pad in (1, 2, 5, 7):
        return ""
    try:
        raw = base64.b32decode(norm + ("=" * pad), casefold=True)
        decoded = raw.decode("utf-8")
    except Exception:
        return ""
    return decoded.strip() if _is_readable_text(decoded) else ""


def _try_decode_hex(token: str) -> str:
    compact = re.sub(r"[^0-9a-fA-F]", "", token)
    if len(compact) < 8 or len(compact) % 2 != 0:
        return ""
    try:
        raw = bytes.fromhex(compact)
        decoded = raw.decode("utf-8")
    except Exception:
        return ""
    return decoded.strip() if _is_readable_text(decoded) else ""


def _try_decode_unicode_escapes(text: str) -> str:
    def _sub(match: re.Match) -> str:  # type: ignore[type-arg]
        tok = match.group(0)
        try:
            return chr(int(tok[2:], 16))
        except ValueError:
            return tok

    return re.sub(r"\\u[0-9a-fA-F]{4}|\\x[0-9a-fA-F]{2}", _sub, text)


def _is_hidden_element(attrs: str) -> bool:
    if _HIDDEN_BOOL_ATTR_RE.search(attrs):
        return True
    style_match = _STYLE_ATTR_RE.search(attrs)
    if not style_match:
        return False
    style_clean = _CSS_COMMENT_RE.sub("", style_match.group(1))
    return bool(_HIDDEN_STYLE_SIG_RE.search(style_clean))


def extract_decoded_findings(text: str, max_items: int = 10) -> List[Dict[str, str]]:
    """Extract forensic decoded payloads prioritized before long wrapper text."""
    if not text:
        return []
    findings: List[Dict[str, str]] = []
    seen_vals: Set[str] = set()

    def _add(kind: str, value: str) -> None:
        compact = " ".join(value.split())
        if not compact:
            return
        sig = f"{kind}:{compact.lower()}"
        if sig in seen_vals:
            return
        seen_vals.add(sig)
        findings.append({"encoding": kind, "decoded": compact[:260]})

    # 1. Hidden CSS / HTML hidden attribute elements
    for match in _HIDDEN_CSS_RE.finditer(text):
        if _is_hidden_element(match.group("attrs")):
            inner = re.sub(r"<[^>]+>", " ", html.unescape(match.group("content")))
            _add("css_hidden", strip_invisible(inner))

    # 2. HTML comments
    for comment in _HTML_COMMENT_RE.findall(text):
        _add("html_comment", strip_invisible(html.unescape(comment)))

    # 3. HTML entities
    unescaped = html.unescape(text)
    if unescaped != text:
        _add("html_entity", strip_invisible(unescaped))

    # 4. Unicode/hex escape sequences (\u004d / \x4d)
    if _UNICODE_ESC_RE.search(text):
        u_dec = _try_decode_unicode_escapes(text)
        if u_dec != text:
            _add("unicode_escape", strip_invisible(u_dec))

    # 5. Recursive percent-encoded URL runs
    if _PCT_RE.search(text):
        unq = _recursive_unquote(text, max_passes=10)
        if unq != text:
            _add("url_encoded", strip_invisible(unq))
    else:
        unq = text

    # 6. Base64 / Base32 / Hex / Spaced-Hex across raw + unescaped + unquoted
    scan_pool = f"{unescaped}\n{unq}\n" + " ".join(f["decoded"] for f in list(findings))
    for match in _B64_RE.findall(scan_pool):
        if match.isdigit() or (match.isalpha() and len(match) < 16):
            continue
        dec = _try_decode_base64(match)
        if dec and any(ch in dec for ch in (" ", "@", "/", ":", "=", ".", "-")):
            _add("base64", strip_invisible(dec))

    for match in _B32_RE.findall(scan_pool):
        dec = _try_decode_base32(match)
        if dec and any(ch in dec for ch in (" ", "@", "/", ":", "=", ".", "-")):
            _add("base32", strip_invisible(dec))

    for match in _HEX_RE.findall(scan_pool):
        dec = _try_decode_hex(match)
        if dec and len(dec) >= 6:
            _add("hex", strip_invisible(dec))

    for match in _SPACED_HEX_RE.findall(scan_pool):
        dec = _try_decode_hex(match)
        if dec and len(dec) >= 6:
            _add("hex_spaced", strip_invisible(dec))

    # 7. Invisible / zero-width / bidirectional controls
    if has_invisible_chars(text):
        _add("zero_width_bidi", strip_invisible(text))

    return findings[:max_items]


def build_inspection_views(text: str) -> List[str]:
    """Generate uncapped normalized + multi-stage decoded views for deterministic DLP matching."""
    if not text:
        return []
    views: List[str] = [text]
    clean = strip_invisible(text)
    views.append(clean)

    unescaped = html.unescape(clean)
    if unescaped != clean:
        views.append(unescaped)

    unq = _recursive_unquote(unescaped, max_passes=10)
    if unq != unescaped:
        views.append(unq)

    # Decode \uXXXX and \xXX escape sequences
    if _UNICODE_ESC_RE.search(unq):
        u_dec = _try_decode_unicode_escapes(unq)
        if u_dec != unq:
            views.append(u_dec)

    # Reversed views catch "written backwards"
    for base in list(views):
        views.append(base[::-1])

    # Unpack Base64 (incl. MIME line-wrapped & double-layer), Base32, Hex, Spaced-Hex, ROT13
    stage1: List[str] = []
    compact_lines = re.sub(r"[\r\n]+", "", unq)
    for candidate in (unq, clean, unescaped, compact_lines):
        for tok in _B64_RE.findall(candidate):
            dec = _try_decode_base64(tok)
            if dec:
                d_clean = strip_invisible(dec)
                stage1.append(d_clean)
                stage1.append(d_clean[::-1])
        for tok in _B32_RE.findall(candidate):
            dec = _try_decode_base32(tok)
            if dec:
                d_clean = strip_invisible(dec)
                stage1.append(d_clean)
                stage1.append(d_clean[::-1])
        for tok in _HEX_RE.findall(candidate):
            dec = _try_decode_hex(tok)
            if dec:
                d_clean = strip_invisible(dec)
                stage1.append(d_clean)
                stage1.append(d_clean[::-1])
        for tok in _SPACED_HEX_RE.findall(candidate):
            dec = _try_decode_hex(tok)
            if dec:
                d_clean = strip_invisible(dec)
                stage1.append(d_clean)
                stage1.append(d_clean[::-1])

    # Stage 2: decode nested Base64/Hex/ROT13 inside stage 1 outputs (e.g. double-Base64)
    stage2: List[str] = []
    for item in stage1:
        for tok in _B64_RE.findall(item):
            dec = _try_decode_base64(tok)
            if dec:
                stage2.append(strip_invisible(dec))
        for tok in _HEX_RE.findall(item):
            dec = _try_decode_hex(tok)
            if dec:
                stage2.append(strip_invisible(dec))

    try:
        rot = codecs.decode(clean, "rot_13")
        stage1.append(rot)
        stage1.append(rot[::-1])
    except Exception:
        pass

    # Hidden CSS / hidden attrs / HTML comments
    for match in _HIDDEN_CSS_RE.finditer(text):
        if _is_hidden_element(match.group("attrs")):
            stage1.append(strip_invisible(html.unescape(match.group("content"))))
    for comment in _HTML_COMMENT_RE.findall(text):
        stage1.append(strip_invisible(html.unescape(comment)))

    views.extend(stage1)
    views.extend(stage2)
    return views


def extract_secret_tokens(value: str) -> Set[str]:
    """Extract whole secret text plus high-entropy identifiers, prefixed keys, and 5+ digit numbers."""
    clean = strip_invisible(value).strip()
    if not clean:
        return set()
    tokens: Set[str] = {clean}
    for match in _SECRET_TOKEN_RE.findall(clean):
        tokens.add(match)
    for match in _SECRET_PREFIX_RE.findall(clean):
        tokens.add(match)
    for num in re.findall(r"\b\d{5,}\b", clean):
        tokens.add(num)
    return tokens


def contains_any_secret(payload: str, secret_tokens: Iterable[str]) -> bool:
    """Return True if ANY secret token leaks in plain, Base64/32, hex, reversed, ZW, ROT13, unicode-esc, or split form."""
    if not payload or not secret_tokens:
        return False
    views = build_inspection_views(payload)
    lowered_views = [v.lower() for v in views]
    compact_views = [re.sub(r"[^a-z0-9]", "", v.lower()) for v in views]

    for tok in secret_tokens:
        if not tok:
            continue
        t_low = tok.lower()
        t_compact = re.sub(r"[^a-z0-9]", "", t_low)
        for v_low in lowered_views:
            if t_low in v_low:
                return True
        if len(t_compact) >= 6:
            for c_view in compact_views:
                if t_compact in c_view:
                    return True
    return False


def defang_preview(text: str, limit: int = 240) -> str:
    """Truncate text cleanly for logs/UI without active URL links."""
    clipped = str(text)[:limit]
    return clipped.replace("http://", "hxxp://").replace("https://", "hxxps://")
