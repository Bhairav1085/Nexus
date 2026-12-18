from __future__ import annotations

import ipaddress
import re
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple
from urllib.parse import unquote, urlsplit, urlunsplit

from schemas import IOCBundle

FILE_EXTENSIONS = {
    "jpg", "jpeg", "png", "gif", "bmp", "svg", "webp", "ico", "pdf", "doc",
    "docx", "xls", "xlsx", "ppt", "pptx", "txt", "csv", "json", "xml", "yaml",
    "yml", "log", "exe", "dll", "sys", "bin", "dat", "db", "sqlite", "sqlite3",
    "zip", "rar", "7z", "gz", "tar", "mp3", "mp4", "avi", "mov", "mkv", "wav",
    "js", "css", "html", "htm", "py", "pyc", "java", "class", "jar", "apk",
    "dex", "so", "dylib", "ps1", "bat", "sh", "md", "tmp", "bak", "ini", "cfg",
    "conf",
}

FILTERED_DOMAIN_SUFFIXES = (
    "localhost", "localhost.localdomain", ".local", ".internal", ".lan",
    ".home", ".arpa",
)

TELEGRAM_CHAT_PREFIXES = ("com", "org", "net", "io", "edu", "gov", "co", "me")

_URL_RE = re.compile(r"(?i)\b(?:https?|ftp)://[^\s<>\"'\x00-\x1f]+")
_TELEGRAM_LINK_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_.-])(?:https?://)?(?:t\.me|telegram\.me|telegram\.dog)/"
    r"(?:(s|joinchat)/)?([A-Za-z0-9_+\-]{4,64})"
)
_TELEGRAM_HANDLE_RE = re.compile(r"(?<![A-Za-z0-9_.+\-])@([A-Za-z][A-Za-z0-9_]{4,31})\b")
_TELEGRAM_TOKEN_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_])(?:bot)?(\d{6,12}):([A-Za-z0-9_-]{30,50})(?![A-Za-z0-9_-])"
)
_TELEGRAM_ID_RE = re.compile(
    r"(?i)\b(?:telegram|tg|chat)[^\n]{0,24}?(-?\d{6,16})\b"
    r"(?!:[A-Za-z0-9_-]{20,})"
)

_IPV4_RE = re.compile(
    r"(?<![\d.])(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
    r"(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}(?![\d.])"
)
_IPV6_CANDIDATE_RE = re.compile(
    r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![0-9A-Fa-f:])"
)
_DOMAIN_RE = re.compile(
    r"(?i)(?<![\w.-])"
    r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"(?:[A-Za-z]{2,24}|xn--[A-Za-z0-9-]{2,59})"
    r"(?![\w-]|\.[\w])"
)
_HASH_RE = re.compile(
    r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{128}|[0-9A-Fa-f]{96}|[0-9A-Fa-f]{64}|"
    r"[0-9A-Fa-f]{40}|[0-9A-Fa-f]{32})(?![0-9A-Fa-f])"
)
_PACKAGE_CONTEXT_RE = re.compile(
    r"(?i)\b(?:package(?:\s+name)?|android:package|pkg)\s*[:=]\s*[\"']?"
    r"([A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+)[\"']?"
)
_PACKAGE_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_.-])(?:"
    r"com\.[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)*"
    r"|(?:org|net|io|edu|gov|co|me|dev|app|xyz|info|biz|in|us|uk|de|ru|cn|"
    r"tk|ml|ga|cf|gq|top|club|site|online|tech|pro|ai|shop|live|cc|tv|ws|su)"
    r"\.[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+"
    r")(?![A-Za-z0-9_.-])"
)

_ANDROID_PACKAGE_PREFIXES = frozenset(
    "com org net io edu gov co me dev app xyz info biz in us uk de ru cn "
    "tk ml ga cf gq top club site online tech pro ai shop live cc tv ws su".split()
)
_INTERNAL_FIELD_PREFIXES = frozenset({"raw"})

_VALID_TLDS = frozenset(
    """
    ac ad ae af ag ai al am ao aq ar as at au aw ax az ba bb bd be bf bg bh bi bj bm bn bo br bs bt bw by bz
    ca cc cd cf cg ch ci ck cl cm cn co cr cu cv cw cx cy cz de dj dk dm do dz ec ee eg er es et eu fi fj
    fk fm fo fr ga gd ge gf gg gh gi gl gm gn gp gq gr gs gt gu gw gy hk hm hn hr ht hu id ie il im in io
    iq ir is it je jm jo jp ke kg kh ki km kn kp kr kw ky kz la lb lc li lk lr ls lt lu lv ly ma mc md me
    mg mh mk ml mm mn mo mp mq mr ms mt mu mv mw mx my mz na nc ne nf ng ni nl no np nr nu nz om pa pe pf
    pg ph pk pl pm pn pr ps pt pw py qa re ro rs ru rw sa sb sc sd se sg sh si sk sl sm sn so sr ss st su
    sv sx sy sz tc td tf tg th tj tk tl tm tn to tr tt tv tw tz ua ug uk us uy uz va vc ve vg vi vn vu wf
    ws ye yt za zm zw
    com org net edu gov mil int info biz name pro aero coop museum jobs mobi travel tel cat asia post xxx
    app art bar beer blog cloud club cool dev digital email fun guru host icu life link live ltd media news
    online shop site space store tech top website world xyz zone ai bit onion example test
    academy accountant actor adult africa agency airforce apartments army associates attorney auction audio
    auto autos baby band bank bar bargains baseball basket basketball beauty best bet bible bid bike bingo
    bio black blue boats bond boo book broker build builders business buy cab cafe cam camera camp capital
    car cards care career careers cars casa case cash casino catering center charity chat cheap christmas
    church city claims cleaning click clinic clothing coach codes coffee college community company computer
    condos construction consulting contact contractors cooking country coupons courses credit cricket cruise
    dance date dating deals degree delivery democrat dental dentist design diamonds diet direct directory
    discount dog domains download earth education energy engineer engineering enterprises equipment estate
    events exchange expert exposed express fail faith family fans farm fashion feedback film finance financial
    fish fishing fit fitness flights florist flowers football forex forsale foundation fund furniture futbol
    gallery game games garden gift gifts gives glass global gold golf graphics gratis green gripe group guide
    guitars hair haus healthcare hockey holdings holiday homes horse hospital hosting house how immo immobilien
    inc industries ink institute insure international investments irish jewelry jetzt judo kaufen kim kitchen
    kiwi land lawyer lease legal lgbt light limited limo loan loans lol love luxury management market marketing
    markets mba memorial men menu moda moe mom money mortgage movie music navy network ninja now nyc one
    partners parts party pet pharmacy photo photography photos pics pictures pink pizza place plumbing plus
    poker press prod productions promo properties property pub racing recipes red rehab reise reisen rentals
    repair report republican rest restaurant review reviews rich rip rocks rodeo sale salon school science
    services shoes shopping singles ski soccer social software solar solutions soy studio study style supplies
    supply support surf surgery systems tax taxi team tennis theater theatre tickets tips tires today tools
    toys trade trading training tube university uno vacations vegas ventures vet video villas vision vodka
    vote voting voyage watch webcam wedding wiki win wine work works yoga
    """.split()
)

_FIREBASE_SUFFIXES = (
    "firebaseio.com", "firebaseapp.com", "web.app", "firebasedatabase.app",
    "firebasestorage.app", "cloudfunctions.net",
)
_FIREBASE_EXACT_HOSTS = {"firebaseio.com", "firestore.googleapis.com"}
_DOMAIN_CONTEXT_RE = re.compile(
    r"(?i)(?:\b(?:domain|host|hostname|url|uri|site|website|web|email|http|https|www)\b|://|@)"
    r"[^\n]{0,12}$"
)


def refang_text(value: Any) -> str:
    text = value.decode("utf-8", errors="replace") if isinstance(value, bytes) else str(value)
    for char in ("\u200b", "\u200c", "\u200d", "\ufeff"):
        text = text.replace(char, "")
    text = re.sub(r"(?i)\bhxxps\b", "https", text)
    text = re.sub(r"(?i)\bhxxp\b", "http", text)
    text = text.replace("[://]", "://")
    text = re.sub(r"\[\s*:\s*\]", ":", text)
    text = re.sub(r"\(\s*:\s*\)", ":", text)
    text = re.sub(r"\[\s*//\s*\]", "//", text)
    for pattern in (
        r"\[\s*\.\s*\]", r"\(\s*\.\s*\)", r"\{\s*\.\s*\}",
        r"(?i)\[\s*dot\s*\]", r"(?i)\(\s*dot\s*\)", r"(?i)\{\s*dot\s*\}",
    ):
        text = re.sub(pattern, ".", text)
    text = re.sub(r"\[\s*@\s*\]|\(\s*@\s*\)", "@", text)
    return text


def _sorted_unique(values: Iterable[str]) -> List[str]:
    return sorted({v for v in values if v})


def _is_public_ip(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified:
        return False
    if isinstance(ip, ipaddress.IPv4Address):
        first = int(str(ip).split(".")[0])
        second = int(str(ip).split(".")[1])
        if first == 0 or first >= 224 or first == 127:
            return False
        if first == 10:
            return False
        if first == 172 and 16 <= second <= 31:
            return False
        if first == 192 and second == 168:
            return False
        if first == 169 and second == 254:
            return False
        if first == 100 and 64 <= second <= 127:
            return False
        return True
    if ip.is_private or ip.is_reserved:
        return False
    return True


def _has_valid_tld(domain: str) -> bool:
    labels = domain.lower().strip(".").split(".")
    if len(labels) < 2:
        return False
    tld = labels[-1]
    if not tld:
        return False
    if tld.startswith("xn--"):
        return len(tld) > 4 and len(tld) <= 63 and re.fullmatch(r"xn--[a-z0-9-]+", tld) is not None
    return tld in _VALID_TLDS


def _is_valid_hostname(host: str) -> bool:
    host = host.lower().strip(".")
    if not host or len(host) > 253 or "." not in host:
        return False
    labels = host.split(".")
    for label in labels:
        if not label or len(label) > 63 or label.startswith("-") or label.endswith("-"):
            return False
        if re.fullmatch(r"[a-z0-9-]+", label) is None:
            return False
    return _has_valid_tld(host)


def _is_internal_field_token(value: str) -> bool:
    return bool(value) and value.lower().split(".", 1)[0] in _INTERNAL_FIELD_PREFIXES


def _is_android_package_token(value: str) -> bool:
    labels = value.lower().strip(".").split(".")
    if len(labels) < 2:
        return False
    if labels[0] == "com":
        return True
    return len(labels) >= 3 and labels[0] in _ANDROID_PACKAGE_PREFIXES


def _is_filtered_domain(domain: str) -> bool:
    domain = domain.lower().strip(".")
    if not _is_valid_hostname(domain):
        return True
    for suffix in FILTERED_DOMAIN_SUFFIXES:
        if domain == suffix.lstrip(".") or domain.endswith(suffix):
            return True
    labels = domain.split(".")
    if labels[-1].lower() in FILE_EXTENSIONS:
        return True
    return False


def _normalize_host(host: str) -> Optional[str]:
    host = host.strip().strip(".").lower()
    if not host:
        return None
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    try:
        host = host.encode("idna").decode("ascii").lower()
    except (UnicodeError, ValueError):
        return None
    if not re.fullmatch(r"[a-z0-9.-]+", host):
        return None
    return host


def _trim_url(url: str) -> str:
    url = url.strip().strip("<>\"'`")
    matching = {")": "(", "]": "[", "}": "{"}
    while url:
        last = url[-1]
        if last in ".,;:!?\"'`":
            url = url[:-1]
        elif last in matching:
            if url.count(matching[last]) < url.count(last):
                url = url[:-1]
            else:
                break
        else:
            break
    return url


def _normalize_url(raw_url: str) -> Optional[str]:
    url = _trim_url(raw_url)
    if not url or "://" not in url:
        return None
    try:
        parts = urlsplit(url)
        scheme = parts.scheme.lower()
        if scheme not in {"http", "https", "ftp", "ftps"}:
            return None
        if not parts.hostname:
            return None
        host = _normalize_host(unquote(parts.hostname))
        if not host:
            return None
        try:
            port = parts.port
        except ValueError:
            return None
        if port is not None and not (0 < port <= 65535):
            return None
        default_port = (
            (scheme == "http" and port == 80)
            or (scheme == "https" and port == 443)
            or (scheme == "ftp" and port == 21)
        )
        host_part = f"[{host}]" if ":" in host else host
        port_part = "" if port is None or default_port else f":{port}"
        netloc = host_part + port_part
        path = parts.path or ""
        if host in {"t.me", "telegram.me", "telegram.dog"} and path.startswith("/joinchat/"):
            invite = path[len("/joinchat/"):].strip("/")
            if invite:
                path = "/+" + invite.lstrip("+")
        return urlunsplit((scheme, netloc, path, parts.query, parts.fragment))
    except ValueError:
        return None


def _looks_like_firebase_host(host: str) -> bool:
    host = host.lower().strip(".")
    if host in _FIREBASE_EXACT_HOSTS:
        return True
    return any(host == suffix or host.endswith("." + suffix) for suffix in _FIREBASE_SUFFIXES)


def _normalize_telegram_chat(match: re.Match[str]) -> List[str]:
    prefix = (match.group(1) or "").lower()
    target = match.group(2)
    if prefix == "joinchat" or target.startswith("+"):
        return []
    if target.lower() in {"joinchat", "s"}:
        return []
    return ["@" + target.lower()]


def _extract_hashes(text: str) -> List[str]:
    return _sorted_unique(match.group(0).lower() for match in _HASH_RE.finditer(text))


def _extract_telegram_tokens(text: str) -> List[str]:
    tokens = []
    seen: Set[str] = set()
    for match in _TELEGRAM_TOKEN_RE.finditer(text):
        token = f"{match.group(1)}:{match.group(2)}"
        if token not in seen:
            seen.add(token)
            tokens.append(token)
    return sorted(tokens)


def _extract_telegram_chats(text: str, urls: List[str]) -> List[str]:
    chats: Set[str] = set()
    for match in _TELEGRAM_HANDLE_RE.finditer(text):
        chats.add("@" + match.group(1).lower())
    for match in _TELEGRAM_LINK_RE.finditer(text):
        chats.update(_normalize_telegram_chat(match))
        prefix = (match.group(1) or "").lower()
        target = match.group(2)
        if target.lower() in {"joinchat", "s"}:
            continue
        if prefix == "joinchat" or target.startswith("+"):
            urls.append("https://t.me/+" + target.lstrip("+"))
        else:
            path = f"{prefix}/{target}" if prefix else target
            urls.append("https://t.me/" + path)
    for match in _TELEGRAM_ID_RE.finditer(text):
        chats.add(match.group(1))
    return sorted(chats)


def _extract_ipv4(text: str) -> List[str]:
    result: Set[str] = set()
    for match in _IPV4_RE.finditer(text):
        value = match.group(0)
        if _is_public_ip(value):
            result.add(value)
    return sorted(result)


def _extract_ipv6(text: str) -> List[str]:
    result: Set[str] = set()
    for match in _IPV6_CANDIDATE_RE.finditer(text):
        candidate = match.group(0).strip(":")
        if ":" not in candidate and "::" not in match.group(0):
            continue
        if candidate.count(":") < 2:
            continue
        try:
            ip = ipaddress.IPv6Address(match.group(0))
        except ValueError:
            continue
        compressed = ip.compressed.lower()
        if _is_public_ip(compressed):
            result.add(compressed)
    return sorted(result)


def _extract_url_hosts(urls: Iterable[str]) -> Set[str]:
    hosts: Set[str] = set()
    for url in urls:
        try:
            host = (urlsplit(url).hostname or "").lower().rstrip(".")
        except ValueError:
            continue
        if not host:
            continue
        try:
            ipaddress.ip_address(host)
            continue
        except ValueError:
            pass
        hosts.add(host)
    return hosts


def _extract_domains(text: str, urls: List[str], packages: Iterable[str] = ()) -> List[str]:
    blocked = set(packages)
    url_hosts = _extract_url_hosts(urls)
    domains: Set[str] = set()
    for match in _DOMAIN_RE.finditer(text):
        domain = match.group(0).lower().rstrip(".")
        if _is_internal_field_token(domain) or _is_android_package_token(domain):
            if domain not in url_hosts:
                continue
        if domain in blocked or any(domain.endswith("." + pkg) for pkg in blocked):
            continue
        if not _is_filtered_domain(domain):
            domains.add(domain)
    for url in urls:
        try:
            host = (urlsplit(url).hostname or "").lower().rstrip(".")
        except ValueError:
            continue
        if not host:
            continue
        try:
            ipaddress.ip_address(host)
            continue
        except ValueError:
            pass
        if not _is_filtered_domain(host):
            domains.add(host)
    return sorted(domains)


def _extract_urls(text: str) -> List[str]:
    urls: Set[str] = set()
    for match in _URL_RE.finditer(text):
        normalized = _normalize_url(match.group(0))
        if normalized:
            urls.add(normalized)
    return sorted(urls)


_RAW_FIELD_ASSIGNMENT_RE = re.compile(
    r"(?i)\braw(?:\.[A-Za-z0-9_]+)+\s*[:=]\s*[\"']?$"
)


def _normalize_package_candidate(value: str) -> Optional[str]:
    candidate = value.strip().strip("\"'").lower().rstrip(".")
    if not candidate or ".." in candidate:
        return None
    if candidate.endswith(".apk"):
        stripped = candidate[:-4]
        if stripped.count(".") >= 1:
            candidate = stripped
    labels = candidate.split(".")
    if len(labels) < 2 or labels[0] not in _ANDROID_PACKAGE_PREFIXES:
        return None
    if any(re.fullmatch(r"[a-z][a-z0-9_]*", label) is None for label in labels):
        return None
    if labels[0] != "com" and len(labels) < 3:
        return None
    return candidate


def _has_network_context(text: str, start: int) -> bool:
    before = text[max(0, start - 32):start]
    if _RAW_FIELD_ASSIGNMENT_RE.search(before):
        return False
    return _DOMAIN_CONTEXT_RE.search(before) is not None


def _extract_packages(text: str, url_hosts: Iterable[str] = ()) -> List[str]:
    packages: Set[str] = set()
    hosts = {host.lower().rstrip(".") for host in url_hosts}
    for match in _PACKAGE_CONTEXT_RE.finditer(text):
        candidate = _normalize_package_candidate(match.group(1))
        if candidate:
            packages.add(candidate)
    for match in _PACKAGE_RE.finditer(text):
        candidate = _normalize_package_candidate(match.group(0))
        if not candidate or candidate in hosts:
            continue
        if _has_network_context(text, match.start()):
            continue
        packages.add(candidate)
    return sorted(packages)


def _extract_firebase_urls(urls: List[str], domains: List[str]) -> List[str]:
    firebase: Set[str] = set()
    for url in urls:
        try:
            host = (urlsplit(url).hostname or "").lower()
        except ValueError:
            continue
        if _looks_like_firebase_host(host):
            firebase.add(url)
    for domain in domains:
        if _looks_like_firebase_host(domain):
            has_url = any((urlsplit(url).hostname or "").lower() == domain for url in urls)
            if not has_url:
                firebase.add("https://" + domain)
    return sorted(firebase)


def _confidence_for(values: Dict[str, List[str]]) -> float:
    weights = {
        "hashes": 0.95,
        "telegram_tokens": 0.95,
        "firebase_urls": 0.9,
        "urls": 0.85,
        "ips": 0.82,
        "domains": 0.78,
        "apk_packages": 0.75,
        "telegram_chats": 0.7,
    }
    present_scores = [weights[name] for name, items in values.items() if items]
    total_items = sum(len(items) for items in values.values())
    if not present_scores or total_items == 0:
        return 0.0
    base = sum(present_scores) / len(present_scores)
    bonus = min(0.08, 0.01 * total_items)
    return round(max(0.0, min(1.0, base + bonus)), 3)


def extract_iocs(text: Any) -> IOCBundle:
    if text is None:
        return IOCBundle(confidence=0.0)
    if isinstance(text, (list, tuple, set)):
        raw_text = "\n".join(
            part.decode("utf-8", errors="replace") if isinstance(part, bytes) else str(part)
            for part in text
        )
    elif isinstance(text, bytes):
        raw_text = text.decode("utf-8", errors="replace")
    else:
        raw_text = str(text)
    refanged = refang_text(raw_text)
    urls = _extract_urls(refanged)
    url_hosts = _extract_url_hosts(urls)
    packages = _extract_packages(refanged, url_hosts)
    telegram_chats = _extract_telegram_chats(refanged, urls)
    urls = _sorted_unique(_normalize_url(url) or url for url in urls)
    ips = _sorted_unique(_extract_ipv4(refanged) + _extract_ipv6(refanged))
    domains = _extract_domains(refanged, urls, packages)
    firebase_urls = _extract_firebase_urls(urls, domains)
    values = {
        "ips": ips,
        "domains": domains,
        "urls": urls,
        "telegram_tokens": _extract_telegram_tokens(refanged),
        "telegram_chats": telegram_chats,
        "firebase_urls": firebase_urls,
        "apk_packages": packages,
        "hashes": _extract_hashes(refanged),
    }
    return IOCBundle(confidence=_confidence_for(values), **values)


extract = extract_iocs
extract_ioc_bundle = extract_iocs
extract_from_text = extract_iocs


if __name__ == "__main__":
    sample = (
        "Refanged sample: hxxps://bad[.]example[.]test/login?next=1 "
        "and https://demo-project.firebaseio.com/users.json "
        "from 203.0.113.45 and 198.51.100.7:8080; ignore 127.0.0.1 and localhost. "
        "Contact analyst@evil-domain.test or @evil_channel and t.me/+InviteHash42. "
        "Bot token 123456789:AAH_abcdefghijklmnopqrstuvwxyz012345 "
        "Package package=\"com.example.malware\" "
        "Hash d41d8cd98f00b204e9800998ecf8427e and file.txt noise."
    )
    bundle = extract_iocs(sample)
    assert bundle.ips == ["198.51.100.7", "203.0.113.45"]
    assert "127.0.0.1" not in bundle.ips
    assert any("bad.example.test" in domain for domain in bundle.domains)
    assert "evil-domain.test" in bundle.domains
    assert "com.example.malware" not in bundle.domains
    assert any("demo-project.firebaseio.com" in firebase for firebase in bundle.firebase_urls)
    assert "com.example.malware" in bundle.apk_packages
    assert "@evil_channel" in bundle.telegram_chats
    assert all(not chat.startswith("http") for chat in bundle.telegram_chats)
    assert any(url.endswith("t.me/+InviteHash42") for url in bundle.urls)
    assert bundle.telegram_tokens == ["123456789:AAH_abcdefghijklmnopqrstuvwxyz012345"]
    assert bundle.hashes == ["d41d8cd98f00b204e9800998ecf8427e"]
    assert 0.0 <= bundle.confidence <= 1.0
    counts = {
        "ips": len(bundle.ips),
        "domains": len(bundle.domains),
        "urls": len(bundle.urls),
        "telegram_tokens": len(bundle.telegram_tokens),
        "telegram_chats": len(bundle.telegram_chats),
        "firebase_urls": len(bundle.firebase_urls),
        "apk_packages": len(bundle.apk_packages),
        "hashes": len(bundle.hashes),
    }
    print("Extracted IOC counts:")
    for name, count in counts.items():
        print(f"{name}: {count}")
    print(f"confidence: {bundle.confidence:.3f}")
