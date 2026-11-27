import os
import json
import ssl
import socket
from functools import lru_cache
from difflib import SequenceMatcher
from urllib.parse import urlparse
from html.parser import HTMLParser
import requests


BASE_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT_DIR = os.path.dirname(BASE_DIR)


def _resolve_data_file(filename: str) -> str:
    """실행 작업 디렉터리(CWD)와 무관하게 데이터 파일 경로를 찾습니다."""
    candidates = [
        os.path.join(BASE_DIR, filename),
        os.path.join(ROOT_DIR, filename),
        filename,
    ]
    for path in candidates:
        if os.path.exists(path):
            return path
    return candidates[0]


TRUSTED_DOMAINS_FILE = _resolve_data_file("trusted_domains.json")
KISA_PHISHING_FILE = _resolve_data_file("kisa_phishing_urls.json")

MIXED_CONTENT_LINK_RELS = {
    "stylesheet", "icon", "shortcut icon", "apple-touch-icon",
    "preload", "prefetch", "modulepreload", "manifest",
}


class SecurityHTMLParser(HTMLParser):
    """HTML 문서를 파싱해 보안 점검에 필요한 요소(폼, 외부 스크립트, 혼합 콘텐츠 등)를 추출합니다."""
    def __init__(self, base_scheme: str, base_host: str):
        super().__init__()
        self.base_scheme = base_scheme.lower()
        self.base_host = base_host.lower()
        self.in_title = False
        self._title_parts = []
        self.title = ""
        self.form_actions = []
        self.insecure_forms = []
        self.password_inputs_on_http = False
        self.mixed_content_urls = []
        self.external_links_count = 0

    def handle_starttag(self, tag, attrs):
        attr_dict = {k.lower(): v for k, v in attrs if k}

        if tag == "title":
            self.in_title = True

        elif tag == "form":
            action = (attr_dict.get("action") or "").strip()
            self.form_actions.append(action if action else "(self)")
            if self.base_scheme == "https" and action.lower().startswith("http://"):
                self.insecure_forms.append(action)

        elif tag == "input":
            input_type = (attr_dict.get("type") or "").strip().lower()
            if input_type == "password" and self.base_scheme == "http":
                self.password_inputs_on_http = True

        elif tag in ("script", "img", "iframe", "link"):
            if tag == "link":
                rel = (attr_dict.get("rel") or "").strip().lower()
                rel_tokens = set(rel.split())
                if rel not in MIXED_CONTENT_LINK_RELS and not (rel_tokens & MIXED_CONTENT_LINK_RELS):
                    return
            src = (attr_dict.get("src") or attr_dict.get("href") or "").strip()
            if self.base_scheme == "https" and src.lower().startswith("http://"):
                self.mixed_content_urls.append(src)

        elif tag == "a":
            href = (attr_dict.get("href") or "").strip()
            if href.lower().startswith(("http://", "https://")):
                link_host = (urlparse(href).hostname or "").lower().removeprefix("www.")
                if link_host and link_host != self.base_host:
                    self.external_links_count += 1

    def handle_endtag(self, tag):
        if tag == "title":
            self.in_title = False
            self.title = " ".join("".join(self._title_parts).split())

    def handle_data(self, data):
        if self.in_title:
            self._title_parts.append(data)


@lru_cache(maxsize=1)
def load_trusted_domains(filepath: str = TRUSTED_DOMAINS_FILE) -> list[dict]:
    """정상 기관 도메인 화이트리스트를 로드하고 메모리에 캐싱합니다."""
    if not os.path.exists(filepath):
        return []
    with open(filepath, "r", encoding="utf-8") as f:
        return json.load(f)


def normalize_homoglyphs(domain: str) -> str:
    """시각적 유사 문자를 원래 알파벳으로 정규화합니다."""
    replacements = [
        ("0", "o"),
        ("1", "l"),
        ("3", "e"),
        ("5", "s"),
        ("rn", "m"),
        ("vv", "w"),
        ("cl", "d"),
    ]
    normalized = domain.lower()
    for fake, real in replacements:
        normalized = normalized.replace(fake, real)
    return normalized


MULTI_PART_TLDS = (
    ".co.kr", ".go.kr", ".or.kr", ".ac.kr", ".ne.kr", ".re.kr", ".pe.kr",
    ".co.uk", ".co.jp", ".com.au", ".com.cn", ".or.jp", ".ne.jp",
)


def extract_base_name(domain: str) -> str:
    """최상위 도메인(TLD)을 제외한 핵심 도메인명 부분을 추출합니다."""
    lower = domain.lower().strip(".")
    for suffix in MULTI_PART_TLDS:
        if lower.endswith(suffix):
            return lower[: -len(suffix)]
    if "." in lower:
        return lower.rsplit(".", 1)[0]
    return lower


def _normalize_url_key(raw_url: str, lower_path: bool = False) -> str:
    """스킴(http/https) 및 www 유무에 관계없이 URL을 일관된 조회 키로 정규화합니다."""
    cleaned = raw_url.strip()
    if "://" not in cleaned:
        cleaned = f"http://{cleaned}"
    parsed = urlparse(cleaned)
    host = (parsed.hostname or "").lower().removeprefix("www.")
    if not host:
        return ""
    try:
        port = parsed.port
    except ValueError:
        port = None
    port_part = f":{port}" if port and port not in (80, 443) else ""
    path = parsed.path.rstrip("/")
    query = f"?{parsed.query}" if parsed.query else ""
    if lower_path:
        path = path.lower()
        query = query.lower()
    return f"{host}{port_part}{path}{query}"


@lru_cache(maxsize=1)
def load_kisa_phishing_index(filepath: str = KISA_PHISHING_FILE) -> dict:
    """
    가공된 KISA 피싱사이트 JSON 파일을 최초 1회만 읽어 고속 조회용 인덱스로 메모리에 캐싱합니다.
    - url_map: 전체 URL(스킴/www 정규화) O(1) 해시 조회용
    - url_map_lower: 경로 대소문자 무시 보조 조회용
    - domain_map: 전용 피싱 도메인 O(1) 해시 조회용
    - similarity_candidates: 유사도 비교용 고유 피싱 도메인 튜플 목록
    """
    empty_index = {
        "loaded": False,
        "total_records": 0,
        "url_map": {},
        "url_map_lower": {},
        "domain_map": {},
        "similarity_candidates": []
    }
    if not os.path.exists(filepath):
        return empty_index

    try:
        with open(filepath, "r", encoding="utf-8") as f:
            raw_data = json.load(f)
    except Exception:
        return empty_index

    url_map = {}
    url_map_lower = {}
    domain_map = {}
    seen_sim_hosts = set()
    similarity_candidates = []

    for item in raw_data:
        if not isinstance(item, dict) or not item.get("url"):
            continue

        raw_url = str(item["url"]).strip()
        url_key = _normalize_url_key(raw_url, lower_path=False)
        url_key_lower = _normalize_url_key(raw_url, lower_path=True)
        host = str(item.get("domain") or urlparse(raw_url).hostname or "").lower().removeprefix("www.")
        if not host or not url_key:
            continue

        is_shortener = bool(item.get("is_shortener", False))
        report_count = int(item.get("report_count", 1))

        record = {
            "raw_url": raw_url,
            "host": host,
            "is_shortener": is_shortener,
            "report_count": report_count
        }
        if url_key not in url_map or report_count > url_map[url_key]["report_count"]:
            url_map[url_key] = record
        if not is_shortener and (url_key_lower not in url_map_lower or report_count > url_map_lower[url_key_lower]["report_count"]):
            url_map_lower[url_key_lower] = record

        if not is_shortener:
            if host not in domain_map or report_count > domain_map[host]["report_count"]:
                domain_map[host] = record

            if host not in seen_sim_hosts:
                seen_sim_hosts.add(host)
                base_name = extract_base_name(host)
                if len(base_name) >= 5:
                    similarity_candidates.append((host, base_name, raw_url))

    return {
        "loaded": True,
        "total_records": len(url_map),
        "url_map": url_map,
        "url_map_lower": url_map_lower,
        "domain_map": domain_map,
        "similarity_candidates": similarity_candidates
    }


def _max_possible_ratio(len_a: int, len_b: int) -> float:
    total = len_a + len_b
    if total == 0:
        return 1.0
    return (2.0 * min(len_a, len_b)) / total


def check_kisa_phishing_list(target_url: str) -> dict:
    """캐싱된 KISA 피싱 DB 인덱스를 사용해 0.01초 이내에 완전 일치·도메인 일치·유사 경향을 분석합니다."""
    index = load_kisa_phishing_index()
    if not index["loaded"]:
        return {
            "db_loaded": False,
            "exact_url_match": False,
            "exact_domain_match": False,
            "similar_phishing_detected": False,
            "matched_records": []
        }

    url_key = _normalize_url_key(target_url, lower_path=False)
    url_key_lower = _normalize_url_key(target_url, lower_path=True)
    target_host = (urlparse(target_url).hostname or "").lower().removeprefix("www.")
    target_base = extract_base_name(target_host)

    # 1. 전체 URL 완전 일치 (스킴/www 정규화, O(1) 즉시 조회)
    rec = index["url_map"].get(url_key) or index["url_map_lower"].get(url_key_lower)
    if rec:
        return {
            "db_loaded": True,
            "total_kisa_records": index["total_records"],
            "exact_url_match": True,
            "exact_domain_match": True,
            "similar_phishing_detected": True,
            "matched_records": [{
                "match_type": f"KISA 등록 피싱 URL 완전 일치 (누적 신고 {rec['report_count']}회)",
                "kisa_url": rec["raw_url"],
                "kisa_domain": rec["host"],
                "similarity_score": 100.0
            }]
        }

    # 2. 전용 피싱 도메인 완전 일치 (O(1) 즉시 조회)
    if target_host in index["domain_map"]:
        rec = index["domain_map"][target_host]
        return {
            "db_loaded": True,
            "total_kisa_records": index["total_records"],
            "exact_url_match": False,
            "exact_domain_match": True,
            "similar_phishing_detected": True,
            "matched_records": [{
                "match_type": f"KISA 등록 피싱 도메인 일치 (누적 신고 {rec['report_count']}회)",
                "kisa_url": rec["raw_url"],
                "kisa_domain": rec["host"],
                "similarity_score": 100.0
            }]
        }

    # 3. 유사 도메인 패턴 비교 (길이 상한 가지치기 적용으로 누락 없이 고속 연산)
    matched_records = []
    len_target_host = len(target_host)
    len_target_base = len(target_base)

    if len_target_base >= 5:
        for kisa_host, kisa_base, raw_url in index["similarity_candidates"]:
            if (
                _max_possible_ratio(len_target_host, len(kisa_host)) < 0.82
                and _max_possible_ratio(len_target_base, len(kisa_base)) < 0.82
            ):
                continue

            sim_host = SequenceMatcher(None, target_host, kisa_host).ratio()
            sim_base = SequenceMatcher(None, target_base, kisa_base).ratio()
            max_sim = max(sim_host, sim_base)

            if max_sim >= 0.82:
                matched_records.append({
                    "match_type": "KISA 등록 피싱 사이트와 도메인 패턴 유사",
                    "kisa_url": raw_url,
                    "kisa_domain": kisa_host,
                    "similarity_score": round(max_sim * 100, 1)
                })

    matched_records.sort(key=lambda x: x["similarity_score"], reverse=True)

    return {
        "db_loaded": True,
        "total_kisa_records": index["total_records"],
        "exact_url_match": False,
        "exact_domain_match": False,
        "similar_phishing_detected": len(matched_records) > 0,
        "matched_records": matched_records[:3]
    }


def _contains_official_domain_with_boundary(host: str, official: str) -> bool:
    """라벨 경계(., -)를 존중하여 공식 도메인이 위장 포함되었는지 판별합니다 (예: x.com이 netflix.com에 오탐되는 문제 방지)."""
    return (
        host.startswith(f"{official}.")
        or f".{official}." in host
        or f"-{official}" in host
        or f"{official}-" in host
    )


def check_domain_typosquatting(target_url: str) -> dict:
    """정상 기관 화이트리스트 대비 도메인 타이포스쿼팅(유사 도메인 사칭) 여부를 판별합니다."""
    parsed = urlparse(target_url)
    host = (parsed.hostname or "").lower().removeprefix("www.")
    trusted_list = load_trusted_domains()

    if not host:
        return {"analyzed_domain": "", "is_official": False, "suspected_spoofing": False, "spoofing_details": []}

    for item in trusted_list:
        official = item["대표도메인"].lower()
        if host == official or host.endswith("." + official):
            return {
                "analyzed_domain": host,
                "is_official": True,
                "matched_institution": f"{item['기관명']} ({item['분류']})",
                "suspected_spoofing": False,
                "spoofing_details": []
            }

    suspected_matches = []
    norm_host = normalize_homoglyphs(host)
    host_base = extract_base_name(host)
    norm_host_base = normalize_homoglyphs(host_base)
    is_punycode = "xn--" in host

    for item in trusted_list:
        official = item["대표도메인"].lower()
        # 공식 등록 주소가 현재 도메인의 하위 도메인인 경우(예: blog.naver.com의 상위 naver.com) 사칭 대상에서 제외
        if official.endswith("." + host) and f".{host}" not in MULTI_PART_TLDS:
            continue
        official_base = extract_base_name(official)
        norm_official = normalize_homoglyphs(official)
        norm_official_base = normalize_homoglyphs(official_base)
        reasons = []

        if norm_host == norm_official:
            reasons.append(f"시각적 유사 문자 치환 의심 (정규화 결과: {norm_host})")
        elif len(official_base) >= 3 and norm_host_base == norm_official_base:
            if host_base != official_base:
                reasons.append(f"시각적 유사 문자 치환 의심 (정규화 결과: {norm_host})")
            else:
                reasons.append(f"공식 기관명('{official_base}')과 동일한 도메인명 (다른 TLD 사용)")

        if _contains_official_domain_with_boundary(host, official) or (
            len(official_base) >= 4
            and (official_base in host_base or (len(official_base) >= 5 and norm_official_base in norm_host_base))
        ):
            if not reasons:
                reasons.append(f"정상 기관·서비스명('{official_base}') 포함 변형 도메인")

        sim_base = SequenceMatcher(None, norm_host_base, norm_official_base).ratio()
        sim_full = SequenceMatcher(None, norm_host, norm_official).ratio() if len(official_base) >= 4 else sim_base
        max_sim = max(sim_full, sim_base)

        if not reasons:
            if len(official_base) >= 4 and max_sim >= 0.78:
                reasons.append(f"철자 유사도 높음 ({round(max_sim * 100, 1)}%)")
            elif len(official_base) == 3 and sim_base >= 0.85:
                reasons.append(f"철자 유사도 높음 ({round(sim_base * 100, 1)}%)")

        if reasons:
            suspected_matches.append({
                "target_institution": item["기관명"],
                "category": item["분류"],
                "official_domain": official,
                "similarity_score": round(max_sim * 100, 1),
                "reasons": reasons
            })

    suspected_matches.sort(key=lambda x: x["similarity_score"], reverse=True)

    return {
        "analyzed_domain": host,
        "is_official": False,
        "is_punycode": is_punycode,
        "suspected_spoofing": len(suspected_matches) > 0 or is_punycode,
        "spoofing_details": suspected_matches[:3]
    }


def check_ssl_certificate(parsed_url) -> tuple[bool, list[dict]]:
    """HTTPS 적용 여부 및 SSL/TLS 인증서 유효성을 검사합니다."""
    alerts = []
    host = parsed_url.hostname or ""
    port = parsed_url.port or 443

    if parsed_url.scheme != "https":
        alerts.append({
            "name": "Insecure Protocol (HTTP Used Instead of HTTPS)",
            "risk": "High",
            "param": parsed_url.scheme,
            "description": "암호화되지 않은 HTTP 통신을 사용하여 중간자 공격(MITM) 및 데이터 탈취 위험이 있습니다."
        })
        return False, alerts

    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=5) as sock:
            with ctx.wrap_socket(sock, server_hostname=host):
                return True, alerts
    except ssl.SSLCertVerificationError as e:
        alerts.append({
            "name": "Invalid or Untrusted SSL/TLS Certificate",
            "risk": "High",
            "param": host,
            "description": f"SSL 인증서 검증 실패(만료, 자가서명 또는 도메인 불일치): {e}"
        })
        return False, alerts
    except Exception as e:
        alerts.append({
            "name": "SSL/TLS Connection Error",
            "risk": "Medium",
            "param": host,
            "description": f"TLS 핸드셰이크 확인 중 오류 발생: {e}"
        })
        return False, alerts


def audit_http_headers_and_cookies(response: requests.Response) -> list[dict]:
    """WebDoc 보안 헤더 권고 기준에 따라 응답 헤더와 쿠키 속성을 점검합니다."""
    alerts = []
    headers = {k.lower(): v for k, v in response.headers.items()}

    if "x-frame-options" not in headers and "frame-ancestors" not in headers.get("content-security-policy", ""):
        alerts.append({
            "name": "Missing Anti-clickjacking Header (X-Frame-Options)",
            "risk": "Medium",
            "param": "X-Frame-Options",
            "description": "X-Frame-Options 또는 CSP frame-ancestors 지시어가 없어 클릭재킹 공격에 노출될 수 있습니다."
        })

    if "content-security-policy" not in headers:
        alerts.append({
            "name": "Content Security Policy (CSP) Header Not Set",
            "risk": "Medium",
            "param": "Content-Security-Policy",
            "description": "CSP 헤더가 설정되지 않아 XSS(크로스 사이트 스크립팅) 및 데이터 인젝션 완화 계층이 부족합니다."
        })

    if headers.get("x-content-type-options", "").lower() != "nosniff":
        alerts.append({
            "name": "X-Content-Type-Options Header Missing",
            "risk": "Low",
            "param": "X-Content-Type-Options",
            "description": "'nosniff' 설정이 누락되어 브라우저가 응답 MIME 타입을 임의로 추론할 수 있습니다."
        })

    if response.url.startswith("https://") and "strict-transport-security" not in headers:
        alerts.append({
            "name": "Strict-Transport-Security (HSTS) Header Not Set",
            "risk": "Low",
            "param": "Strict-Transport-Security",
            "description": "HSTS 헤더가 없어 초기 접속 시 HTTP 다운그레이드 공격에 노출될 수 있습니다."
        })

    for info_header in ("server", "x-powered-by", "x-aspnet-version"):
        val = headers.get(info_header, "")
        if val and any(ch.isdigit() for ch in val):
            alerts.append({
                "name": f"Server Leaks Version Information via '{info_header}' Header",
                "risk": "Low",
                "param": f"{info_header}: {val}",
                "description": "웹 서버 또는 프레임워크의 구체적인 버전 정보가 응답 헤더에 노출되고 있습니다."
            })

    raw_cookies = response.raw.headers.getlist("Set-Cookie") if hasattr(response.raw, "headers") else []
    if not raw_cookies and "set-cookie" in headers:
        raw_cookies = [headers["set-cookie"]]

    for raw_cookie in raw_cookies:
        parts = [p.strip() for p in raw_cookie.split(";") if p.strip()]
        if not parts:
            continue
        cookie_name = parts[0].split("=", 1)[0].strip()
        cookie_attrs = [p.lower() for p in parts[1:]]

        if "httponly" not in cookie_attrs:
            alerts.append({
                "name": "Cookie No HttpOnly Flag",
                "risk": "Low",
                "param": cookie_name,
                "description": f"쿠키('{cookie_name}')에 HttpOnly 속성이 없어 자바스크립트(document.cookie)로 접근 가능합니다."
            })
        if response.url.startswith("https://") and "secure" not in cookie_attrs:
            alerts.append({
                "name": "Cookie Without Secure Flag",
                "risk": "Low",
                "param": cookie_name,
                "description": f"HTTPS 응답 쿠키('{cookie_name}')에 Secure 속성이 누락되었습니다."
            })
        if not any(attr == "samesite" or attr.startswith("samesite=") for attr in cookie_attrs):
            alerts.append({
                "name": "Cookie Without SameSite Attribute",
                "risk": "Low",
                "param": cookie_name,
                "description": f"쿠키('{cookie_name}')에 SameSite 속성이 설정되지 않아 CSRF 방어가 약화될 수 있습니다."
            })

    return alerts


def run_builtin_webdoc_passive_scan(target_url: str) -> tuple[bool, list[dict], dict]:
    """외부 ZAP 없이 파이썬 코드 내에서 WebDoc 기준 패시브 보안 진단을 수행합니다."""
    parsed = urlparse(target_url)
    ssl_valid, alerts = check_ssl_certificate(parsed)

    html_meta = {
        "title": "(접속 실패)",
        "form_actions": [],
        "external_links_count": 0,
        "status_code": None
    }

    try:
        resp = requests.get(
            target_url,
            timeout=10,
            headers={"User-Agent": "WebDoc-PassiveScanner/1.0"}
        )
        html_meta["status_code"] = resp.status_code

        final_parsed = urlparse(resp.url)

        # 초기 요청이 HTTP였으나 서버가 HTTPS로 정상 리다이렉트한 경우 최종 HTTPS 기준으로 SSL 재검증
        if parsed.scheme == "http" and final_parsed.scheme == "https":
            final_ssl_valid, final_ssl_alerts = check_ssl_certificate(final_parsed)
            if final_ssl_valid:
                ssl_valid = True
                alerts = [a for a in alerts if a.get("name") != "Insecure Protocol (HTTP Used Instead of HTTPS)"]
            else:
                alerts.extend(final_ssl_alerts)

        alerts.extend(audit_http_headers_and_cookies(resp))

        parser = SecurityHTMLParser(
            base_scheme=final_parsed.scheme,
            base_host=(final_parsed.hostname or "").lower().removeprefix("www.")
        )
        try:
            parser.feed(resp.text[:150000])
            parser.close()
        except Exception:
            pass

        html_meta["title"] = parser.title or "(제목 없음)"
        html_meta["form_actions"] = parser.form_actions[:10]
        html_meta["external_links_count"] = parser.external_links_count

        if parser.password_inputs_on_http:
            alerts.append({
                "name": "Password Field Submitted Over Unencrypted HTTP",
                "risk": "High",
                "param": "input[type=password]",
                "description": "암호화되지 않은 HTTP 페이지에 비밀번호 입력 필드가 존재합니다."
            })

        if parser.insecure_forms:
            alerts.append({
                "name": "HTTPS Page Submits Form Data Over HTTP",
                "risk": "High",
                "param": ", ".join(parser.insecure_forms[:3]),
                "description": "HTTPS 페이지 내 폼(form)이 암호화되지 않은 HTTP 경로로 데이터를 전송합니다."
            })

        if parser.mixed_content_urls:
            alerts.append({
                "name": "Mixed Content (HTTP Resources Loaded on HTTPS Page)",
                "risk": "Medium",
                "param": parser.mixed_content_urls[0],
                "description": f"HTTPS 페이지 내부에 암호화되지 않은 HTTP 리소스({len(parser.mixed_content_urls)}건)가 포함되어 있습니다."
            })

    except requests.RequestException as e:
        html_meta["fetch_error"] = str(e)
        alerts.append({
            "name": "Target URL Unreachable",
            "risk": "Informational",
            "param": target_url,
            "description": f"대상 서버에 접속하지 못했습니다: {e}"
        })

    return ssl_valid, alerts, html_meta


def collect_and_preprocess(target_url: str, use_mock: bool = False) -> dict:
    """
    화이트리스트 타이포스쿼팅 + KISA 피싱 블랙리스트 대조 + 자체 WebDoc 패시브 스캔 결과를 통합 반환합니다.
    """
    domain_analysis = check_domain_typosquatting(target_url)
    kisa_analysis = (
        {
            "db_loaded": load_kisa_phishing_index()["loaded"],
            "exact_url_match": False,
            "exact_domain_match": False,
            "similar_phishing_detected": False,
            "matched_records": []
        }
        if domain_analysis.get("is_official")
        else check_kisa_phishing_list(target_url)
    )

    if use_mock:
        return {
            "url": target_url,
            "ssl_valid": True,
            "domain_analysis": domain_analysis,
            "kisa_phishing_analysis": kisa_analysis,
            "alerts": [
                {"name": "X-Frame-Options Header Not Set", "risk": "Medium", "param": "N/A"},
                {"name": "Cookie Without SameSite Attribute", "risk": "Low", "param": "session_id"}
            ],
            "html_meta": {
                "title": "Sample Login Page",
                "form_actions": ["/login.php"],
                "external_links_count": 2
            }
        }

    ssl_valid, alerts, html_meta = run_builtin_webdoc_passive_scan(target_url)

    return {
        "url": target_url,
        "ssl_valid": ssl_valid,
        "domain_analysis": domain_analysis,
        "kisa_phishing_analysis": kisa_analysis,
        "alerts": alerts,
        "html_meta": html_meta
    }
