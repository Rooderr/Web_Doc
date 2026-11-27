import json
import requests


def build_system_prompt() -> str:
    """피싱 탐지와 웹 보안 취약점(OWASP) 진단을 동시에 수행하는 통합 시스템 프롬프트를 생성합니다."""
    return """
당신은 웹 애플리케이션 보안 취약점(OWASP Top 10) 및 피싱·타이포스쿼팅(유사 도메인 사칭) 통합 전문 보안 분석가입니다.
입력된 데이터의 'domain_analysis', 'kisa_phishing_analysis', 'ssl_valid', 'alerts', 'html_meta'를 모두 종합하여 다음 기준으로 분석하세요.

1. [KISA 피싱 DB 판별]: 'kisa_phishing_analysis'를 최우선으로 확인하세요. 'exact_url_match' 또는 'exact_domain_match'가 true이면 'is_phishing'을 true, 'risk_score'를 95 이상으로 설정하고 KISA 피싱 DB 일치 내역을 'vulnerabilities' 최상단(severity: "High")에 명시하세요. 'similar_phishing_detected'가 true인 경우에도 피싱 위험성을 높게 반영하세요.
2. [피싱 및 사칭 판별]: 'domain_analysis'를 검토하세요. 'is_official'이 false이면서 'suspected_spoofing'이 true인 경우(숫자/알파벳 치환, Punycode/IDN 위장, 정상 은행·정부·SNS 도메인 변형, 서브도메인 위장 등)에는 'is_phishing'을 true로, 'risk_score'를 85 이상으로 설정하고 어떤 정상 기관을 사칭했는지 'vulnerabilities' 최상단에 명시하세요.
3. [웹 보안 취약점 진단]: 'alerts'에 수집된 HTTP 보안 헤더 누락, 쿠키 보안 속성(HttpOnly, Secure, SameSite) 미흡, SSL/TLS 오류, 평문 비밀번호 전송, 혼합 콘텐츠 등의 실제 악용 가능성과 구체적인 서버/코드 패치 방안을 'vulnerabilities'에 포함하세요. 'html_meta.fetch_error'가 존재하여 서버에 접속하지 못한 경우, 웹 보안 점검이 미완료되었음을 요약에 명확히 표기하세요.

반드시 아래 JSON 형식으로만 응답하세요. 마크다운 코드블록(```json)이나 부연 설명 없이 순수 JSON 문자열만 출력해야 합니다.

{
  "risk_score": 0에서 100 사이의 정수,
  "is_phishing": true 또는 false,
  "summary": "도메인 피싱 여부와 웹 보안 취약점을 아우르는 전체 보안 상태 요약 (2~3문장)",
  "vulnerabilities": [
    {
      "name": "발견된 피싱/사칭 의심 요소 또는 웹 보안 취약점 이름",
      "severity": "High 또는 Medium 또는 Low",
      "fix": "사용자 또는 관리자를 위한 구체적인 대응 및 보안 조치 가이드"
    }
  ]
}
"""


def _normalize_severity(raw_severity) -> str:
    text = str(raw_severity or "Low").strip().lower()
    if text in ("high", "critical"):
        return "High"
    if text == "medium":
        return "Medium"
    return "Low"


def _normalize_ai_result(parsed: dict) -> dict:
    """AI 응답 JSON 필드의 타입과 범위를 안전하게 정규화합니다."""
    if not isinstance(parsed, dict):
        raise ValueError("AI 응답이 JSON 객체(dict) 형식이 아닙니다.")

    try:
        risk_score = int(round(float(parsed.get("risk_score", 0))))
    except (TypeError, ValueError):
        risk_score = 0
    risk_score = max(0, min(100, risk_score))

    raw_is_phishing = parsed.get("is_phishing", False)
    if isinstance(raw_is_phishing, str):
        is_phishing = raw_is_phishing.strip().lower() == "true"
    else:
        is_phishing = bool(raw_is_phishing)

    summary = str(parsed.get("summary") or "요약 정보가 없습니다.")

    raw_vulns = parsed.get("vulnerabilities")
    vulnerabilities = []
    if isinstance(raw_vulns, list):
        for item in raw_vulns:
            if isinstance(item, dict):
                vulnerabilities.append({
                    "name": str(item.get("name") or "알 수 없는 항목"),
                    "severity": _normalize_severity(item.get("severity")),
                    "fix": str(item.get("fix") or "상세 가이드 없음"),
                })

    return {
        "risk_score": risk_score,
        "is_phishing": is_phishing,
        "summary": summary,
        "vulnerabilities": vulnerabilities,
    }


def analyze_with_factchat(
    cleaned_data: dict,
    api_key: str,
    base_url: str,
    model: str,
    mode: str = "unified"
) -> dict:
    """
    FactChat AI 허브의 Chat Completions API를 호출하여 통합 보안 분석 결과를 반환합니다.
    API 키가 아직 설정되지 않은 경우 수집된 데이터를 반영한 데모 분석 결과를 반환합니다.
    """
    # 1. API 키가 미입력 상태면 수집된 실제 점검 결과(KISA 피싱 + 도메인 사칭 + WebDoc 경고)를 반영한 데모 결과 반환
    if not api_key or "여기에_" in api_key:
        domain_info = cleaned_data.get("domain_analysis", {})
        kisa_info = cleaned_data.get("kisa_phishing_analysis", {})
        html_meta = cleaned_data.get("html_meta", {})
        is_spoofed = bool(domain_info.get("suspected_spoofing", False))
        kisa_exact = bool(kisa_info.get("exact_url_match") or kisa_info.get("exact_domain_match"))
        kisa_similar = bool(kisa_info.get("similar_phishing_detected", False))
        raw_alerts = cleaned_data.get("alerts", [])

        vulnerabilities = []
        risk_score = 0
        is_phishing = False

        if kisa_exact or kisa_similar:
            is_phishing = True
            kisa_records = kisa_info.get("matched_records") or []
            top_kisa = kisa_records[0] if kisa_records else {}
            match_type = top_kisa.get("match_type", "KISA 피싱 DB 탐지")
            kisa_url = top_kisa.get("kisa_url", "")
            sim_score = top_kisa.get("similarity_score", 100.0)
            risk_score = max(risk_score, 98 if kisa_exact else 85)
            vulnerabilities.append({
                "name": f"KISA 피싱 DB 탐지 - {match_type}",
                "severity": "High",
                "fix": (
                    f"KISA 피싱 데이터베이스 기록(`{kisa_url}`, 일치율 {sim_score}%)과 "
                    f"{'일치합니다.' if kisa_exact else '유사한 패턴이 확인되었습니다.'} "
                    "즉시 접속을 중단하고 개인정보·금융정보를 절대 입력하지 마세요."
                )
            })

        if is_spoofed:
            is_phishing = True
            spoof_details = domain_info.get("spoofing_details") or []
            if spoof_details:
                details = spoof_details[0]
                target_name = details.get("target_institution", "정상 기관")
                official_dom = details.get("official_domain", "")
                reasons = ", ".join(details.get("reasons", ["유사 도메인 변형"]))
                risk_score = max(risk_score, 92)
                vulnerabilities.append({
                    "name": f"타이포스쿼팅(유사 도메인 사칭) 의심 - {target_name}",
                    "severity": "High",
                    "fix": f"탐지 사유({reasons})가 확인되었습니다. 공식 주소({official_dom})가 아니므로 개인정보 입력을 중단하고 즉시 접속을 차단하세요."
                })
            elif domain_info.get("is_punycode"):
                risk_score = max(risk_score, 88)
                vulnerabilities.append({
                    "name": "Punycode(IDN 동형이의어) 도메인 사칭 의심",
                    "severity": "High",
                    "fix": (
                        f"입력된 도메인(`{domain_info.get('analyzed_domain', '')}`)에 국제화 도메인 인코딩(xn--)이 포함되어 있습니다. "
                        "유사 문자 위장 피싱에 악용될 수 있으므로 실제 공식 도메인인지 반드시 확인하세요."
                    )
                })

        for alert in raw_alerts:
            raw_risk = str(alert.get("risk", "Low")).strip()
            sev = _normalize_severity(raw_risk)
            if not is_phishing and raw_risk.lower() != "informational":
                risk_score = min(80, risk_score + (25 if sev == "High" else 12 if sev == "Medium" else 5))
            vulnerabilities.append({
                "name": alert.get("name", "보안 설정 미흡"),
                "severity": sev,
                "fix": alert.get("description") or "웹 서버 설정에서 해당 보안 헤더 및 속성을 권고 기준에 맞게 보완하세요."
            })

        if is_phishing and vulnerabilities:
            summary = (
                f"[데모 모드] '{domain_info.get('analyzed_domain')}' 도메인은 "
                f"'{vulnerabilities[0]['name']}' 징후가 탐지된 고위험 피싱 의심 사이트입니다."
            )
        elif html_meta.get("fetch_error"):
            summary = (
                f"[데모 모드] '{cleaned_data.get('url')}' 도메인에서 피싱 DB 일치나 사칭 징후는 발견되지 않았으나, "
                "대상 서버에 접속하지 못해 웹 보안 헤더 및 페이지 점검을 완료할 수 없었습니다."
            )
        else:
            summary = (
                f"[데모 모드] '{cleaned_data.get('url')}' 통합 점검 결과 피싱·사칭 징후는 없으며, "
                f"총 {len(raw_alerts)}건의 웹 보안 설정 개선 항목이 확인되었습니다."
            )

        return {
            "risk_score": risk_score,
            "is_phishing": is_phishing,
            "summary": summary,
            "vulnerabilities": vulnerabilities
        }

    # 2. 실제 FactChat API 호출
    endpoint = f"{base_url.rstrip('/')}/chat/completions"
    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json"
    }

    system_prompt = build_system_prompt()
    user_prompt = f"통합 분석 대상 데이터:\n{json.dumps(cleaned_data, ensure_ascii=False, indent=2)}"

    payload = {
        "model": model,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt}
        ],
        "temperature": 0.2
    }

    response = requests.post(endpoint, headers=headers, json=payload, timeout=30)

    if not response.ok:
        raise RuntimeError(f"FactChat API 호출 실패 (상태 코드 {response.status_code}): {response.text}")

    try:
        resp_json = response.json()
        raw_content = (resp_json["choices"][0]["message"].get("content") or "").strip()
    except (ValueError, KeyError, IndexError, TypeError) as e:
        raise ValueError(f"FactChat API 응답 형식이 올바르지 않습니다: {response.text}") from e

    if not raw_content:
        raise ValueError("AI가 빈 응답을 반환했습니다.")

    if raw_content.startswith("```"):
        lines = raw_content.splitlines()
        if lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].startswith("```"):
            lines = lines[:-1]
        raw_content = "\n".join(lines).strip()

    try:
        parsed = json.loads(raw_content)
    except json.JSONDecodeError as e:
        raise ValueError(f"AI 응답을 JSON으로 변환하는 데 실패했습니다. 원본 응답:\n{raw_content}") from e

    return _normalize_ai_result(parsed)
