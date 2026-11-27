from datetime import datetime


def build_markdown_report(target_url: str, analysis_result: dict) -> str:
    """분석 결과를 다운로드용 마크다운(.md) 보고서 문자열로 생성합니다."""
    phishing_status = "의심됨 (위험)" if analysis_result.get("is_phishing") else "정상 (안전)"
    lines = [
        "# 웹 보안 및 피싱 진단 보고서",
        f"- **분석 대상:** {target_url}",
        f"- **생성 일시:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        f"- **종합 위험도:** {analysis_result.get('risk_score', 0)} / 100점",
        f"- **피싱 판별 결과:** {phishing_status}",
        "",
        "## 1. 종합 요약",
        f"{analysis_result.get('summary', '요약 정보 없음')}",
        "",
        "## 2. 발견된 주요 취약점 및 조치 가이드"
    ]

    vulnerabilities = analysis_result.get("vulnerabilities") or []
    if not vulnerabilities:
        lines.append("- 발견된 주요 취약점이 없습니다.")
    else:
        for idx, v in enumerate(vulnerabilities, 1):
            name = v.get("name", "알 수 없는 항목")
            severity = v.get("severity", "Low")
            fix = v.get("fix", "상세 가이드 없음")
            lines.append(f"### {idx}. {name} (심각도: {severity})")
            lines.append(f"- **조치 방안:** {fix}\n")

    return "\n".join(lines)
