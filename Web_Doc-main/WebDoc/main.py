import base64
import os
import re
from datetime import datetime
from functools import lru_cache
from urllib.parse import urlparse
import streamlit as st

from collector import collect_and_preprocess
from analyzer import analyze_with_factchat
from reporter import build_markdown_report

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
LOGO_PATH = os.path.join(BASE_DIR, "logo.png")

# ==========================================
# FactChat AI 허브 API 설정 (발급받은 키 입력)
# ==========================================
FACTCHAT_API_KEY = ""
FACTCHAT_BASE_URL = "https://factchat-cloud.mindlogic.ai/v1/gateway"
FACTCHAT_MODEL = "gemini-3.8-flash"

# 유효한 도메인 및 IPv4 검증 정규표현식
DOMAIN_REGEX = re.compile(
    r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$"
)
IPV4_REGEX = re.compile(
    r"^(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)$"
)


def validate_and_normalize_url(raw_input: str) -> tuple[bool, str]:
    """
    입력값이 올바른 도메인/URL 형식인지 검증합니다.
    이모티콘, 한글, 공백, 일반 문장 등은 모두 차단합니다.
    """
    cleaned = raw_input.strip()

    if not cleaned:
        return False, "검사할 도메인 또는 URL을 입력해 주세요."

    # 1. 이모티콘 및 한글 등 비-ASCII 문자 차단
    if not cleaned.isascii():
        return False, "이모티콘, 한글 또는 허용되지 않는 특수문자가 포함되어 있습니다. 영문 도메인 주소만 입력해 주세요."

    # 2. 중간 공백 차단
    if any(ch.isspace() for ch in cleaned):
        return False, "URL에는 공백을 포함할 수 없습니다. 올바른 도메인 주소를 입력해 주세요."

    # 3. 프로토콜(http/https) 검사 및 보정
    if "://" in cleaned:
        if not cleaned.lower().startswith(("http://", "https://")):
            return False, "http:// 또는 https:// 형식의 웹 주소만 검사할 수 있습니다."
        normalized = cleaned
    else:
        normalized = f"https://{cleaned}"

    # 4. 호스트명(도메인) 및 포트 번호 구조 정밀 검증
    try:
        parsed = urlparse(normalized)
        host = (parsed.hostname or "").lower()
        port = parsed.port
    except ValueError:
        return False, "올바른 포트 번호가 아닙니다. (1~65535 범위의 숫자만 허용)"
    except Exception:
        return False, "올바른 URL 형식이 아닙니다. (예: https://example.com)"

    if port is not None and not (1 <= port <= 65535):
        return False, "올바른 포트 번호가 아닙니다. (1~65535 범위의 숫자만 허용)"

    if not host:
        return False, "도메인 주소를 인식할 수 없습니다. (예: kaka0bank.com)"

    is_valid_domain = bool(DOMAIN_REGEX.match(host))
    is_valid_ip = bool(IPV4_REGEX.match(host))
    is_localhost = (host == "localhost")

    if not (is_valid_domain or is_valid_ip or is_localhost):
        return False, f"'{raw_input}'은(는) 유효한 도메인 형식이 아닙니다. (예: https://example.com)"

    return True, normalized


@lru_cache(maxsize=1)
def get_logo_base64() -> str:
    """메인 헤더 표시용 로고 이미지를 Base64 문자열로 로드합니다."""
    if not os.path.exists(LOGO_PATH):
        return ""
    with open(LOGO_PATH, "rb") as f:
        return base64.b64encode(f.read()).decode("ascii")


def init_page():
    st.set_page_config(
        page_title="WebDoc",
        page_icon=LOGO_PATH if os.path.exists(LOGO_PATH) else None,
        layout="wide",
        initial_sidebar_state="collapsed"
    )
    # 사이드바 및 열기 버튼 완전 숨김 + 여백 최적화
    st.markdown(
        """
        <style>
        [data-testid="stSidebar"],
        [data-testid="stSidebarCollapsedControl"] {
            display: none !important;
        }
        .block-container {
            padding-top: 2rem;
            padding-bottom: 3rem;
            max-width: 1200px;
        }
        .webdoc-header {
            display: flex;
            align-items: center;
            gap: 14px;
            margin-bottom: 0.35rem;
        }
        .webdoc-header img {
            width: 68px;
            height: 68px;
            object-fit: contain;
            flex-shrink: 0;
        }
        .webdoc-header h1 {
            font-size: 3.6rem !important;
            line-height: 1.1;
            margin: 0 !important;
            padding: 0 !important;
        }
        </style>
        """,
        unsafe_allow_html=True
    )

def render_results(target_url: str, cleaned_data: dict, result: dict):
    domain_info = cleaned_data.get("domain_analysis", {})
    kisa_info = cleaned_data.get("kisa_phishing_analysis", {})
    html_meta = cleaned_data.get("html_meta", {})
    try:
        risk_score = int(round(float(result.get("risk_score", 0))))
    except (TypeError, ValueError):
        risk_score = 0
    is_phishing = bool(result.get("is_phishing", False))
    ssl_valid = bool(cleaned_data.get("ssl_valid", False))
    fetch_error = html_meta.get("fetch_error")

    st.write("")

    # =========================================================
    # 구역 1: 최상단 종합 판정 & 4대 핵심 지표 카드
    # =========================================================
    with st.container(border=True):
        st.subheader("1. 종합 안전도 판정")

        if is_phishing or risk_score >= 80:
            st.error(
                f"**[위험] 피싱 사이트 또는 고위험 보안 위협이 탐지되었습니다! (위험도 {risk_score}점)**\n\n"
                f"입력하신 `{target_url}` 주소는 신뢰할 수 없는 사이트일 가능성이 매우 높습니다. 개인정보·금융정보 입력을 즉시 중단하세요."
            )
        elif risk_score >= 50:
            st.warning(
                f"**[주의] 접속하려는 사이트가 맞는지 주소를 다시 확인하세요! (위험도 {risk_score}점)**\n\n"
                f"공식 등록 기관이 아니거나 다수의 웹 보안 취약점이 발견되었습니다. 주소창의 철자를 확인하고 로그인을 자제하세요."
            )
        elif fetch_error:
            st.warning(
                f"**[점검 미완료] 대상 서버에 접속하지 못해 웹 보안 점검을 완료하지 못했습니다. (위험도 {risk_score}점)**\n\n"
                f"도메인·피싱 DB 대조에서는 위협이 발견되지 않았으나, 실제 페이지 응답을 확인할 수 없었습니다."
            )
        else:
            st.success(
                f"**[양호] 피싱 및 심각한 보안 위협이 발견되지 않았습니다. (위험도 {risk_score}점)**"
            )

        st.write("")
        m1, m2, m3, m4 = st.columns(4)
        with m1:
            st.metric("종합 위험도", f"{risk_score} / 100")
        with m2:
            if domain_info.get("is_official"):
                st.metric("기관 화이트리스트", "공식 등록 기관")
            elif domain_info.get("suspected_spoofing"):
                st.metric("기관 화이트리스트", "⚠️ 사칭 의심")
            else:
                st.metric("기관 화이트리스트", "일반 미등록")
        with m3:
            if not kisa_info.get("db_loaded", False):
                kisa_status = "DB 미로드"
            elif kisa_info.get("similar_phishing_detected"):
                kisa_status = "이력/유사 탐지"
            else:
                kisa_status = "이상 없음"
            st.metric("KISA 피싱 DB", kisa_status)
        with m4:
            st.metric("HTTPS / SSL", "유효함" if ssl_valid else "미적용/오류")

    st.write("")

    # =========================================================
    # 구역 2: 좌측(도메인 분석 & AI 요약) / 우측(취약점 상세) 2단 분할
    # =========================================================
    left_col, right_col = st.columns([1, 1.2], gap="large")

    with left_col:
        # 2-1. 도메인 및 피싱 대조 카드
        with st.container(border=True):
            st.subheader("2. 도메인 및 피싱 대조 결과")
            st.markdown(f"**검사한 도메인:** `{domain_info.get('analyzed_domain', '')}`")

            if domain_info.get("is_official"):
                st.success(f"공식 기관 확인: **{domain_info.get('matched_institution')}**")

            spoof_list = domain_info.get("spoofing_details") or []
            if spoof_list:
                top_spoof = spoof_list[0]
                st.error(
                    f"**사칭 의심 대상:** {top_spoof.get('target_institution')} (`{top_spoof.get('official_domain')}`)\n\n"
                    f"**유사도:** {top_spoof.get('similarity_score')}%  |  "
                    f"**탐지 사유:** {', '.join(top_spoof.get('reasons', []))}"
                )
            elif domain_info.get("is_punycode"):
                st.error(
                    "**Punycode(IDN) 도메인 감지:** 국제화 도메인 인코딩(`xn--`)이 포함되어 동형이의어 사칭에 악용될 수 있습니다."
                )

            kisa_records = kisa_info.get("matched_records") or []
            if kisa_info.get("similar_phishing_detected") and kisa_records:
                kisa_rec = kisa_records[0]
                st.error(
                    f"**KISA 피싱 DB 매칭:** {kisa_rec.get('match_type')}\n\n"
                    f"**대조 기록:** `{kisa_rec.get('kisa_url')}` (일치율 {kisa_rec.get('similarity_score')}%)"
                )

            if (
                not domain_info.get("is_official")
                and not spoof_list
                and not domain_info.get("is_punycode")
                and not kisa_info.get("similar_phishing_detected")
            ):
                st.caption("화이트리스트 사칭 및 KISA 피싱 DB 일치 내역이 없습니다.")

        st.write("")

        # 2-2. AI 종합 요약 및 보고서 다운로드 카드
        with st.container(border=True):
            st.subheader("3. AI 종합 분석 요약")
            st.write(result.get("summary", "요약 정보가 없습니다."))

            st.divider()
            report_md = build_markdown_report(target_url, result)
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            st.download_button(
                label="분석 보고서 다운로드 (.md)",
                data=report_md,
                file_name=f"webdoc_report_{timestamp}.md",
                mime="text/markdown",
                use_container_width=True
            )

    with right_col:
        # 2-3. 웹 보안 취약점 및 위협 상세 카드
        with st.container(border=True):
            st.subheader("4. 세부 취약점 및 조치 가이드")
            vulnerabilities = result.get("vulnerabilities", [])

            if not vulnerabilities:
                st.success("특별한 보안 취약점이나 위협 요소가 발견되지 않았습니다.")
            else:
                for idx, vuln in enumerate(vulnerabilities, start=1):
                    severity = str(vuln.get("severity", "Low")).strip().lower()
                    badge = "High" if severity in ("high", "critical") else ("Medium" if severity == "medium" else "Low")
                    with st.expander(f"[{badge}] {idx}. {vuln.get('name', '알 수 없는 항목')}", expanded=(idx <= 2)):
                        st.markdown(vuln.get("fix", "상세 가이드 없음"))

            with st.expander("수집된 원본 JSON 데이터 보기", expanded=False):
                st.json(cleaned_data)


def main():
    init_page()

    # 최상단 로고 + 타이틀 및 입력 영역 카드
    logo_b64 = get_logo_base64()
    if logo_b64:
        st.markdown(
            f"""
            <div class="webdoc-header">
                <img src="data:image/png;base64,{logo_b64}" alt="WebDoc Logo" />
                <h1>WebDoc</h1>
            </div>
            """,
            unsafe_allow_html=True
        )
    else:
        st.title("WebDoc")
    st.caption("AI 기반 웹 보안 취약점 및 피싱·사칭 도메인 통합 분석기")

    with st.container(border=True):
        with st.form("url_scan_form", clear_on_submit=False):
            in_col, btn_col = st.columns([4.5, 1])
            with in_col:
                raw_url = st.text_input(
                    "검사할 도메인 또는 URL 입력",
                    placeholder="예: https://www.kaka0bank.com 또는 example.com (영문 도메인만 입력 가능)",
                    label_visibility="collapsed"
                )
            with btn_col:
                submitted = st.form_submit_button("보안 검사", type="primary", use_container_width=True)

            use_mock = st.checkbox(
                "샘플(Mock) 데이터 사용",
                value=False,
                help="체크 시 실제 웹사이트에 접속하지 않고 가상 샘플 데이터로 테스트합니다."
            )

    if submitted:
        is_valid, result_or_msg = validate_and_normalize_url(raw_url)
        if not is_valid:
            st.session_state.pop("last_scan_result", None)
            st.error(f"**입력 오류:** {result_or_msg}")
            return

        normalized_url = result_or_msg

        try:
            with st.spinner("도메인 대조 및 웹 보안 데이터를 수집하고 AI로 분석하는 중..."):
                cleaned_data = collect_and_preprocess(normalized_url, use_mock=use_mock)
                result = analyze_with_factchat(
                    cleaned_data=cleaned_data,
                    api_key=FACTCHAT_API_KEY,
                    base_url=FACTCHAT_BASE_URL,
                    model=FACTCHAT_MODEL
                )

            st.session_state["last_scan_result"] = {
                "target_url": normalized_url,
                "cleaned_data": cleaned_data,
                "result": result,
            }

        except Exception as e:
            st.session_state.pop("last_scan_result", None)
            st.error(f"분석 중 오류가 발생했습니다: {e}")

    saved = st.session_state.get("last_scan_result")
    if saved:
        render_results(saved["target_url"], saved["cleaned_data"], saved["result"])


if __name__ == "__main__":
    main()
