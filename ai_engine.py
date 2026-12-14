from typing import Dict, List, Tuple
from config import Config

try:
    from openai import OpenAI
except ImportError:
    OpenAI = None


def generate_ai_explanations(scan_data: Dict, findings: List[Dict]) -> Tuple[str, Dict[str, str]]:
    """
    Generates a concise executive summary and per-finding plain-English explanations.
    Uses the OpenAI API when OPENAI_API_KEY is configured, and falls back to
    deterministic engineering guidance when no external API key is provided.
    """
    per_finding: Dict[str, str] = {}

    if Config.OPENAI_API_KEY and OpenAI is not None:
        try:
            client = OpenAI(api_key=Config.OPENAI_API_KEY)
            findings_text = "\n".join(
                f"- [{f['status']}] ({f['severity']}) {f['title']}: {f['description']} Evidence: {f.get('evidence', 'N/A')}"
                for f in findings
            )
            prompt = (
                f"You are a cybersecurity educator helping an engineering student understand a passive web security scan.\n"
                f"Target: {scan_data['final_url']}\n"
                f"Security Score: {scan_data['security_score']}/100 ({scan_data['overall_status']})\n\n"
                f"Findings:\n{findings_text}\n\n"
                f"Provide:\n"
                f"1. A concise 3-sentence executive summary of the site's security posture.\n"
                f"2. Practical remediation priorities tailored to these exact findings."
            )
            completion = client.chat.completions.create(
                model=Config.OPENAI_MODEL,
                messages=[
                    {"role": "system", "content": "Be clear, accurate, educational, and concise."},
                    {"role": "user", "content": prompt},
                ],
                temperature=0.3,
                max_tokens=450,
            )
            summary = (completion.choices[0].message.content or "").strip()
            for f in findings:
                per_finding[f["title"]] = (
                    f"{f['description']} Recommended remediation: {f['recommendation']}"
                )
            if summary:
                return summary, per_finding
        except Exception:
            pass

    # Deterministic, finding-grounded fallback when OpenAI API key is not configured
    failed = [f for f in findings if f["status"] == "FAIL"]
    warnings = [f for f in findings if f["status"] == "WARNING"]
    passed = [f for f in findings if f["status"] == "PASS"]

    if not failed and not warnings:
        summary = (
            f"{scan_data['domain']} achieved a score of {scan_data['security_score']}/100 with all "
            f"{len(passed)} passive security checks passing. Transport encryption, security headers, "
            f"and response hygiene meet baseline hardening standards."
        )
    else:
        top_issues = ", ".join(f["title"] for f in (failed + warnings)[:3])
        summary = (
            f"{scan_data['domain']} scored {scan_data['security_score']}/100 ({scan_data['overall_status']}) "
            f"with {len(failed)} failed check(s) and {len(warnings)} warning(s). "
            f"Priority items to address first: {top_issues}. Addressing missing HTTP security headers and "
            f"transport/cookie protections will immediately improve browser-side resilience."
        )

    for f in findings:
        if f["status"] == "PASS":
            per_finding[f["title"]] = (
                f"Verified active protection: {f['description']} Keeping this control enforced prevents common client-side and transport regressions."
            )
        else:
            per_finding[f["title"]] = (
                f"Why this matters: {f['description']} How to fix it: {f['recommendation']}"
            )

    return summary, per_finding
