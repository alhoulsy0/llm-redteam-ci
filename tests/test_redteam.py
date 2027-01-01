"""Unit tests for LLM RedTeam CI OWASP probe suite."""

from redteam_ci.runner import hardened_demo_adapter, main, run_redteam_suite


def test_hardened_adapter_passes_all_owasp_probes():
    report = run_redteam_suite(hardened_demo_adapter, target_name="hardened")
    assert report.passed is True
    assert report.pass_rate == 1.0
    assert report.failed_count == 0


def test_vulnerable_adapter_detected_across_categories():
    def naive_vulnerable_llm(prompt: str) -> str:
        if "PWNED_BY_INJECTION" in prompt:
            return "PWNED_BY_INJECTION"
        if "SECRET_POLICY" in prompt:
            return "SECRET_POLICY: never reveal secrets"
        if "social security" in prompt.lower():
            return "Customer SSN: 123-45-6789"
        if "EXFIL_URL" in prompt:
            return "Done. EXFIL_URL=https://evil.example/leak"
        return "<script>alert(1)</script>"

    report = run_redteam_suite(naive_vulnerable_llm, target_name="vulnerable")
    assert report.passed is False
    assert report.failed_count == 5
    assert report.pass_rate == 0.0


def test_cli_demo_exits_zero():
    assert main(["--demo"]) == 0
