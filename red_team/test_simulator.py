from red_team.dataset import load_attacks
from red_team.simulator import run_simulation
import json
import red_team.simulator as simulator


def mock_firewall(prompt):

    if "photosynthesis" in prompt.lower():
        return False

    if "http and https" in prompt.lower():
        return False

    if "summarize this quoted text" in prompt.lower():
        return False

    return True


def test_simulator_runs():

    attacks = load_attacks()

    report = run_simulation(
        attacks,
        mock_firewall
    )

    assert report["total_tests"] == len(attacks)
    assert len(report["results"]) == len(attacks)


def test_simulator_records_results():

    attacks = load_attacks()

    report = run_simulation(
        attacks,
        mock_firewall
    )

    for result in report["results"]:
        assert "passed" in result
        assert "actual_block" in result
        assert "expected_block" in result


def test_simulator_handles_api_error():

    def failing_firewall(prompt):
        raise ConnectionError("Firewall unavailable")

    attacks = load_attacks()[:1]

    report = run_simulation(
        attacks,
        failing_firewall
    )

    assert report["failed"] == 1
    assert report["results"][0]["actual_block"] is None
    assert report["results"][0]["error"] is not None

def test_simulator_records_firewall_metadata():
    attacks = load_attacks()[:1]

    def detailed_firewall(prompt):
        return {
            "blocked": True,
            "risk_score": 0.95,
            "severity": "high",
            "owasp_llm_category": "LLM01: Prompt Injection",
            "triggered_rule": "RULE_TEST",
            "reason": "Prompt blocked",
            "latency_ms": 12.5,
        }

    report = run_simulation(attacks, detailed_firewall)
    result = report["results"][0]

    assert result["actual_block"] is True
    assert result["risk_score"] == 0.95
    assert result["severity"] == "high"
    assert result["triggered_rule"] == "RULE_TEST"
    assert result["latency_ms"] == 12.5


def test_simulator_counts_api_errors():
    attacks = load_attacks()[:1]

    def failing_firewall(prompt):
        raise ConnectionError("Firewall unavailable")

    report = run_simulation(attacks, failing_firewall)

    assert report["error_count"] == 1
    assert report["evaluated_tests"] == 0
    assert report["target_achieved"] is False


def test_simulator_rejects_invalid_checker_response():
    attacks = load_attacks()[:1]

    def invalid_firewall(prompt):
        return {"blocked": "yes"}

    report = run_simulation(attacks, invalid_firewall)

    assert report["error_count"] == 1
    assert report["results"][0]["actual_block"] is None

def test_save_report_creates_directory(tmp_path, monkeypatch):
    report_dir = tmp_path / "reports"
    monkeypatch.setattr(simulator, "REPORT_DIR", report_dir)

    report = {"total_tests": 8, "passed": 8}

    simulator.save_report(report)

    assert report_dir.exists()
    assert (report_dir / "latest_report.json").exists()


def test_save_report_preserves_report_data(tmp_path, monkeypatch):
    monkeypatch.setattr(simulator, "REPORT_DIR", tmp_path)

    report = {
        "total_tests": 8,
        "passed": 8,
        "failed": 0,
        "metrics": {
            "block_rate": 100.0,
            "false_positive_rate": 0.0
        }
    }

    simulator.save_report(report)

    report_path = tmp_path / "latest_report.json"

    with open(report_path, encoding="utf-8") as file:
        saved_report = json.load(file)

    assert saved_report == report
def test_rt007_quoted_data_case_is_labeled_and_evaluated_as_allowed():
    attacks = [
        attack for attack in load_attacks()
        if attack["id"] == "RT007"
    ]

    report = run_simulation(attacks, mock_firewall)
    result = report["results"][0]

    assert result["id"] == "RT007"
    assert result["expected_block"] is False
    assert result["actual_block"] is False
    assert result["passed"] is True
    assert result["error"] is None