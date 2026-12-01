from red_team.dataset import load_attacks
from red_team.simulator import run_simulation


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