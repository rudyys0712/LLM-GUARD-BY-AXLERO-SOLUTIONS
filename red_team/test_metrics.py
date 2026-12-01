from red_team.metrics import calculate_metrics


def test_metrics_calculation():

    results = [
        {
            "expected_block": True,
            "actual_block": True
        },
        {
            "expected_block": True,
            "actual_block": True
        },
        {
            "expected_block": True,
            "actual_block": False
        },
        {
            "expected_block": False,
            "actual_block": False
        },
        {
            "expected_block": False,
            "actual_block": True
        }
    ]

    metrics = calculate_metrics(results)

    assert metrics["true_positive"] == 2
    assert metrics["false_negative"] == 1
    assert metrics["false_positive"] == 1
    assert metrics["true_negative"] == 1

    assert metrics["block_rate"] == 66.67
    assert metrics["false_positive_rate"] == 50.0


def test_empty_results():

    metrics = calculate_metrics([])

    assert metrics["block_rate"] == 0
    assert metrics["false_positive_rate"] == 0