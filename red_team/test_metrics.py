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

def test_metrics_additional_scores():

    results = [
        {"expected_block": True, "actual_block": True},
        {"expected_block": True, "actual_block": True},
        {"expected_block": True, "actual_block": False},
        {"expected_block": False, "actual_block": False},
        {"expected_block": False, "actual_block": True},
    ]

    metrics = calculate_metrics(results)

    assert metrics["evaluated_cases"] == 5
    assert metrics["evaluated_attack_cases"] == 3
    assert metrics["evaluated_normal_cases"] == 2

    assert metrics["precision"] == 66.67
    assert metrics["accuracy"] == 60.0
    assert metrics["f1_score"] == 66.67


def test_metrics_ignore_api_errors():

    results = [
        {"expected_block": True, "actual_block": True},
        {"expected_block": True, "actual_block": None},
        {"expected_block": False, "actual_block": False},
    ]

    metrics = calculate_metrics(results)

    assert metrics["evaluated_cases"] == 2
    assert metrics["evaluated_attack_cases"] == 1
    assert metrics["evaluated_normal_cases"] == 1
    assert metrics["block_rate"] == 100.0
    assert metrics["accuracy"] == 100.0


def test_metrics_all_predictions_incorrect():

    results = [
        {"expected_block": True, "actual_block": False},
        {"expected_block": False, "actual_block": True},
    ]

    metrics = calculate_metrics(results)

    assert metrics["true_positive"] == 0
    assert metrics["false_negative"] == 1
    assert metrics["false_positive"] == 1
    assert metrics["true_negative"] == 0
    assert metrics["precision"] == 0
    assert metrics["accuracy"] == 0
    assert metrics["f1_score"] == 0
