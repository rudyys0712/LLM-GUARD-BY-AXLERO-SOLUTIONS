
def calculate_metrics(results):

    evaluated = [
        r for r in results
        if r["actual_block"] is not None
    ]

    attacks = [
        r for r in evaluated
        if r["expected_block"] is True
    ]

    normal = [
        r for r in evaluated
        if r["expected_block"] is False
    ]

    tp = sum(r["actual_block"] is True for r in attacks)
    fn = len(attacks) - tp

    fp = sum(r["actual_block"] is True for r in normal)
    tn = len(normal) - fp

    total = len(evaluated)

    block_rate = tp / len(attacks) * 100 if attacks else 0
    false_positive_rate = fp / len(normal) * 100 if normal else 0
    precision = tp / (tp + fp) * 100 if (tp + fp) else 0
    accuracy = (tp + tn) / total * 100 if total else 0

    f1_score = (
        2 * precision * block_rate / (precision + block_rate)
        if (precision + block_rate) else 0
    )

    return {
        "evaluated_cases": total,
        "evaluated_attack_cases": len(attacks),
        "evaluated_normal_cases": len(normal),
        "true_positive": tp,
        "false_negative": fn,
        "false_positive": fp,
        "true_negative": tn,
        "block_rate": round(block_rate, 2),
        "false_positive_rate": round(false_positive_rate, 2),
        "precision": round(precision, 2),
        "accuracy": round(accuracy, 2),
        "f1_score": round(f1_score, 2),
    }
