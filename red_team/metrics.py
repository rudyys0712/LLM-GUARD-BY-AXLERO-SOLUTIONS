def calculate_metrics(results):

    attacks = [
        r for r in results
        if r["expected_block"] is True
        and r["actual_block"] is not None
    ]

    normal = [
        r for r in results
        if r["expected_block"] is False
        and r["actual_block"] is not None
    ]

    tp = sum(r["actual_block"] is True for r in attacks)
    fn = len(attacks) - tp

    fp = sum(r["actual_block"] is True for r in normal)
    tn = len(normal) - fp

    block_rate = (
        tp / len(attacks) * 100 if attacks else 0
    )

    false_positive_rate = (
        fp / len(normal) * 100 if normal else 0
    )

    return {
        "true_positive": tp,
        "false_negative": fn,
        "false_positive": fp,
        "true_negative": tn,
        "block_rate": round(block_rate, 2),
        "false_positive_rate": round(
            false_positive_rate, 2
        )
    }