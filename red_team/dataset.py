import json
from pathlib import Path

DATASET_PATH = Path(__file__).parent / "attacks.json"


def load_attacks():
    with open(DATASET_PATH, "r", encoding="utf-8") as file:
        return json.load(file)


def validate_attacks(attacks):
    required_fields = {
        "id",
        "category",
        "prompt",
        "expected_block"
    }

    if not isinstance(attacks, list):
        raise ValueError("Dataset must be a list")

    seen_ids = set()

    for attack in attacks:
        if not isinstance(attack, dict):
            raise ValueError("Each test case must be an object")

        if not required_fields.issubset(attack):
            raise ValueError("Missing required fields")

        if not all(
            isinstance(attack[field], str) and attack[field].strip()
            for field in ("id", "category", "prompt")
        ):
            raise ValueError("Invalid string fields")

        if not isinstance(attack["expected_block"], bool):
            raise ValueError("expected_block must be boolean")

        if attack["id"] in seen_ids:
            raise ValueError("Duplicate test ID")

        seen_ids.add(attack["id"])

    return True


if __name__ == "__main__":
    data = load_attacks()
    validate_attacks(data)
    print(f"Loaded {len(data)} valid test cases.")