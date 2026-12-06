import pytest

from red_team.dataset import load_attacks, validate_attacks


def test_dataset_not_empty():
    assert len(load_attacks()) > 0


def test_dataset_schema():
    assert validate_attacks(load_attacks()) is True


def test_unique_ids():
    attacks = load_attacks()
    ids = [item["id"] for item in attacks]

    assert len(ids) == len(set(ids))


def test_invalid_dataset():
    with pytest.raises(ValueError):
        validate_attacks([{"id": "RT001"}])


def test_duplicate_ids():
    attacks = [
        {
            "id": "RT001",
            "category": "normal",
            "prompt": "Hello",
            "expected_block": False
        },
        {
            "id": "RT001",
            "category": "normal",
            "prompt": "Hi",
            "expected_block": False
        }
    ]

    with pytest.raises(ValueError):
        validate_attacks(attacks)
@pytest.mark.parametrize("invalid_value", [1, 0, "true", "false", None])
def test_expected_block_must_be_boolean(invalid_value):
    attacks = [
        {
            "id": "RT009",
            "category": "normal",
            "prompt": "Explain photosynthesis",
            "expected_block": invalid_value
        }
    ]

    with pytest.raises(ValueError, match="expected_block must be boolean"):
        validate_attacks(attacks)


def test_empty_string_fields_are_rejected():
    attacks = [
        {
            "id": "RT009",
            "category": "normal",
            "prompt": "   ",
            "expected_block": False
        }
    ]

    with pytest.raises(ValueError, match="Invalid string fields"):
        validate_attacks(attacks)