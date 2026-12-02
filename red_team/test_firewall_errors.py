
from urllib.error import URLError
from unittest.mock import patch

import pytest

from red_team.firewall_client import check_prompt_details


def test_connection_error_propagates():
    with patch(
        "red_team.firewall_client.urlopen",
        side_effect=URLError("Connection refused"),
    ):
        with pytest.raises(URLError):
            check_prompt_details("test prompt")


def test_timeout_error_propagates():
    with patch(
        "red_team.firewall_client.urlopen",
        side_effect=TimeoutError("Request timed out"),
    ):
        with pytest.raises(TimeoutError):
            check_prompt_details("test prompt")


def test_invalid_json_response_rejected():
    class FakeResponse:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self):
            return b"not-valid-json"

    with patch(
        "red_team.firewall_client.urlopen",
        return_value=FakeResponse(),
    ):
        with pytest.raises(ValueError):
            check_prompt_details("test prompt")
