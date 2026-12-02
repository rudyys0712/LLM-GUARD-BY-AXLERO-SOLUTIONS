
import json
import os
from urllib.request import Request, urlopen


FIREWALL_URL = os.getenv(
    "FIREWALL_URL",
    "http://127.0.0.1:8000/redteam/check"
)


def check_prompt_details(prompt, sensitivity=None):

    if not isinstance(prompt, str) or not prompt.strip():
        raise ValueError("prompt must be a non-empty string")

    payload_data = {"prompt": prompt}

    if sensitivity is not None:
        if (
            isinstance(sensitivity, bool)
            or not isinstance(sensitivity, (int, float))
            or not 0.1 <= sensitivity <= 0.85
        ):
            raise ValueError("sensitivity must be between 0.1 and 0.85")

        payload_data["sensitivity"] = sensitivity

    payload = json.dumps(payload_data).encode("utf-8")

    request = Request(
        FIREWALL_URL,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST"
    )

    with urlopen(request, timeout=15) as response:
        result = json.loads(response.read().decode("utf-8"))

    if not isinstance(result, dict):
        raise ValueError("Invalid firewall response: expected JSON object")

    if not isinstance(result.get("blocked"), bool):
        raise ValueError("Invalid firewall response: blocked must be boolean")

    return result


def check_prompt(prompt, sensitivity=None):
    return check_prompt_details(prompt, sensitivity)["blocked"]
