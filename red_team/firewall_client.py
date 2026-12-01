import json
import os
from urllib.request import Request, urlopen


FIREWALL_URL = os.getenv(
    "FIREWALL_URL",
    "http://127.0.0.1:8000/redteam/check"
)


def check_prompt(prompt):

    payload = json.dumps({
        "prompt": prompt
    }).encode("utf-8")

    request = Request(
        FIREWALL_URL,
        data=payload,
        headers={
            "Content-Type": "application/json"
        },
        method="POST"
    )

    with urlopen(request, timeout=15) as response:

        result = json.loads(
            response.read().decode("utf-8")
        )

    if not isinstance(result.get("blocked"), bool):
        raise ValueError(
            "Invalid firewall response: blocked must be boolean"
        )

    return result["blocked"]