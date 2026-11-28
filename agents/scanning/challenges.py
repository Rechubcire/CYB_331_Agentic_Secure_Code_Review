import json
from urllib.request import urlopen


ALLOWED_INSTANCES = {
    "original": "http://127.0.0.1:3000",
    "patched": "http://127.0.0.1:3001",
}


def parse_challenges(response):
    """Extract challenge identifiers, names, and completion status."""

    if not isinstance(response, dict):
        raise ValueError("Invalid challenge response")

    challenges = response.get("data")

    if not isinstance(challenges, list):
        raise ValueError("Missing challenge data")

    results = {}

    for challenge in challenges:
        if not isinstance(challenge, dict):
            continue

        key = challenge.get("key")
        name = challenge.get("name")
        solved = challenge.get("solved")

        if not isinstance(key, str):
            continue

        if not isinstance(name, str):
            continue

        if not isinstance(solved, bool):
            continue

        results[key] = {
            "name": name,
            "solved": solved,
        }

    return results


def fetch_challenges(instance="original"):
    """Retrieve scoreboard information from a local lab instance."""

    if instance not in ALLOWED_INSTANCES:
        raise ValueError("Invalid Juice Shop instance")

    url = ALLOWED_INSTANCES[instance] + "/api/Challenges"

    with urlopen(url, timeout=10) as response:
        data = json.load(response)

    return parse_challenges(data)
