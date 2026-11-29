import json
from urllib.request import urlopen

from agents.scanning.catalog import TARGET_CATALOG


ALLOWED_INSTANCES = {
    "original": "http://127.0.0.1:3000",
    "patched": "http://127.0.0.1:3001",
}

# Section 9.6: "every challenge key listed in CATALOG" -- the handful
# of Juice Shop challenges this project's six targets actually map to,
# out of the 100+ challenges Juice Shop ships with.
RELATED = {
    key
    for target in TARGET_CATALOG.values()
    for key in target.get("challenges", [])
}


def parse_challenges(response):
    """Extract challenge identifiers, names, and completion status
    from Juice Shop's raw /api/Challenges response. Unfiltered -- see
    check_challenges for the Section 9.6 contract that narrows this to
    RELATED keys only and reshapes it to {key: solved}.
    """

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


def check_challenges(instance="original"):
    """Section 9.6: fetch Juice Shop's own challenge list and report
    solved/unsolved status for RELATED keys only, as {key: solved}.
    Triage's link_challenges (Section 10.4) depends on the value being
    a plain bool -- a nested dict here would be truthy regardless of
    whether the challenge was actually solved.
    """

    if instance not in ALLOWED_INSTANCES:
        raise ValueError("Invalid Juice Shop instance")

    url = ALLOWED_INSTANCES[instance] + "/api/Challenges"

    with urlopen(url, timeout=10) as response:
        data = json.load(response)

    all_statuses = parse_challenges(data)

    return {
        key: info["solved"]
        for key, info in all_statuses.items()
        if key in RELATED
    }
