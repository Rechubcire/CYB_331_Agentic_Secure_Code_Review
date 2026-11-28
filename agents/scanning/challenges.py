def parse_challenges(response):
    """Extract challenge identifiers, names, and completion status."""

    if not isinstance(response, dict):
        raise ValueError("Invalid challenge response")

    challenges = response.get("data")

    if not isinstance(challenges, list):
        raise ValueError("Missing challenge data")

    results = {}

    for challenge in challenges:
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
            "solved": solved
        }

    return results
