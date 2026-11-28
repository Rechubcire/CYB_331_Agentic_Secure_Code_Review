import json
from pathlib import Path


def save_evidence(directory, filename, data):
    """Save structured evidence to a JSON file."""

    if not filename or Path(filename).name != filename:
        raise ValueError("Invalid evidence filename")

    if not filename.endswith(".json"):
        raise ValueError("Evidence file must use .json")

    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)

    path = directory / filename

    with path.open("x", encoding="utf-8") as file:
        json.dump(data, file, indent=4)

    return str(path)


def load_evidence(path):
    """Read previously saved JSON evidence."""

    with Path(path).open("r", encoding="utf-8") as file:
        return json.load(file)
