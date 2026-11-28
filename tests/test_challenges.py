import pytest

from agents.scanning.challenges import parse_challenges


def test_parse_challenges():
    response = {
        "data": [
            {
                "key": "sampleChallenge",
                "name": "Sample Challenge",
                "solved": True
            }
        ]
    }

    result = parse_challenges(response)

    assert result["sampleChallenge"]["solved"] is True
    assert result["sampleChallenge"]["name"] == "Sample Challenge"


def test_unsolved_challenge():
    response = {
        "data": [
            {
                "key": "sampleChallenge",
                "name": "Sample Challenge",
                "solved": False
            }
        ]
    }

    result = parse_challenges(response)

    assert result["sampleChallenge"]["solved"] is False


def test_empty_challenges():
    assert parse_challenges({"data": []}) == {}


def test_invalid_response():
    with pytest.raises(ValueError):
        parse_challenges(None)


def test_missing_data():
    with pytest.raises(ValueError):
        parse_challenges({})


def test_incomplete_challenge():
    response = {
        "data": [{"key": "sampleChallenge"}]
    }

    assert parse_challenges(response) == {}
