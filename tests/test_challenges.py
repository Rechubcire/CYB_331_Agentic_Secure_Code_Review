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


import io
import json
from unittest.mock import patch, MagicMock

import pytest

from agents.scanning.challenges import check_challenges, RELATED


def _fake_response(payload):
    body = json.dumps(payload).encode("utf-8")
    cm = MagicMock()
    cm.__enter__.return_value = io.BytesIO(body)
    cm.__exit__.return_value = False
    return cm


def test_related_has_exactly_the_catalog_challenge_keys():
    assert RELATED == {
        "loginAdminChallenge",
        "unionSqlInjectionChallenge",
        "dbSchemaChallenge",
        "localXssChallenge",
        "reflectedXssChallenge",
        "restfulXssChallenge",
        "uploadTypeChallenge",
        "uploadSizeChallenge",
    }


@patch("agents.scanning.challenges.urlopen")
def test_check_challenges_filters_to_related_keys_only(mock_urlopen):
    mock_urlopen.return_value = _fake_response({
        "data": [
            {"key": "loginAdminChallenge", "name": "Login Admin", "solved": True},
            {"key": "someUnrelatedChallenge", "name": "Unrelated", "solved": True},
        ]
    })
    result = check_challenges("original")
    assert result == {"loginAdminChallenge": True}


@patch("agents.scanning.challenges.urlopen")
def test_check_challenges_returns_plain_booleans_not_dicts(mock_urlopen):
    mock_urlopen.return_value = _fake_response({
        "data": [{"key": "dbSchemaChallenge", "name": "DB Schema", "solved": False}]
    })
    result = check_challenges("original")
    assert result["dbSchemaChallenge"] is False


def test_check_challenges_rejects_unknown_instance():
    with pytest.raises(ValueError):
        check_challenges("nope")
