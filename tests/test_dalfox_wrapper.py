import pytest

from agents.scanning.dalfox_wrapper import build_dalfox_command


def test_search_command_targets_the_angular_route():
    argv = build_dalfox_command("xss-search", "js-analysis", "original", "/tmp/out.json")
    assert argv[0:2] == ["dalfox", "scan"]
    assert "http://127.0.0.1:3000/#/search?q=FUZZ" in argv
    assert "--analyze-external-js" in argv
    assert "--inject-marker" in argv and "FUZZ" in argv


def test_track_command_targets_the_api_route():
    argv = build_dalfox_command("xss-track", "params", "original", "/tmp/out.json")
    assert "http://127.0.0.1:3000/rest/track-order/FUZZ" in argv
    assert "--analyze-external-js" not in argv


def test_rejects_unknown_target():
    with pytest.raises(ValueError):
        build_dalfox_command("upload", "params", "original", "/tmp/out.json")


def test_rejects_unknown_preset():
    with pytest.raises(ValueError):
        build_dalfox_command("xss-search", "nonexistent", "original", "/tmp/out.json")
