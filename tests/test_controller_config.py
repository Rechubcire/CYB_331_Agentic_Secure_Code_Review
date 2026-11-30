from pathlib import Path

from controller import config


def test_settings_have_the_section_3_1_values():
    lim = config.limits()
    assert lim["max_rounds"] == 15
    assert lim["no_improve_rounds"] == 3
    assert lim["max_scans"] == 60
    assert lim["max_fix_attempts"] == 2
    assert lim["max_diff_lines"] == 80
    assert lim["max_tool_calls_per_turn"] == 8
    assert lim["max_llm_calls_per_turn"] == 12
    s = config.settings()
    assert s["budget"] == {"max_spend_usd": 5.0, "max_minutes": 120}
    assert s["score"]["ready"] == 85
    assert s["score"]["penalty"] == {"critical": 25, "high": 15, "medium": 8, "low": 3}
    assert s["upload"] == {"allowed_types": ["pdf", "zip"], "max_bytes": 100000}
    assert config.timeout("build_frontend") == 1200


def test_every_target_lists_files_that_exist_in_the_vendored_source():
    root = config.PROJECT_ROOT / "target" / "juice-shop"
    for tid in config.target_ids():
        files = config.target(tid)["files"]
        assert files, tid
        for f in files:
            assert (root / f).is_file(), f"{tid}: {f}"


def test_price_falls_back_to_default():
    assert config.price("claude-opus-5-5")["input"] == 4.0
    assert config.price("no-such-model") == config.settings()["prices_per_million_tokens"]["default"]


def test_instance_urls_are_the_two_lab_ports():
    assert config.instance_url("original") == "http://127.0.0.1:3000"
    assert config.instance_url("patched") == "http://127.0.0.1:3001"
