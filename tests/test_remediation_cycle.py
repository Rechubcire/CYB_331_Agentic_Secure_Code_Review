"""remediate() and run_remediation_turn() with FakeGit, a scripted client, fake verify
and fake rebuild. No Juice Shop, no API key."""
import pytest

from agents.remediation.agent import RemediationContext, remediate, run_remediation_turn
from agents.remediation.git_ops import Git
from remediation_fakes import FakeClient, FakeGit, FakeInstances, make_work_copy, reply, text, tool

FID = "upload-file-cwe770"
FINDING = {"finding_id": FID, "target_id": "upload", "vuln_class": "upload", "cwe": 770,
           "param": "file", "severity": "low", "confirmed": True, "tools": ["upload-size"],
           "evidence": ["150 kB PDF accepted"], "challenge_keys": ["uploadSizeChallenge"]}
EXPL = {"what_was_wrong": "no size check", "what_changed": "reject files over 100 kB with 413",
        "why_it_closes_the_gap": "oversized files never reach the handler"}
EDIT_1 = {"path": "routes/fileUpload.ts", "old": "  if (file != null) {\n",
          "new": "  if (file != null && file.size > 200000) { res.status(413).end(); return }\n"
                 "  if (file != null) {\n"}
EDIT_2 = {"path": "routes/fileUpload.ts", "old": "  if (file != null) {\n",
          "new": "  if (file != null && file.size > 100000) { res.status(413).end(); return }\n"
                 "  if (file != null) {\n"}


def attempt_script(edit, verify=True):
    """read -> patch -> rebuild -> (verify) -> done, one tool per reply."""
    steps = [
        reply(text("Look at the size check first."), tool("read_source", {"path": "routes/fileUpload.ts"})),
        reply(text("Reject large files before the challenge line."),
              tool("write_patch", {"finding_id": FID, "edits": [edit], "explanation": EXPL})),
        reply(text("Server file, so a server build."), tool("rebuild_patched", {"kind": "server"})),
    ]
    if verify:
        steps.append(reply(text("Ask the controller to verify."),
                           tool("request_verify", {"finding_id": FID})))
    steps.append(reply(text("Patched checkUploadSize.")))
    return steps


PASS = {"passed": True, "scanner_clean": True, "challenge_unsolved": True, "smoke_ok": True,
        "advisory": None, "details": {}}
FAIL = {"passed": False, "scanner_clean": False, "challenge_unsolved": False, "smoke_ok": True,
        "advisory": None, "details": {"scanner": "150 kB PDF still accepted (HTTP 204)"}}


@pytest.fixture
def env(tmp_path, monkeypatch):
    wd = make_work_copy(tmp_path / "juice-shop")
    monkeypatch.setattr("controller.config.WORK_DIR", wd)
    fake = FakeGit(wd)
    git = Git(wd, runner=fake)
    verdicts, builds = [], []

    def verify(finding):
        return verdicts.pop(0)

    def rebuild(kind, files, **kw):
        builds.append((kind, list(files), fake.head))
        return {"ok": True, "kind": kind, "seconds": 1.0}

    ctx = RemediationContext(run_id="r1", git=git, instances=FakeInstances(), verify=verify,
                             work_dir=wd, logs_dir=tmp_path / "logs", rebuild=rebuild)
    return ctx, fake, verdicts, builds


def test_fail_then_pass_merges_once_on_attempt_2(env):
    ctx, fake, verdicts, builds = env
    verdicts += [FAIL, PASS]
    client = FakeClient(attempt_script(EDIT_1) + attempt_script(EDIT_2))
    state = {}
    out = remediate(FINDING, state, ctx=ctx, client=client, model="fake")

    assert out["status"] == "resolved"
    assert fake.merges == [(f"fix/{FID}-2", f"Verified: {FID}")]
    assert fake.head == "hardened"
    assert "100000" in fake.branches["hardened"]["routes/fileUpload.ts"]
    assert "200000" not in fake.branches["hardened"]["routes/fileUpload.ts"]
    f1, f2 = state["fixes"]
    assert (f1["attempt"], f1["status"]) == (1, "failed") and f1["verify"] == FAIL
    assert (f2["attempt"], f2["status"]) == (2, "resolved") and f2["merged_into_hardened"]
    assert f2["resolved_at"] and f2["started_at"] and f2["explanation"] == EXPL
    # attempt 2's task carries attempt 1's failure
    attempt2_task = client.requests[5]["messages"][0]["content"]
    assert "attempt 2 of 2" in attempt2_task and "still accepted" in attempt2_task
    # after the failed attempt the hardened build was restored before attempt 2
    assert ("server", ["routes/fileUpload.ts"], "hardened") in builds


def test_fail_twice_is_unresolved_nothing_merged_back_on_hardened(env):
    ctx, fake, verdicts, _ = env
    verdicts += [FAIL, FAIL]
    client = FakeClient(attempt_script(EDIT_1) + attempt_script(EDIT_2))
    state = {}
    out = remediate(FINDING, state, ctx=ctx, client=client, model="fake")

    assert out["status"] == "unresolved" and out["last_failure"]["verify"]["passed"] is False
    assert fake.merges == []
    assert fake.head == "hardened"
    assert fake.branches["hardened"] == fake.branches["main"]
    assert fake.working() == fake.branches["hardened"]
    assert [f["status"] for f in state["fixes"]] == ["failed", "failed"]
    assert ctx.built_commit == fake.shas["hardened"]


def test_cycle_runs_verify_when_the_agent_forgets(env):
    ctx, fake, verdicts, _ = env
    verdicts += [PASS]
    client = FakeClient(attempt_script(EDIT_2, verify=False))
    out = remediate(FINDING, {}, ctx=ctx, client=client, model="fake")
    assert out["status"] == "resolved" and verdicts == []
    assert len(fake.merges) == 1


def test_no_patch_written_records_a_failed_attempt(env):
    ctx, fake, verdicts, _ = env
    verdicts += [PASS]
    client = FakeClient([reply(text("I am not sure how to fix this."))] + attempt_script(EDIT_2))
    state = {}
    out = remediate(FINDING, state, ctx=ctx, client=client, model="fake")
    assert out["status"] == "resolved"
    first = state["fixes"][0]
    assert first["status"] == "failed" and first["branch"] is None
    assert first["note"].startswith("no patch was written")


def test_no_more_attempts_when_both_are_used(env):
    ctx, _, _, _ = env
    state = {"fixes": [{"finding_id": FID, "attempt": 1}, {"finding_id": FID, "attempt": 2}]}
    client = FakeClient([])
    assert remediate(FINDING, state, ctx=ctx, client=client, model="fake")["status"] == "unresolved"
    assert client.requests == []


def test_every_tool_use_gets_exactly_one_result_and_one_runs_per_reply(env):
    ctx, fake, _, _ = env
    client = FakeClient([
        reply(text("Two at once."),
              tool("read_source", {"path": "routes/fileUpload.ts"}, id="a"),
              tool("read_source", {"path": "routes/login.ts"}, id="b")),
        reply(text("done")),
    ])
    turn = run_remediation_turn(FINDING, {}, 1, None, client, ctx=ctx, model="fake")
    results = client.requests[1]["messages"][-1]["content"]
    assert [r["tool_use_id"] for r in results] == ["a", "b"]
    assert results[1]["is_error"] and "one tool per reply" in results[1]["content"]
    assert len(turn["calls"]) == 1 and turn["fix"] is None
    assert turn["usage"][0]["input_tokens"] == 100


def test_tool_budget_and_llm_budget(env):
    ctx, _, _, _ = env
    reads = [reply(text("again"), tool("read_source", {"path": "routes/fileUpload.ts"}))
             for _ in range(20)]
    client = FakeClient(reads)
    turn = run_remediation_turn(FINDING, {}, 1, None, client, ctx=ctx, model="fake")
    assert len(turn["calls"]) == 8
    assert turn["llm_calls"] == 13 and "llm call budget" in turn["final_text"]
    assert "tool budget used up" in client.requests[9]["messages"][-1]["content"][0]["content"]


def test_request_body_shape(env):
    ctx, _, _, _ = env
    client = FakeClient([reply(text("done"))])
    run_remediation_turn(FINDING, {}, 1, None, client, ctx=ctx, model="fake")
    req = client.requests[0]
    assert req["max_tokens"] == 8000 and req["model"] == "fake"
    assert {t["name"] for t in req["tools"]} == {"read_source", "write_patch", "rebuild_patched",
                                                  "request_verify", "get_state_summary"}
    assert "authorized university course project" in req["system"][0]["text"]
