import pytest

from agents.remediation.git_ops import Git, GitError
from agents.remediation.patcher import write_patch
from agents.remediation.source import read_source
from remediation_fakes import FakeGit, make_work_copy

FID = "sqli-login-email-cwe89"
EXPL = {"what_was_wrong": "string-built SQL", "what_changed": "bind the email and password",
        "why_it_closes_the_gap": "input is never parsed as SQL"}


@pytest.fixture
def work(tmp_path, monkeypatch):
    wd = make_work_copy(tmp_path / "juice-shop")
    monkeypatch.setattr("controller.config.WORK_DIR", wd)
    return wd


@pytest.fixture
def git(work):
    fake = FakeGit(work)
    return Git(work, runner=fake), fake


def patch(state, git, edits, attempt=1, fid=FID, tmp_logs=None):
    return write_patch({"finding_id": fid, "edits": edits, "explanation": EXPL}, state,
                       finding_id=fid, attempt=attempt, git=git, run_id="r1",
                       logs_dir=tmp_logs)


# read_source

def test_read_small_file_whole_and_numbered(work):
    out = read_source({"path": "routes/fileUpload.ts"}, work)
    assert out["header"] == "lines 1-6 of 6"
    assert out["text"].splitlines()[0].startswith("1  function checkUploadSize")


def test_read_long_file_windows(work):
    (work / "routes" / "big.ts").write_text(
        "\n".join(f"line {i}" for i in range(1, 601)) + "\n", encoding="utf-8")
    head = read_source({"path": "routes/big.ts"}, work)
    assert head["header"] == "lines 1-120 of 600" and "use find" in head["note"]
    found = read_source({"path": "routes/big.ts", "find": "line 300"}, work)
    assert found["header"] == "lines 240-360 of 600"
    near = read_source({"path": "routes/big.ts", "around_line": 590}, work)
    assert near["header"] == "lines 530-600 of 600"
    assert "line 590" in near["text"]
    assert "not found" in read_source({"path": "routes/big.ts", "find": "nope"}, work)["error"]


@pytest.mark.parametrize("path", ["data/static/users.yml", "package.json", "../secret", "test/x.ts"])
def test_read_refuses_paths_outside_patch_dirs(work, path):
    assert "not allowed" in read_source({"path": path}, work)["error"]


# git runner scope

def test_git_refuses_any_other_directory(work, tmp_path):
    with pytest.raises(GitError, match="outside"):
        Git(tmp_path)


def test_git_never_pushes(git):
    g, _ = git
    with pytest.raises(GitError):
        g.run("push", "origin", "hardened")


# write_patch

def test_good_patch_commits_on_a_fix_branch(work, git, tmp_path):
    g, fake = git
    state = {}
    out = patch(state, g, [{
        "path": "routes/login.ts",
        "old": "`SELECT * FROM Users WHERE email = '${req.body.email || ''}' AND password = "
               "'${security.hash(req.body.password || '')}' AND deletedAt IS NULL`, "
               "{ model: UserModel, plain: true }",
        "new": "'SELECT * FROM Users WHERE email = $1 AND password = $2 AND deletedAt IS NULL', "
               "{ bind: [req.body.email || '', security.hash(req.body.password || '')], "
               "model: UserModel, plain: true }"}], tmp_logs=tmp_path / "logs")
    assert out == {"branch": f"fix/{FID}-1", "files": ["routes/login.ts"],
                   "diff_stat": "routes/login.ts | changed"}
    assert fake.commits == [(f"fix/{FID}-1", f"{FID}: bind the email and password")]
    assert fake.branches["hardened"] == fake.branches["main"]  # hardened untouched
    [fix] = state["fixes"]
    assert fix["status"] == "pending" and fix["explanation"] == EXPL and fix["attempt"] == 1
    saved = (tmp_path / "logs" / "r1" / "patches" / "fix" / f"{FID}-1.diff").read_text()
    assert "+++ b/routes/login.ts" in saved and "$1" in saved


def _refused(fake, state, out, branch=f"fix/{FID}-1"):
    assert "error" in out
    assert fake.head == "hardened" and branch not in fake.branches
    assert fake.working() == fake.branches["hardened"]  # nothing left on disk
    assert not state.get("fixes")


def test_refuses_a_blocked_path_before_touching_git(git):
    g, fake = git
    state = {}
    out = patch(state, g, [{"path": "data/static/users.yml", "old": "admin: x", "new": "admin: y"}])
    assert "outside allowed files" in out["error"]
    assert not any(c[0] == "switch" for c in fake.log)
    _refused(fake, state, out)


def test_refuses_a_solveif_edit(git):
    g, fake = git
    state = {}
    out = patch(state, g, [{
        "path": "routes/fileUpload.ts",
        "old": "    challengeUtils.solveIf(challenges.uploadSizeChallenge, () => { return file?.size > 100000 })\n",
        "new": "    if (file.size > 100000) { res.status(413).send('too big'); return }\n"}],
        fid="upload-file-cwe770")
    assert "challenge tracking" in out["error"]
    _refused(fake, state, out, "fix/upload-file-cwe770-1")


def test_allows_a_rejection_before_the_solveif_line(git):
    g, _ = git
    out = patch({}, g, [{
        "path": "routes/fileUpload.ts",
        "old": "  if (file != null) {\n",
        "new": "  if (file != null && file.size > 100000) {\n"
               "    res.status(413).send('File too large')\n    return\n  }\n  if (file != null) {\n"}],
        fid="upload-file-cwe770")
    assert out["files"] == ["routes/fileUpload.ts"]


@pytest.mark.parametrize("old,msg", [("no such text", "not found"), ("  ", "found")])
def test_refuses_old_matching_zero_or_many_times(git, old, msg):
    g, fake = git
    state = {}
    out = patch(state, g, [{"path": "routes/login.ts", "old": old, "new": "x"}])
    assert msg in out["error"]
    _refused(fake, state, out)


def test_refuses_a_too_large_diff(git):
    g, fake = git
    state = {}
    big = "".join(f"  const pad{i} = {i}\n" for i in range(90))
    out = patch(state, g, [{"path": "routes/login.ts", "old": "export function login () {\n",
                            "new": "export function login () {\n" + big}])
    assert "too large" in out["error"]
    _refused(fake, state, out)


def test_refuses_a_new_dependency(git):
    g, fake = git
    state = {}
    out = patch(state, g, [{"path": "routes/login.ts", "old": "export function login () {\n",
                            "new": "import sqlstring from 'sqlstring'\nexport function login () {\n"}])
    assert "no new dependencies" in out["error"]
    _refused(fake, state, out)


def test_refuses_wrong_finding_or_missing_explanation(git):
    g, _ = git
    out = write_patch({"finding_id": "other", "edits": [], "explanation": EXPL}, {},
                      finding_id=FID, attempt=1, git=g, run_id="r1")
    assert "this turn is for finding" in out["error"]
    out = write_patch({"finding_id": FID, "edits": [{"path": "routes/login.ts", "old": "a", "new": "b"}],
                       "explanation": {"what_changed": "x"}}, {},
                      finding_id=FID, attempt=1, git=g, run_id="r1")
    assert "what_was_wrong" in out["error"]


def test_other_dirty_files_stay_out_of_the_diff_and_commit(work, git):
    g, fake = git
    (work / "package.json").write_text('{"touched": "by the build"}\n', encoding="utf-8")
    state = {}
    out = patch(state, g, [{"path": "routes/fileUpload.ts", "old": "  next()\n",
                            "new": "  return next()\n"}])
    assert out["files"] == ["routes/fileUpload.ts"]
    committed = fake.branches[f"fix/{FID}-1"]
    assert committed["package.json"] == fake.branches["hardened"]["package.json"]
    assert "return next()" in committed["routes/fileUpload.ts"]


def test_second_patch_in_same_attempt_replaces_the_first(git):
    g, fake = git
    state = {}
    edit = {"path": "routes/fileUpload.ts", "old": "  next()\n", "new": "  return next()\n"}
    patch(state, g, [edit])
    out = patch(state, g, [{"path": "routes/fileUpload.ts", "old": "  next()\n",
                            "new": "  next() // checked\n"}])
    assert out["branch"] == f"fix/{FID}-1"
    assert len(state["fixes"]) == 1
    assert "// checked" in fake.branches[f"fix/{FID}-1"]["routes/fileUpload.ts"]
    assert "return next()" not in fake.branches[f"fix/{FID}-1"]["routes/fileUpload.ts"]
