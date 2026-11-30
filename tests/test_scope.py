"""Section 4 test table for controller/scope.py (written before the module)."""
import os

import pytest

from controller import scope


# allowed_url

@pytest.mark.parametrize("url", [
    "http://127.0.0.1:3000/rest/products/search?q=a",
    "http://localhost:3001/",
    "http://127.0.0.1:3001/#/track-result?id=FUZZ",
])
def test_allowed_url_true(url):
    assert scope.allowed_url(url) is True


@pytest.mark.parametrize("url", [
    "http://127.0.0.1:8080/",
    "https://127.0.0.1:3000/",
    "http://10.0.2.15:3001/",
    "http://127.0.0.1/",                 # no port
    "http://127.0.0.1:3000@evil.test/",  # userinfo trick: host is evil.test
    "ftp://127.0.0.1:3000/",
    "not a url",
    "",
])
def test_allowed_url_false(url):
    assert scope.allowed_url(url) is False


# resolve_target

def test_resolve_target_unknown_target():
    with pytest.raises(scope.ScopeError, match="unknown target"):
        scope.resolve_target("sqli-anything", "original", "sqlmap")


def test_resolve_target_tool_not_used_on_target():
    with pytest.raises(scope.ScopeError, match="sqlmap is not used on upload"):
        scope.resolve_target("upload", "original", "sqlmap")


def test_resolve_target_unknown_instance():
    with pytest.raises(scope.ScopeError, match="instance"):
        scope.resolve_target("sqli-login", "production", "sqlmap")


def test_resolve_target_builds_an_in_scope_url():
    assert scope.resolve_target("sqli-login", "original", "sqlmap") == \
        "http://127.0.0.1:3000/rest/user/login"
    assert scope.resolve_target("xss-track", "patched", "browser_check").startswith(
        "http://127.0.0.1:3001/#/track-result")
    assert scope.resolve_target("upload", "patched", "fuxploider") == \
        "http://127.0.0.1:3001/file-upload"


# allowed_patch_path

@pytest.mark.parametrize("path", [
    "routes/login.ts",
    "models/product.ts",
    "frontend/src/app/search-result/search-result.component.ts",
    "frontend/src/app/track-result/track-result.component.html",
    "server.ts",
    "lib/insecurity.ts",
    "routes/../routes/search.ts",
])
def test_allowed_patch_path_true(path, tmp_path):
    assert scope.allowed_patch_path(path, work_dir=tmp_path) is True


@pytest.mark.parametrize("path", [
    "../../etc/passwd",
    "test/api/loginSpec.ts",
    "lib/challengeUtils.ts",
    "data/static/challenges.yml",
    "routes/verify.ts",
    "package.json",
    "package-lock.json",
    "frontend/src/app/search-result/search-result.component.spec.ts",
    "frontend/package.json",
    "config/default.yml",
    "build/routes/login.js",
    "routes/../data/static/users.yml",
    "/etc/passwd",
    "",
])
def test_allowed_patch_path_false(path, tmp_path):
    assert scope.allowed_patch_path(path, work_dir=tmp_path) is False


def test_allowed_patch_path_follows_symlinks(tmp_path):
    (tmp_path / "routes").mkdir()
    (tmp_path / "data").mkdir()
    target = tmp_path / "data" / "secret.yml"
    target.write_text("x")
    link = tmp_path / "routes" / "innocent.ts"
    try:
        os.symlink(target, link)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks not available here")
    assert scope.allowed_patch_path("routes/innocent.ts", work_dir=tmp_path) is False


# diff_guard

def _diff(path, removed=(), added=(), context=()):
    lines = [f"diff --git a/{path} b/{path}", f"--- a/{path}", f"+++ b/{path}",
             f"@@ -1,{len(removed) + len(context)} +1,{len(added) + len(context)} @@"]
    lines += [" " + c for c in context]
    lines += ["-" + r for r in removed]
    lines += ["+" + a for a in added]
    return "\n".join(lines) + "\n"


def test_diff_guard_ok_for_a_small_parameterized_query():
    d = _diff("routes/login.ts",
              removed=["    models.sequelize.query(`SELECT * FROM Users WHERE email = '${req.body.email}'`)"],
              added=["    models.sequelize.query('SELECT * FROM Users WHERE email = $1', { bind: [req.body.email] })"])
    assert scope.diff_guard(d) is None


@pytest.mark.parametrize("line", [
    "      challengeUtils.solveIf(challenges.loginAdminChallenge, () => true)",
    "  solveIf(challenges.uploadTypeChallenge, () => true)",
    "  if (utils.isChallengeEnabled(challenges.restfulXssChallenge)) {",
    "  challengeUtils.solve(challenges.x)",
])
def test_diff_guard_refuses_removing_challenge_tracking(line):
    err = scope.diff_guard(_diff("routes/fileUpload.ts", removed=[line], added=["// gone"]))
    assert err and "challenge tracking" in err


def test_diff_guard_allows_unchanged_challenge_lines_in_context():
    d = _diff("routes/fileUpload.ts",
              context=["    challengeUtils.solveIf(challenges.uploadSizeChallenge, () => true)"],
              added=["    if (file.size > 100000) { res.status(413).send('too big'); return }"])
    assert scope.diff_guard(d) is None


@pytest.mark.parametrize("line", [
    "const sanitize = require('sanitize-html-plus')",
    "import { escape } from 'lodash-es'",
    "import * as evil from \"left-pad\"",
])
def test_diff_guard_refuses_new_package_imports(line):
    err = scope.diff_guard(_diff("routes/search.ts", added=[line]))
    assert err and "no new dependencies" in err


def test_diff_guard_allows_relative_imports():
    d = _diff("models/product.ts", added=["import * as security from '../lib/insecurity'"])
    assert scope.diff_guard(d) is None


def test_diff_guard_allows_moving_an_existing_import():
    line = "import { Sequelize } from 'sequelize'"
    d = _diff("routes/search.ts", removed=[line], added=[line + ";"])
    assert scope.diff_guard(d) is None


def test_diff_guard_refuses_a_200_line_patch():
    d = _diff("routes/search.ts", removed=[f"a{i}" for i in range(100)],
              added=[f"b{i}" for i in range(100)])
    err = scope.diff_guard(d)
    assert err and "too large" in err


def test_diff_guard_line_limit_comes_from_config():
    d = _diff("routes/search.ts", removed=[f"a{i}" for i in range(40)],
              added=[f"b{i}" for i in range(40)])
    assert scope.diff_guard(d) is None            # exactly 80 changed lines
    d2 = _diff("routes/search.ts", removed=[f"a{i}" for i in range(41)],
               added=[f"b{i}" for i in range(40)])
    assert "too large" in scope.diff_guard(d2)


def test_files_in_diff():
    d = _diff("routes/login.ts", added=["x"]) + _diff("models/product.ts", added=["y"])
    assert scope.files_in_diff(d) == ["routes/login.ts", "models/product.ts"]
