"""Fakes for the remediation tests: a git that simulates branches over real files,
a scripted Anthropic client, and fake instances. No Juice Shop, no API key."""
from __future__ import annotations

import difflib
import subprocess
from pathlib import Path
from types import SimpleNamespace


def _done(out="", rc=0, err=""):
    return subprocess.CompletedProcess([], rc, out, err)


class FakeGit:
    """Runner for agents.remediation.git_ops.Git. Each branch is a snapshot of the
    tracked files; the working tree is the real files under work_dir."""

    def __init__(self, work_dir: Path):
        self.work_dir = Path(work_dir)
        snap = {p.relative_to(self.work_dir).as_posix(): p.read_text(encoding="utf-8")
                for p in self.work_dir.rglob("*") if p.is_file()}
        self.branches = {"main": dict(snap), "hardened": dict(snap)}
        self.shas = {"main": "sha0", "hardened": "sha0"}
        self.head = "hardened"
        self.n = 0
        self.log: list[list[str]] = []
        self.commits: list[tuple[str, str]] = []
        self.merges: list[tuple[str, str]] = []

    # helpers
    def working(self):
        return {p: (self.work_dir / p).read_text(encoding="utf-8") for p in self.branches[self.head]}

    def _write(self, snap):
        for p, text in snap.items():
            (self.work_dir / p).write_text(text, encoding="utf-8")

    def _dirty(self):
        return self.working() != self.branches[self.head]

    def _diff(self, a, b):
        out = []
        for p in sorted(set(a) | set(b)):
            if a.get(p) == b.get(p):
                continue
            out.append(f"diff --git a/{p} b/{p}")
            out += [line.rstrip("\n") for line in difflib.unified_diff(
                a.get(p, "").splitlines(True), b.get(p, "").splitlines(True),
                fromfile=f"a/{p}", tofile=f"b/{p}")]
        return "\n".join(out) + ("\n" if out else "")

    def _changed(self, a, b):
        return [p for p in sorted(set(a) | set(b)) if a.get(p) != b.get(p)]

    def __call__(self, args):
        self.log.append(list(args))
        cmd = args[0]
        if cmd == "rev-parse":
            if args[1:] == ["--abbrev-ref", "HEAD"]:
                return _done(self.head + "\n")
            ref = self.head if args[1] == "HEAD" else args[1]
            return _done(self.shas[ref] + "\n") if ref in self.shas else _done(rc=128, err="bad ref")
        if cmd == "branch" and args[1] == "--list":
            return _done(args[2] + "\n" if args[2] in self.branches else "")
        if cmd == "branch" and args[1] == "-D":
            if args[2] == self.head:
                return _done(rc=1, err="cannot delete the current branch")
            self.branches.pop(args[2], None)
            self.shas.pop(args[2], None)
            return _done()
        if cmd == "diff":
            rest = args[1:]
            if rest and rest[0] == "--stat":
                a, b = rest[1].split("..")
                return _done("\n".join(f" {p} | changed" for p in
                                       self._changed(self.branches[a], self.branches[b])))
            name_only = bool(rest) and rest[0] == "--name-only"
            if name_only:
                rest = rest[1:]
            paths = None
            if "--" in rest:
                i = rest.index("--")
                rest, paths = rest[:i], rest[i + 1:]
            base = self.branches[rest[0]] if rest else self.branches[self.head]
            cur = self.working()
            if paths is not None:
                base = {p: v for p, v in base.items() if p in paths}
                cur = {p: v for p, v in cur.items() if p in paths}
            if name_only:
                return _done("\n".join(self._changed(base, cur)))
            return _done(self._diff(base, cur))
        if cmd == "switch":
            if args[1] == "-c":
                name, start = args[2], args[3]
                if name in self.branches:
                    return _done(rc=128, err="already exists")
                if self.branches[start] != self.branches[self.head] and self._dirty():
                    return _done(rc=1, err="local changes would be overwritten")
                dirty = {p: v for p, v in self.working().items()
                         if v != self.branches[self.head].get(p)}
                self.branches[name] = dict(self.branches[start])
                self.shas[name] = self.shas[start]
                self.head = name
                self._write({**self.branches[name], **dirty})  # like git: dirty edits come along
                return _done()
            if args[1] not in self.branches:
                return _done(rc=128, err="invalid reference")
            if self._dirty():
                return _done(rc=1, err="local changes would be overwritten")
            self.head = args[1]
            self._write(self.branches[self.head])
            return _done()
        if cmd == "checkout" and args[1] == "--":
            self._write(self.branches[self.head])
            return _done()
        if cmd == "add":
            return _done()
        if cmd == "commit":
            self.n += 1
            if "--" in args:
                only = args[args.index("--") + 1:]
                snap = dict(self.branches[self.head])
                snap.update({p: v for p, v in self.working().items() if p in only})
                self.branches[self.head] = snap
            else:
                self.branches[self.head] = self.working()
            self.shas[self.head] = f"sha{self.n}"
            self.commits.append((self.head, args[2]))
            return _done()
        if cmd == "merge":
            branch, msg = args[2], args[4]
            self.n += 1
            self.branches[self.head] = dict(self.branches[branch])
            self.shas[self.head] = f"sha{self.n}"
            self._write(self.branches[self.head])
            self.merges.append((branch, msg))
            return _done()
        raise AssertionError(f"unexpected git command {args}")


def make_work_copy(root: Path) -> Path:
    """A tiny Juice Shop look-alike with the files the fixes touch."""
    files = {
        "routes/login.ts": (
            "export function login () {\n"
            "  return (req, res, next) => {\n"
            "    models.sequelize.query(`SELECT * FROM Users WHERE email = '${req.body.email || ''}' "
            "AND password = '${security.hash(req.body.password || '')}' AND deletedAt IS NULL`, "
            "{ model: UserModel, plain: true })\n"
            "      .then((authenticatedUser) => {\n"
            "        challengeUtils.solveIf(challenges.loginAdminChallenge, () => { return true })\n"
            "      })\n"
            "  }\n"
            "}\n"),
        "routes/fileUpload.ts": (
            "function checkUploadSize ({ file }, res, next) {\n"
            "  if (file != null) {\n"
            "    challengeUtils.solveIf(challenges.uploadSizeChallenge, () => { return file?.size > 100000 })\n"
            "  }\n"
            "  next()\n"
            "}\n"),
        "frontend/src/app/search-result/search-result.component.ts": (
            "this.searchValue = this.sanitizer.bypassSecurityTrustHtml(queryParam)\n"),
        "data/static/users.yml": "admin: x\n",
        "package.json": "{}\n",
    }
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    return root


# scripted Anthropic client

def text(t):
    return SimpleNamespace(type="text", text=t)


def tool(name, input, id=None):
    tool.n = getattr(tool, "n", 0) + 1
    return SimpleNamespace(type="tool_use", id=id or f"tu_{tool.n}", name=name, input=input)


def reply(*blocks, stop="tool_use"):
    if not any(b.type == "tool_use" for b in blocks) and stop == "tool_use":
        stop = "end_turn"
    return SimpleNamespace(content=list(blocks), stop_reason=stop, model="fake-model",
                           usage=SimpleNamespace(input_tokens=100, output_tokens=50,
                                                 cache_read_input_tokens=0))


class FakeClient:
    def __init__(self, replies):
        self.replies = list(replies)
        self.requests = []
        self.beta = SimpleNamespace(messages=SimpleNamespace(create=self._create))

    def _create(self, **kw):
        # snapshot messages: the agent keeps appending to the same list
        self.requests.append({**kw, "messages": [dict(m) for m in kw["messages"]]})
        if not self.replies:
            return reply(text("done"))
        r = self.replies.pop(0)
        return r(kw) if callable(r) else r


class FakeInstances:
    def __init__(self):
        self.events = []
        self.up = True

    def stop_patched(self):
        self.events.append("stop")
        self.up = False

    def start_patched(self):
        self.events.append("start")
        self.up = True
        return 1.0

    def restart_patched_fresh(self):
        self.events.append("restart")
        return 1.0

    def current_commit(self):
        return "sha"
