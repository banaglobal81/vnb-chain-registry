#!/usr/bin/env python3
"""Chain registry merge bot (REQ-CIR-032, -072, -073, -075, -080).

One process, one worker, serial merges. Talks to the Git host only through the REST subset below (no Actions,
no workflow files). Every PR is checked as `main + PR` with tools/registry/check.py (in-process, the only copy of
the checks); a green PR is merged with `sha=<head>`; a red PR gets commit status `vnb-registry/ci` = failure.

Forge REST subset (GitHub-compatible; tests/fake_github.py implements the same routes):
  GET  /repos/R/pulls?state=open&sort=created&direction=asc     [{number, head:{sha}, user:{login}}]
  GET  /repos/R/pulls/N/files                                    [{filename, status}]
  GET  /repos/R/pulls/N                                          {head:{sha}}
  GET  /repos/R/git/ref/heads/main                               {object:{sha}}
  GET  /repos/R/git/trees/SHA?recursive=1                        {tree:[{path,type,sha}]}
  GET  /repos/R/contents/PATH?ref=SHA   (Accept: ...raw+json)    raw bytes
  POST /repos/R/statuses/SHA                                     {state, context, description}
  PUT  /repos/R/pulls/N/merge                                    {sha, merge_method:"squash"}
  POST /repos/R/git/refs                                         {ref:"refs/tags/T", sha}

Boundary (not exercised here): the real GitHub repo, bot token (LoadCredential), the systemd unit and the
sandbox around check.py need the GitHub login step of chain-registry-hosting.md section 8. The token is read from
a credential FILE (--token-file), never from argv or the environment, and is never logged.
There is no override, force or skip option anywhere in this file (REQ-CIR-032).
"""
import argparse
import json
import os
import re
import shutil
import sys
import tempfile
import time
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import check  # noqa: E402

CONTEXT = "vnb-registry/ci"
MAX_FILES = 5
MAX_FILE_BYTES = 64 * 1024
RELEASE_BATCH = 600  # seconds; staging 10 min (hosting runbook section 4)
RE_ENTRY = re.compile(r"chains/vnb-(0|[1-9][0-9]*)\.json\Z")
RE_ICON_PATH = re.compile(r"icons/[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")


class ForgeError(Exception):
    def __init__(self, status, body=""):
        super().__init__("forge http %s" % status)
        self.status, self.body = status, body


class Forge:
    """GitHub REST client (stdlib). `token` is the bot token string; it is only ever sent in the Authorization header."""

    def __init__(self, base_url, repo, token):
        self.base, self.repo, self._token = base_url.rstrip("/"), repo, token

    def _req(self, method, path, body=None, raw=False):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.base + path, data=data, method=method)
        req.add_header("Authorization", "Bearer " + self._token)
        req.add_header("Accept", "application/vnd.github.raw+json" if raw else "application/vnd.github+json")
        if data is not None:
            req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=20) as r:
                payload = r.read()
        except urllib.error.HTTPError as e:
            raise ForgeError(e.code, e.read().decode("utf-8", "replace")[:200])
        return payload if raw else (json.loads(payload) if payload else {})

    def open_prs(self):
        return self._req("GET", "/repos/%s/pulls?state=open&sort=created&direction=asc" % self.repo)

    def pr(self, n):
        return self._req("GET", "/repos/%s/pulls/%d" % (self.repo, n))

    def pr_files(self, n):
        return self._req("GET", "/repos/%s/pulls/%d/files" % (self.repo, n))

    def main_sha(self):
        return self._req("GET", "/repos/%s/git/ref/heads/main" % self.repo)["object"]["sha"]

    def tree(self, sha):
        t = self._req("GET", "/repos/%s/git/trees/%s?recursive=1" % (self.repo, sha))["tree"]
        return {e["path"]: e["sha"] for e in t if e["type"] == "blob"}

    def blob(self, path, ref):
        return self._req("GET", "/repos/%s/contents/%s?ref=%s" % (self.repo, path, ref), raw=True)

    def set_status(self, sha, state, description):
        self._req("POST", "/repos/%s/statuses/%s" % (self.repo, sha),
                  {"state": state, "context": CONTEXT, "description": description[:140]})

    def merge(self, n, head_sha):
        """The payload is exactly {sha, merge_method}: no other field exists (REQ-CIR-032)."""
        return self._req("PUT", "/repos/%s/pulls/%d/merge" % (self.repo, n), {"sha": head_sha, "merge_method": "squash"})

    def create_tag(self, name, sha):
        self._req("POST", "/repos/%s/git/refs" % self.repo, {"ref": "refs/tags/" + name, "sha": sha})


def _write_tree(root, files):
    for p, data in files.items():
        full = os.path.join(root, p)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "wb") as f:
            f.write(data)


class Bot:
    def __init__(self, forge, state_dir, clock=time.time, maintainer_allowlist=None, release_batch=RELEASE_BATCH):
        self.forge, self.state_dir, self.clock = forge, state_dir, clock
        self.allowlist = maintainer_allowlist  # file path (kept outside the registry tree) or None
        self.release_batch = release_batch
        os.makedirs(state_dir, exist_ok=True)
        self._blobs = {}        # blob sha -> bytes
        self._posted = {}       # (pr, head sha) -> (main sha, state): last status per head and base
        self._merged_at = None  # time of the first untagged merge
        self._tag_n = 0
        self.heartbeat = 0

    # --- audit (the bot writes only bot events; there is no admin event type here) ---
    def audit(self, ev, **kw):
        rec = {"t": int(self.clock()), "actor": "bot", "ev": ev}
        rec.update(kw)
        with open(os.path.join(self.state_dir, "audit.jsonl"), "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, sort_keys=True) + "\n")

    def _approved_fixes(self):
        """Maintainer fixes approved through the admin path: {"<pr number>": "<login>"}. Written by the admin side,
        read-only here. The bot never creates an approval and never reads one from a label or a comment."""
        p = os.path.join(self.state_dir, "maintainer-fixes.json")
        try:
            with open(p, "rb") as f:
                return json.loads(f.read())
        except (OSError, ValueError):
            return {}

    def _blob(self, path, sha, ref):
        if sha not in self._blobs:
            self._blobs[sha] = self.forge.blob(path, ref)
        return self._blobs[sha]

    def main_files(self, msha):
        return {p: self._blob(p, bsha, msha) for p, bsha in self.forge.tree(msha).items()}

    def _policy(self, files):
        """Auto-merge scope: chains/vnb-<id>.json and icons only (hosting runbook section 2)."""
        if len(files) > MAX_FILES:
            return "not_entry_file", "more than %d changed files" % MAX_FILES
        for f in files:
            if f["status"] == "removed" and RE_ENTRY.match(f["filename"]):
                continue  # C-9 reports the deletion with its own code
            if not (RE_ENTRY.match(f["filename"]) or RE_ICON_PATH.match(f["filename"])):
                return "not_entry_file", "%s is outside chains/ and icons/" % f["filename"]
        return None

    def evaluate(self, pr, msha, main_files):
        """Return (green, description). No forge writes; reads only."""
        n, head = pr["number"], pr["head"]["sha"]
        author = pr["user"]["login"]
        files = self.forge.pr_files(n)
        bad = self._policy(files)
        if bad:
            return False, "%s: %s" % bad
        head_files = dict(main_files)
        added = []
        for f in files:
            p = f["filename"]
            if f["status"] == "removed":
                head_files.pop(p, None)
                continue
            data = self.forge.blob(p, head)
            if len(data) > MAX_FILE_BYTES:
                return False, "not_entry_file: %s over %d bytes" % (p, MAX_FILE_BYTES)
            if f["status"] == "added":
                added.append(p)
            head_files[p] = data
        maintainer = False
        if str(n) in self._approved_fixes():
            why = check.maintainer_not_allowed(author, self.allowlist)
            if why is None and self._approved_fixes()[str(n)].lower() == author.lower():
                maintainer = True
        tmp = tempfile.mkdtemp(prefix="vnb-cir-")
        try:
            hd, bd = os.path.join(tmp, "head"), os.path.join(tmp, "base")
            os.makedirs(hd), os.makedirs(bd)
            _write_tree(hd, head_files)
            _write_tree(bd, main_files)
            errs, _ = check.run(hd, bd, author, maintainer, added)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
        if errs:
            e = min(errs, key=lambda x: (x.num(), x.code))
            return False, "%s %s: %s" % (e.check, e.code, e.message)
        return True, "C-1..C-12 pass on main + PR"

    def _post(self, pr, msha, state, desc):
        key = (pr["number"], pr["head"]["sha"])
        if self._posted.get(key) == (state, desc):
            return
        self.forge.set_status(pr["head"]["sha"], state, desc)
        self._posted[key] = (state, desc)
        self.audit("status", pr=pr["number"], head=pr["head"]["sha"], state=state, desc=desc)

    def run_once(self, hook=None):
        """One pass over the open PRs, oldest first. Merges at most one PR (then the caller loops, so every other
        PR is re-checked against the new main: first merged wins). Returns the merged PR number or None.
        `hook` (tests only) runs between the check and the merge to move main or a head."""
        self.heartbeat = int(self.clock())
        prs = sorted(self.forge.open_prs(), key=lambda p: (p.get("created_at", ""), p["number"]))
        msha = self.forge.main_sha()
        main_files = self.main_files(msha)
        for pr in prs:
            if (pr["number"], pr["head"]["sha"]) not in self._posted:
                self._post(pr, msha, "pending", "checking")
            green, desc = self.evaluate(pr, msha, main_files)
            if not green:
                self._post(pr, msha, "failure", desc)
                continue
            self._post(pr, msha, "success", desc)
            if hook:
                hook(pr)
            # A head or base moved during the check: no merge (REQ-CIR-073); the next pass re-checks.
            if self.forge.main_sha() != msha or self.forge.pr(pr["number"])["head"]["sha"] != pr["head"]["sha"]:
                self.audit("stale", pr=pr["number"])
                return None
            try:
                self.forge.merge(pr["number"], pr["head"]["sha"])
            except ForgeError as e:
                self.audit("merge_refused", pr=pr["number"], http=e.status)
                return None
            self.audit("merge", pr=pr["number"], head=pr["head"]["sha"])
            if self._merged_at is None:
                self._merged_at = self.clock()
            return pr["number"]
        return None

    def run_until_idle(self, limit=1000):
        merged = []
        for _ in range(limit):
            n = self.run_once()
            if n is None:
                break
            merged.append(n)
        self.maybe_tag()
        return merged

    def maybe_tag(self):
        """One tag per batch, `release_batch` seconds after the first merge since the last tag (hosting runbook 4)."""
        if self._merged_at is None or self.clock() - self._merged_at < self.release_batch:
            return None
        self._tag_n += 1
        name = "r-%s-%d" % (time.strftime("%Y%m%d", time.gmtime(self.clock())), self._tag_n)
        self.forge.create_tag(name, self.forge.main_sha())
        self.audit("tag", tag=name)
        self._merged_at = None
        return name


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--api-url", default="https://api.github.com")
    ap.add_argument("--repo", required=True)
    ap.add_argument("--token-file", required=True, help="credential file (LoadCredential=); never argv or env")
    ap.add_argument("--state-dir", required=True)
    ap.add_argument("--maintainer-allowlist", help="JSON array of maintainer logins, outside the registry tree")
    ap.add_argument("--poll", type=int, default=30)
    ap.add_argument("--once", action="store_true")
    a = ap.parse_args(argv)
    with open(a.token_file, "r", encoding="utf-8") as f:
        token = f.read().strip()
    bot = Bot(Forge(a.api_url, a.repo, token), a.state_dir, maintainer_allowlist=a.maintainer_allowlist)
    while True:
        try:
            bot.run_until_idle()
        except ForgeError as e:
            bot.audit("forge_error", http=e.status)
            if e.status in (401, 403):
                print("ALERT registry_token_fail", file=sys.stderr)
        if a.once:
            return 0
        time.sleep(a.poll)


if __name__ == "__main__":
    sys.exit(main())
