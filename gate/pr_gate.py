"""PR evidence gate.

Runs on every pull request:
  1. The tests run first. If one fails, the gate stops there and says which test and why.
  2. Only then the changed Python files are scanned: bandit for risky code, and a credential
     check on every added line.
  3. A finding reaches the pull request only with evidence: file, line, the offending line
     (secrets masked) and a fix. High or critical severity, and for bandit high confidence too.
     Everything else goes to the run summary, not to the conversation.
  4. Each finding is posted once per pull request (fingerprints kept in the bot's own comments),
     and nothing is posted if a newer commit arrived while the gate was running.

Exit code 1 when the pull request should not merge (a failing test or an open finding).
Without GITHUB_TOKEN the comment is printed instead of posted, for local runs.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import urllib.request
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path

BOT_LOGIN = "github-actions[bot]"
MARK = "<!-- pr-evidence-gate"
POST_SEVERITIES = {"CRITICAL", "HIGH"}
SCAN_EXCLUDE = ("tests/", "gate/tests/")

SECRET_ASSIGN = re.compile(
    r"""(?i)\b(api[_-]?key|access[_-]?token|auth[_-]?token|secret|password)\b\s*[:=]\s*(['"])([^'"]{12,})\2"""
)
REDACTIONS = (
    (re.compile(r"""(?i)(\b(?:api[_-]?key|access[_-]?token|auth[_-]?token|secret|password)\b\s*[:=]\s*['"])[^'"]+(['"])"""),
     r"\1[REDACTED]\2"),
    (re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]{8,}"), r"\1[REDACTED]"),
    (re.compile(r"\b(?:ghp|gho|github_pat)_[A-Za-z0-9_]{16,}\b"), "[REDACTED]"),
)
FIXES = {
    "B501": "Remove `verify=False` so the server certificate is checked. If the supplier uses a private CA, "
            "pass its bundle: `verify=\"certs/supplier-ca.pem\"`.",
    "B113": "Add a timeout, for example `timeout=10`, so a slow server cannot hang the job.",
    "B602": "Pass the command as a list and drop `shell=True`.",
    "B608": "Use query parameters instead of building SQL text from values.",
}
SECRET_FIX = ("Read the value from a repository secret or an environment variable, and rotate the key: "
              "it is already in this branch's history.")


@dataclass(frozen=True)
class Finding:
    source: str
    rule: str
    title: str
    severity: str
    confidence: str
    path: str
    line: int
    evidence: str
    fix: str

    @property
    def postable(self) -> bool:
        if self.severity not in POST_SEVERITIES:
            return False
        return self.source == "credential-check" or self.confidence == "HIGH"

    @property
    def fingerprint(self) -> str:
        # Commit-independent: the same problem on the same line text is one finding for the whole PR.
        canonical = json.dumps({"rule": self.rule, "path": self.path, "evidence": " ".join(self.evidence.split())},
                               sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]


def plural(n: int, word: str) -> str:
    return f"{n} {word}" + ("" if n == 1 else "s")


def redact(text: str) -> str:
    for pattern, replacement in REDACTIONS:
        text = pattern.sub(replacement, text)
    return text


def run(cmd: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")


# ---------- tests ----------

def failed_tests(junit_xml: str) -> tuple[int, list[tuple[str, str]]]:
    """Return (passed count, [(test id, first line of the failure)])."""
    root = ET.fromstring(junit_xml)
    passed, failures = 0, []
    for case in root.iter("testcase"):
        problem = case.find("failure")
        if problem is None:
            problem = case.find("error")
        if case.find("skipped") is not None:
            continue
        if problem is None:
            passed += 1
            continue
        module = case.get("classname", "").replace(".", "/")
        test_id = f"{module}.py::{case.get('name', '?')}"
        message = (problem.get("message") or problem.text or "failed").strip().splitlines()[0]
        failures.append((test_id, message[:160]))
    return passed, failures


# ---------- diff and scanners ----------

def added_lines(diff_text: str) -> list[tuple[str, int, str]]:
    """Parse `git diff -U0` output into (path, new line number, text) for every added line."""
    out, path, line_no = [], None, 0
    for raw in diff_text.splitlines():
        if raw.startswith("+++ "):
            path = raw[6:] if raw.startswith("+++ b/") else None
        elif raw.startswith("@@"):
            m = re.search(r"\+(\d+)(?:,(\d+))?", raw)
            line_no = int(m.group(1)) if m else 0
        elif raw.startswith("+") and path:
            out.append((path, line_no, raw[1:]))
            line_no += 1
    return out


def credential_findings(lines: list[tuple[str, int, str]]) -> list[Finding]:
    found = []
    for path, line_no, text in lines:
        if SECRET_ASSIGN.search(text):
            found.append(Finding("credential-check", "hard-coded-credential", "Hard-coded credential",
                                 "CRITICAL", "HIGH", path, line_no, redact(text.strip()), SECRET_FIX))
    return found


def bandit_findings(report: dict, source_lines: dict[str, list[str]]) -> list[Finding]:
    found = []
    for item in report.get("results", []):
        path = item["filename"].replace("\\", "/").lstrip("./")
        line_no = int(item["line_number"])
        lines = source_lines.get(path) or []
        text = lines[line_no - 1].strip() if 0 < line_no <= len(lines) else item.get("code", "").strip()
        rule = item["test_id"]
        title = f"{rule} {item['test_name'].replace('_', ' ')}"
        found.append(Finding("bandit", rule, title, item["issue_severity"].upper(), item["issue_confidence"].upper(),
                             path, line_no, redact(text), FIXES.get(rule, item["issue_text"])))
    return found


# ---------- GitHub ----------

def gh(method: str, url: str, token: str, body: dict | None = None):
    req = urllib.request.Request(url, method=method, data=json.dumps(body).encode() if body else None, headers={
        "Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "pr-evidence-gate"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read() or b"null")


def posted_fingerprints(comments: list[dict]) -> set[str]:
    """Fingerprints from the gate's own earlier comments only; anyone else's comment is ignored."""
    seen = set()
    for c in comments:
        if (c.get("user") or {}).get("login") != BOT_LOGIN:
            continue
        for block in re.findall(re.escape(MARK) + r"(.*?)-->", c.get("body") or "", flags=re.S):
            seen.update(re.findall(r"fp:([0-9a-f]{16})", block))
    return seen


# ---------- markdown ----------

def cell(text: str, limit: int = 110) -> str:
    text = " ".join(text.split())
    if len(text) > limit:
        text = text[: limit - 1] + "…"
    return text.replace("|", "\\|")


def code(text: str, limit: int = 110) -> str:
    return "`" + cell(text, limit).replace("`", "'") + "`"


def findings_comment(new: list[Finding], earlier: int, below: list[Finding], tests_passed: int,
                     blob_base: str, sha: str, bandit_version: str) -> str:
    n = len(new)
    rows = ["| Severity | Where | Check | Evidence | Fix |", "|---|---|---|---|---|"]
    for f in new:
        where = f"[`{f.path}:{f.line}`]({blob_base}/{f.path}#L{f.line})"
        rows.append(f"| {f.severity.title()} | {where} | {cell(f.title, 60)} | {code(f.evidence)} | {cell(f.fix, 170)} |")
    notes = [f"Tests: {tests_passed} passed."]
    if earlier:
        notes.append(f"{plural(earlier, 'finding')} reported earlier on this pull request {'is' if earlier == 1 else 'are'} still open and not repeated.")
    if below:
        kinds = ", ".join(sorted({f"{f.rule} ({f.severity.lower()}, {f.confidence.lower()} confidence)" for f in below}))
        notes.append(f"Not posted, below the evidence bar: {plural(len(below), 'note')}, {kinds}, listed in the run summary.")
    marker = MARK + " " + " ".join(f"fp:{f.fingerprint}" for f in new) + " -->"
    return "\n".join([f"### PR evidence gate: {n} finding{'s' if n != 1 else ''} to fix before merge", "",
                      *rows, "", " ".join(notes), "",
                      f"<sub>Commit {sha[:7]} · bandit {bandit_version} · each finding is posted once per pull request</sub>",
                      marker])


def blocked_comment(failures: list[tuple[str, str]], passed: int, sha: str) -> tuple[str, str]:
    fp = hashlib.sha256(json.dumps(sorted(failures)).encode()).hexdigest()[:16]
    rows = ["| Test | Failure |", "|---|---|"] + [f"| {code(t, 80)} | {code(m, 140)} |" for t, m in failures]
    n = len(failures)
    body = "\n".join([f"### PR evidence gate: blocked, {n} test{'s' if n != 1 else ''} fail{'s' if n == 1 else ''}", "",
                      *rows, "", "Tests run before any other check, so the code scan waits for a green test run.", "",
                      f"<sub>Commit {sha[:7]} · {passed} passed, {n} failed</sub>", f"{MARK} fp:{fp} -->"])
    return body, fp


# ---------- main ----------

def main() -> int:
    env = os.environ
    repo, pr, sha, base = env.get("REPO", ""), env.get("PR_NUMBER", ""), env.get("HEAD_SHA", ""), env.get("BASE_SHA", "")
    token = env.get("GITHUB_TOKEN", "")
    server = env.get("GITHUB_SERVER_URL", "https://github.com")
    api = env.get("GITHUB_API_URL", "https://api.github.com")
    if not (repo and pr and sha and base):
        print("REPO, PR_NUMBER, HEAD_SHA and BASE_SHA are required", file=sys.stderr)
        return 2
    summary: list[str] = ["## PR evidence gate", "", f"Commit `{sha[:7]}`", ""]

    Path("reports").mkdir(exist_ok=True)
    junit = Path("reports/junit.xml")
    junit.unlink(missing_ok=True)
    test_run = run([sys.executable, "-m", "pytest", "-q", f"--junitxml={junit}"])
    print(test_run.stdout[-3000:])
    passed, failures = failed_tests(junit.read_text(encoding="utf-8")) if junit.exists() else (0, [])
    if test_run.returncode != 0 and not failures:
        failures = [("pytest", f"pytest stopped with exit code {test_run.returncode}")]

    comments = []
    if token:
        page = 1
        while True:
            batch = gh("GET", f"{api}/repos/{repo}/issues/{pr}/comments?per_page=100&page={page}", token)
            comments += batch
            if len(batch) < 100:
                break
            page += 1
    already = posted_fingerprints(comments)

    def still_current() -> bool:
        if not token:
            return True
        head_now = gh("GET", f"{api}/repos/{repo}/pulls/{pr}", token)["head"]["sha"]
        return head_now == sha

    def post(body: str) -> None:
        if not token:
            print("---- comment (local run, not posted) ----\n" + body)
            return
        gh("POST", f"{api}/repos/{repo}/issues/{pr}/comments", token, {"body": body})

    if failures:
        body, fp = blocked_comment(failures, passed, sha)
        summary += [f"Decision: **blocked**, {plural(len(failures), 'failing test')}, {passed} passed.", "",
                    *[f"- `{t}`: {m}" for t, m in failures]]
        if fp in already:
            summary.append("\nThe same failure was reported earlier on this pull request; not repeated.")
        elif still_current():
            post(body)
        else:
            summary.append("\nA newer commit arrived while the gate ran; nothing posted.")
        Path(env.get("GITHUB_STEP_SUMMARY", "reports/summary.md")).write_text("\n".join(summary) + "\n", encoding="utf-8")
        return 1

    diff_run = run(["git", "diff", "-U0", f"{base}...{sha}", "--", "*.py"])
    if diff_run.returncode != 0:
        print("git diff failed: " + diff_run.stderr, file=sys.stderr)
        return 2  # fail closed: no diff, no verdict
    added = [x for x in added_lines(diff_run.stdout) if not x[0].startswith(SCAN_EXCLUDE)]
    added_at = {(p, n) for p, n, _ in added}
    changed = sorted({p for p, _, _ in added if Path(p).exists()})
    findings = credential_findings(added)
    bandit_version = "not run"
    if changed:
        version_out = run([sys.executable, "-m", "bandit", "--version"]).stdout.split()
        bandit_version = version_out[1] if len(version_out) > 1 else "?"
        scan = run([sys.executable, "-m", "bandit", "-q", "-f", "json", *changed])
        try:
            report = json.loads(scan.stdout)
        except json.JSONDecodeError:
            print("bandit gave no report: " + scan.stderr[-2000:], file=sys.stderr)
            return 2  # fail closed: a scanner that did not run is not a clean result
        source = {p: Path(p).read_text(encoding="utf-8").splitlines() for p in changed}
        # Only lines this pull request added; older code in the same file is not the author's finding.
        findings += [f for f in bandit_findings(report, source) if (f.path, f.line) in added_at]

    open_findings = [f for f in findings if f.postable]
    new = [f for f in open_findings if f.fingerprint not in already]
    below = [f for f in findings if not f.postable]
    summary += [f"Tests: {passed} passed. Files scanned: {', '.join(changed) or 'none changed'}.", "",
                "| Severity | Confidence | Where | Check | Posted |", "|---|---|---|---|---|"]
    for f in findings:
        status = ("new" if f in new else "reported earlier") if f.postable else "no, below the evidence bar"
        summary.append(f"| {f.severity.title()} | {f.confidence.title()} | `{f.path}:{f.line}` | {cell(f.title, 60)} | {status} |")
    if not findings:
        summary.append("| - | - | - | nothing found | - |")

    if new:
        if still_current():
            post(findings_comment(new, len(open_findings) - len(new), below, passed,
                                  f"{server}/{repo}/blob/{sha}", sha, bandit_version))
            summary.append(f"\nDecision: **{plural(len(new), 'new finding')} posted**, {len(open_findings)} open in total.")
        else:
            summary.append("\nA newer commit arrived while the gate ran; nothing posted.")
    elif open_findings:
        summary.append(f"\nDecision: **{plural(len(open_findings), 'open finding')}**, all reported earlier; nothing new posted.")
    else:
        summary.append("\nDecision: **clear**. No finding met the evidence bar, so nothing was posted.")
    Path(env.get("GITHUB_STEP_SUMMARY", "reports/summary.md")).write_text("\n".join(summary) + "\n", encoding="utf-8")
    print("\n".join(summary))
    return 1 if open_findings else 0


if __name__ == "__main__":
    sys.exit(main())
