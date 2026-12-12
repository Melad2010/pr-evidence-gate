from gate.pr_gate import (BOT_LOGIN, Finding, added_lines, bandit_findings, blocked_comment, credential_findings,
                          failed_tests, findings_comment, posted_fingerprints, redact)

DIFF = """diff --git a/src/invoices/supplier_sync.py b/src/invoices/supplier_sync.py
new file mode 100644
--- /dev/null
+++ b/src/invoices/supplier_sync.py
@@ -0,0 +1,3 @@
+import requests
+API_KEY = "sup_live_4f9a2c7e1b8d6a3f"
+r = requests.get(URL, verify=False)
diff --git a/src/invoices/vat.py b/src/invoices/vat.py
--- a/src/invoices/vat.py
+++ b/src/invoices/vat.py
@@ -9 +9,2 @@ from decimal import ROUND_HALF_UP, Decimal
-RATES = {"SA": Decimal("0.15")}
+RATES = {"SA": Decimal("0.15"),
+         "AE": Decimal("0.05")}
"""


def finding(**kw):
    base = dict(source="bandit", rule="B501", title="B501 request with no cert validation", severity="HIGH",
                confidence="HIGH", path="src/a.py", line=3, evidence="requests.get(URL, verify=False)", fix="fix")
    base.update(kw)
    return Finding(**base)


def test_redact_masks_assigned_secrets_and_bearer_tokens():
    assert redact('API_KEY = "sup_live_4f9a2c7e1b8d6a3f"') == 'API_KEY = "[REDACTED]"'
    assert redact("Authorization: Bearer abcdef1234567890") == "Authorization: Bearer [REDACTED]"
    assert redact("token=ghp_" + "a" * 20) == "token=[REDACTED]"


def test_added_lines_carry_the_new_file_line_numbers():
    lines = added_lines(DIFF)
    assert ("src/invoices/supplier_sync.py", 2, 'API_KEY = "sup_live_4f9a2c7e1b8d6a3f"') in lines
    assert ("src/invoices/vat.py", 10, '         "AE": Decimal("0.05")}') in lines
    assert all(not text.startswith("RATES = {\"SA\": Decimal(\"0.15\")}") for _, _, text in lines)


def test_credential_check_flags_only_literal_values():
    found = credential_findings([
        ("a.py", 1, 'API_KEY = "sup_live_4f9a2c7e1b8d6a3f"'),
        ("a.py", 2, 'API_KEY = os.environ["SUPPLIER_KEY"]'),
        ("a.py", 3, 'password = "short"'),
    ])
    assert [(f.line, f.severity, f.evidence) for f in found] == [(1, "CRITICAL", 'API_KEY = "[REDACTED]"')]


def test_evidence_bar():
    assert finding().postable
    assert not finding(confidence="MEDIUM").postable
    assert not finding(severity="MEDIUM").postable
    assert finding(source="credential-check", severity="CRITICAL", confidence="HIGH").postable


def test_fingerprint_is_the_same_across_commits_and_spacing():
    assert finding().fingerprint == finding(evidence="requests.get(URL,  verify=False)").fingerprint
    assert finding().fingerprint != finding(line=4, path="src/b.py").fingerprint


def test_only_the_bot_comments_count_as_already_posted():
    fp = finding().fingerprint
    comments = [
        {"user": {"login": BOT_LOGIN}, "body": f"table\n<!-- pr-evidence-gate fp:{fp} -->"},
        {"user": {"login": "someone"}, "body": "<!-- pr-evidence-gate fp:0123456789abcdef -->"},
    ]
    assert posted_fingerprints(comments) == {fp}


def test_junit_failures_are_named_by_test_id():
    xml = """<testsuites><testsuite>
      <testcase classname="tests.test_vat" name="test_half_up_rounding">
        <failure message="AssertionError: assert Decimal('2.62') == Decimal('2.63')">trace</failure>
      </testcase>
      <testcase classname="tests.test_vat" name="test_saudi_invoice"/>
      <testcase classname="tests.test_vat" name="test_egypt_invoice"/>
    </testsuite></testsuites>"""
    assert failed_tests(xml) == (2, [("tests/test_vat.py::test_half_up_rounding",
                                       "AssertionError: assert Decimal('2.62') == Decimal('2.63')")])


def test_bandit_evidence_is_the_source_line_masked():
    report = {"results": [{"filename": "src/a.py", "line_number": 2, "test_id": "B501",
                           "test_name": "request_with_no_cert_validation", "issue_severity": "HIGH",
                           "issue_confidence": "HIGH", "issue_text": "verify=False", "code": "2 ..."}]}
    source = {"src/a.py": ["import requests", '    r = requests.get(URL, headers={"Authorization": "Bearer abcdef123456"}, verify=False)']}
    [f] = bandit_findings(report, source)
    assert f.evidence == 'r = requests.get(URL, headers={"Authorization": "Bearer [REDACTED]"}, verify=False)'
    assert f.title == "B501 request with no cert validation"


def test_comment_escapes_table_characters_and_marks_fingerprints():
    f = finding(evidence="a | b `c`")
    body = findings_comment([f], 0, [], 6, "https://github.com/o/r/blob/abc", "abc1234def", "1.8.0")
    assert "a \\| b 'c'" in body
    assert f"fp:{f.fingerprint}" in body
    assert "[`src/a.py:3`](https://github.com/o/r/blob/abc/src/a.py#L3)" in body


def test_blocked_comment_has_a_stable_fingerprint():
    failures = [("tests/test_vat.py::test_half_up_rounding", "AssertionError")]
    body, fp = blocked_comment(failures, 5, "abc1234def")
    assert "blocked, 1 test fails" in body and f"fp:{fp}" in body
    assert blocked_comment(failures, 5, "fff9999")[1] == fp
