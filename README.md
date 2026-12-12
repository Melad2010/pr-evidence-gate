# PR evidence gate

A pull-request gate that runs the tests first and comments only on what it can prove.

The code it guards is a small invoicing module: line totals and VAT for Saudi Arabia (15%) and
Egypt (14%), rounded half-up to two decimals the way invoices are printed.

Supported countries: `SA` (15%) and `EG` (14%). Any other country code is refused with a `ValueError`,
so an invoice is never printed with a guessed rate.

## What happens on every pull request

1. **Tests first.** If a test fails, the gate stops there and comments which test failed and why.
   Nothing else is reported until the tests are green.
2. **Scan what the pull request added.** Changed Python files go through [bandit](https://bandit.readthedocs.io/),
   and every added line goes through a credential check. Older code in the same file is not blamed on the author.
3. **Evidence bar.** A finding reaches the conversation only when it is high or critical severity (and, for bandit,
   high confidence), with the file, the line, the offending line with any secret masked, and a fix.
   Everything below the bar goes to the run summary instead.
4. **Once per pull request.** Each finding carries a fingerprint in the bot's own comment, so a new push with the
   same problem does not repeat it, and nothing is posted if a newer commit arrived while the gate was running.
5. **Fail closed.** If the diff or a scanner cannot run, the check fails instead of passing quietly.

The check is red while a test fails or a finding is open, and green when both are clear.

## The pull requests in this repository

They show each path through the gate on real GitHub Actions runs:

- a clean change that passes with no comment,
- a change with a hard-coded key and TLS verification turned off, which gets one evidence comment, then a push
  that does not repeat it, then the fix that turns the check green,
- a change that breaks the rounding test, which is blocked before any scan.

The supplier API in the examples is `api.supplier.example`, a reserved name that never resolves, and the key in
the second pull request is a made-up value planted to show the masking.

## Run it locally

```
pip install -r requirements-dev.txt
python -m pytest
REPO=owner/repo PR_NUMBER=1 HEAD_SHA=<sha> BASE_SHA=<sha> python gate/pr_gate.py   # prints the comment, posts nothing
```
