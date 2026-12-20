# Reviewing unused files and code

- Check the Python sources with `vulture code_health/cli.py tests/test_code_health.py`.
  It can miss indirect references. Check test discovery and action inputs by hand.
- Read the scanner version from `code_health/policy.json`. With Python 3.13 and
  that version of `desloppify[full]`, run `python -m unittest discover -s tests -v`.
  Run `actionlint .github/workflows/*.yml` separately for workflow syntax.
- The comparison on pull requests and merge groups scans Python from the root
  with no configured path exclusions. It does not scan YAML. Check both commit
  references in `.github/code-health.json` against the caller and shared workflow.
- Check the action metadata, documented inputs and downstream callers before
  removing anything. Reusable workflows run in the caller's repository, so
  an empty local run history cannot establish that a workflow is unused.
- This repository uses GitHub-hosted Ubuntu runners. Check the policy tests
  and secret scan on the pull request and on `main`. Pull requests also need
  one change type and one pillar label. Check branch rules and merge settings
  before publishing. External callers adopt a revision by updating their pins.
