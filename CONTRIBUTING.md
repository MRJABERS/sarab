# Contributing to Sarab

Thank you for helping. Small, clear changes are easiest to review.

## Good first contributions

- **A false alarm on a real log.** Tell us which check fired and on what kind of text. Remove names, addresses
  and anything private first: a short made-up line that shows the same problem is best.
- **A trick Sarab misses.** Describe it and add a made-up example event. No real malware, please.
- **A result from another SIEM** (Elastic, Splunk, Sentinel and others), with the version and steps.
- **Better Arabic, Persian or Urdu wording** on the web page.

## Making a change

1. Fork the project and make a branch.
2. Install it with the test tools: `pip install -e . ruff pysigma-backend-elasticsearch==2.3.0`
3. Make your change, and add a test that fails without it.
4. Run every test and the style check: `python -m unittest discover tests` and `ruff check .`
5. Open a pull request that says what changed and why.

Sarab must keep working on Python 3.11. Keep the checks careful with normal Arabic text: every new check is
also run against the normal events in `sarab/normal.py`.

Some files are made by a tool. Change the source and run the tool, not the file itself:

| You changed | Run |
|---|---|
| a check or its advice | `python tools/build_docs.py` |
| a rule in `sarab/rules` | `python tools/build_rule_packs.py` (needs the converters listed at its top), then `python tools/build_integrations.py` |
| the packages in `pyproject.toml` | `python tools/lock.py` |

Write tricks in tests as codes such as `\u202e`, not as the character itself: Sarab checks its own code on GitHub.

## Licence

By contributing, you agree that your work is shared under the project's [AGPL-3.0](LICENSE) licence.
