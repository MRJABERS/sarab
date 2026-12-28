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
2. Install it with the test tools: `pip install -e .`
3. Make your change, and add a test that fails without it.
4. Run every test: `python -m unittest discover tests`
5. Open a pull request that says what changed and why.

Sarab must keep working on Python 3.11. Keep the checks careful with normal Arabic text: every new check is
also run against the normal events in `sarab/normal.py`.

## Licence

By contributing, you agree that your work is shared under the project's [AGPL-3.0](LICENSE) licence.
