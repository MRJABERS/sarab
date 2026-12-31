# Production readiness and support

This page lists how each part of Sarab was tested, and what has not been confirmed in a live environment.

| Level | Meaning |
|---|---|
| Verified | Run in the real product, in a lab or in CI, with synthetic events |
| Simulated | Run end to end against a local test server |
| Validated | Syntax and patterns checked with the vendor's parser or the same regex engine, not run in the product |
| Unconfirmed | Not tested |

## Sarab

| Component | Status | Details |
|---|---|---|
| `scan`, `watch`, `code` and `doctor` on Linux and Windows | Verified | CI on Python 3.11, 3.14 and 3.15 |
| macOS | Unconfirmed | Packages for all dependencies are available |
| Web page | Verified | Chrome and Edge. Firefox and Safari are unconfirmed |
| Windows app | Verified | Built and started in CI. Not signed: see [signing.md](signing.md) |
| PDF export | Verified | Chrome's PDF engine, English and Arabic, every page inspected on 31 December 2026. The Windows print dialog is unconfirmed |
| Docker image | Verified | Read-only, no network, unprivileged user |
| `.evtx`, JSON, CSV and text input | Verified | 2,103,546 records from public datasets, mostly in English |
| Arabic logs from a production environment | Unconfirmed | All Arabic test events are synthetic |

## Detection rules

| Product | Rules | Status | Remaining |
|---|---|---|---|
| Elastic Security 9.6.0 | 14 of 14 | Verified: searches, rule import and alerts | Production log sources |
| Wazuh 5.0.0 | 14 of 14 | Verified on 29 December 2026 | Production log sources |
| Microsoft Defender XDR | 12 of 14 | Validated: Kusto parser, RE2 | Run in the product |
| Microsoft Sentinel | 12, 10 or 2, by log source | Validated: Kusto parser, RE2 | Run in the product, deploy the ARM template |
| Splunk Enterprise 10.9.0 | 14 of 14 | Verified on 31 December 2026: offline batch, live search, app and alerts | Production log sources |
| IBM QRadar | 14 of 14 | Validated: Java regex | Run in the product, confirm custom properties |
| Palo Alto Cortex | 12 of 14 | Validated: RE2, API field names | Run in the product |
| Fortinet FortiSIEM | 10 of 14 | Validated: parser pattern only | Run in the product |

[siem-validation.md](siem-validation.md) describes a five-minute test for each product. Results are welcome as an
[issue](https://github.com/MRJABERS/sarab/issues).

## Integrations

| Integration | Status |
|---|---|
| Syslog over UDP, TCP and TLS | Simulated |
| Slack and Microsoft Teams | Simulated: message format, retries, and 13 kinds of password and key hidden in both |
| Production SIEM over TLS, live chat channel, corporate proxy | Unconfirmed |
| VirusTotal | Verified with a free API key on 30 December 2026 |

[sinks.md](sinks.md) describes how to test your own server.

## Open checks

These were not done for 1.0.0, because they need a person, an account or permission to use real data:

- Save a report as PDF through the Windows print dialog.
- Post test findings to a live Slack or Teams channel, as described in [sinks.md](sinks.md).
- Run the [validation test](siem-validation.md) in a product that is listed as Validated.
- Scan Arabic logs from a production environment, with the owner's approval.
- Decide on code signing: see [signing.md](signing.md).

## Compatibility

- Fixes are released for the latest version only. Sarab has one maintainer and no guaranteed response time.
- The commands and options in the README, exit codes, check ids and the fields in
  [finding.schema.json](finding.schema.json) remain stable until 2.0.0. New fields and checks may be added.
- A finding keeps its id (`SF-`) as long as the text, field and check are the same.

## Python versions

| Version | Use |
|---|---|
| 3.11 | Oldest supported version, tested in CI |
| 3.12 | Docker image, Windows app, GitHub Action and locked dependencies |
| 3.14, 3.15 | Tested in CI |

### Moving to Python 3.15

[Pull request 9](https://github.com/MRJABERS/sarab/pull/9) from Dependabot updates only the Docker image, so it is not part
of 1.0.0. Dependencies are locked for Python 3.12 (`PYTHON` in `tools/lock.py`), and the image, the app and the Action must
move together. All locked packages have a file for 3.15, and the test suite passes on it.

Plan after 1.0.0, as a single change:

1. Set `PYTHON` to 3.15 and run `python tools/lock.py`.
2. Update the Dockerfile, `action.yml` and the workflows.
3. Build the Windows app with `--twice`, and compare speed with 1.0.0 using `tools/benchmark.py`.
4. Close pull request 9.

The change is reverted if a package has no file for 3.15 on a supported platform, or if scanning becomes more than 10%
slower. Python 3.12 receives security fixes until October 2028.
