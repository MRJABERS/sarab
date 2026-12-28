# Changes

## 0.2.0 (28 December 2026)

- Renamed from LogMirage to Sarab, and turned into a scanner for real logs: Windows `.evtx`, JSON, CSV and
  plain text.
- 15 checks and 12 Sigma rules for misleading text, built to stay quiet on normal Arabic.
- A web page in English and Arabic.
- A Wazuh 5 lab that repeats the tests in a real SIEM, with Wazuh versions of the 12 rules.
- Needs Python 3.11 or newer. Tested on Windows and Linux.
- Licence changed from MIT to AGPL-3.0.

## First version (27 December 2026)

- First version, as LogMirage: tests whether Arabic and right-to-left text can hide attacks from Sigma rules.
