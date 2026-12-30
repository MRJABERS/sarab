# Security policy

Sarab reads log files that may come from attackers, so a log that makes it crash, freeze or show something
misleading is a security problem. So is anything that:

- runs script in the web page or an HTML report, or gets a formula into a CSV file;
- makes Sarab send something nobody asked for, or `sarab watch` reach an address it should refuse;
- shows a VirusTotal key or a webhook address in a message, a report or a log;
- hides a line of a log or a change in code from Sarab without a message about it.

A trick that Sarab does not know yet, or a false alarm, is not a secret: please open a normal issue.

[The threat model](docs/threat-model.md) says who Sarab protects against, every limit, and what is left to you.

## Reporting a problem

Please do not open a public issue. Use **Report a vulnerability** on the project's
[Security tab](https://github.com/MRJABERS/sarab/security/advisories/new). Include a small example file
if you can.

You will get a reply within 7 days. Fixes are released as soon as they are ready, and you will be credited
unless you would rather not be.

## Supported versions

Only the newest version receives fixes.
