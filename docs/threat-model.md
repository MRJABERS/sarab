# Threat model

What Sarab protects against, what it relies on, and what it leaves to you. To report a problem, see
[SECURITY.md](../SECURITY.md).

## What is worth protecting

1. **The truth about a log.** A person who reads Sarab's output must not be misled by it.
2. **The log itself.** It holds names, addresses and commands, and must not leave the computer without being asked.
3. **The computer that runs Sarab**, and the network around it.
4. **Secrets**: a VirusTotal key, a webhook address.

## Who attacks

The main attacker **writes into the logs**: they choose a file name, a browser name, a command line or a commit. They know
Sarab and can read its code. They cannot change Sarab, its settings or your computer.

## What is trusted, and what is not

| Input | Trusted? | Why |
|---|---|---|
| Logs, source code, patches, names of files | **No** | An attacker writes parts of them |
| Answers from VirusTotal, a SIEM or a chat | **No** | Names in them come from strangers |
| Other websites open in the same browser as `sarab web` | **No** | They can send requests to your computer |
| The command line, settings files, allow files, state files | Yes | Whoever can change them can switch checks off. Review settings and allow files privately. Keep secrets and runtime state out of version control |
| Python, the packages Sarab uses, your browser | Yes | Every package has a fixed version and hash in `requirements-lock.txt` |
| Other users and programs on the same computer | Partly | See "Left to you" |

## Controls

**Hostile text in the output.** Direction characters, terminal codes and other control characters are written as codes such
as `[U+202E]`, on the screen and in every file. The one exception is the `text` field of JSON, which holds the stored text
in escaped form for other programs. The page adds log text only as text, never as HTML. Its policy allows one script,
known by its hash, and no other address; the browser refuses anything else. HTML reports hold no script. In CSV, text
that could start a formula gets a `'` in front.

**Files made to stop the scan.** A log must not hide what comes after a trap, so Sarab reads on where it can, says so where
it cannot, and then exits with code 2.

| Limit | Value |
|---|---|
| One line in `sarab scan` | checked in pieces of 16 million characters |
| One line in `sarab watch` | checked in pieces of 1 MB |
| A JSON file that is one value, not lines | 100 MB |
| Lists and objects inside each other | 40 levels |
| Fields in one record, columns in one CSV row | 1,000,000 and 10,000 |
| A file for the page or the app | 10 GB; an `.evtx` file 1 GB |
| A file in `sarab code` | 5 MB; bigger ones are counted as skipped |

Packed files are unpacked piece by piece. Damaged, cut and endless files are part of the tests
(`tests/test_crash.py`, `tests/test_limits.py`, `tests/test_robust.py`).

**Sending data out.** Sarab has no telemetry and no update check, and works without a network. It sends something only when
you ask for it:

| You ask with | What is sent | Where |
|---|---|---|
| `--virustotal`, or the button on the page | one file hash per file | `www.virustotal.com`, always encrypted |
| `sarab watch --syslog` or `--webhook` | each finding, with its text from the log | the one address you named |

No settings file can turn on VirusTotal. The key is read from the environment or the page, kept in memory, and never
printed. Error messages do not show the webhook address. Chat messages hide what looks like a password or key, and their
links do not work ([how](sinks.md)). Syslog gets the whole text.

**Reaching the wrong machine (SSRF).** `sarab watch` looks at the address a name really leads to, each time it connects.
Addresses inside your own network need `--allow-private`. Link-local and cloud metadata addresses are always refused.
Redirects are not followed. Nothing goes to the internet without TLS 1.2 or newer and a valid certificate.

**The page of `sarab web`.** It listens only on 127.0.0.1. It refuses requests that name another host (DNS rebinding) or do
not come from its own page.

**Watching without gaps.** With `--state`, a restart or a rotated log loses no line. If an old log is gone, Sarab says that
lines may be missing. The state file holds findings that still wait to be sent, so only its owner can read it (on
Windows, it has the rights of its folder).

**Silent failure.** `sarab watch` counts every line it could not check and every finding it could not send, and writes the
numbers every hour and at the end. `--heartbeat` sends them to the SIEM too, so an alarm there can say that Sarab stopped.
`sarab doctor` checks an installation without a network.

**A search that is made of the attacker's text.** Findings come with ready searches for your SIEM. Only letters, digits and a
few harmless signs are copied into them, and everything else becomes a code.

**What Sarab is made of.** GitHub builds and tests every change with actions pinned to a commit, checks the packages for
known weaknesses, and runs CodeQL. A release has SHA-256 sums and a list of everything in the app (SBOM). The container
runs as a normal user, and works read-only, without network and without rights.

## Left to you

- **A trick Sarab does not know.** "Nothing suspicious" is not proof. [The exams](benchmarks.md) say how many it misses.
- **What never reached the log**, or was changed in it before Sarab read it. Sarab does not prove that a log is whole.
- **What a SIEM loses before its rules run.** [siem.md](siem.md) lists what is known.
- **Plain syslog.** UDP and `tcp://` are not encrypted, and UDP gives no sign that a message arrived. Use `tls://`.
- **Another user on the same computer** can open the page of `sarab web` while it runs, and use a VirusTotal key you gave
  it, but not read the key. Do not run it on a shared server.
- **The Windows app is not signed.** Compare its SHA-256 before the first start. The sum and the app come from the same
  page, so this finds a damaged or swapped download, not a stolen GitHub account. You can
  [build it yourself and compare](signing.md).
- **A company proxy** set in the environment sees where `sarab watch --webhook` and `--virustotal` connect, and does the
  name lookup itself.
