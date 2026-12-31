# Send findings to your SIEM and your chat

`sarab watch` can send each finding to one syslog server and one chat webhook. Nothing is sent unless you name an address.

## Choosing a destination

| You have | Use |
|---|---|
| A SIEM over the internet, or a server with a certificate | `--syslog tls://siem.example.com:6514` |
| A collector inside your own network | `--syslog tcp://10.0.0.5:601 --allow-private` |
| A collector that only takes UDP | `--syslog 10.0.0.5:514 --allow-private`. UDP gives no sign that a message arrived |
| Slack, Mattermost, or a chat that takes `{"text": "..."}` | `--webhook https://hooks.slack.com/services/...` |
| Microsoft Teams | `--webhook` with the address of a workflow. See below |
| Something else that takes JSON | `--webhook https://...`. The text is in `text` |

The address of a webhook is a secret: whoever has it can post. Put it in the settings file (`webhook = "..."` under
`[watch]`) and let only Sarab's user read that file, because other users can see the options of a running program. Sarab
never prints it.

### Teams

Microsoft ended the old "Incoming Webhook" connectors in May 2026. Make a workflow in its place: in the channel, choose
Workflows > "Post to a channel when a webhook request is received", and copy its address. Sarab sends a card there.
It knows Microsoft's addresses. For another address, such as your own proxy, add `--webhook-format teams`.

A workflow can say "accepted" and fail afterwards. So look at the channel after the first test, and at the workflow's run
history if nothing is there.

## Test locally

```
python tools/check_sinks.py
```

This takes about 30 seconds. It starts local servers, runs `sarab watch` against them, and reports PASS or FAIL for
UDP, TCP, TLS, Slack, Teams, errors, forbidden addresses, hidden passwords and a restart. It requires a copy of the repository.

The test sends 13 kinds of password and key to both chat formats and searches the transmitted bytes for them: options such as
`--password=` and `/password`, `api_key:`, `Authorization:` and `Bearer` headers, `curl -u`, `net user`, passwords in a web
address, AWS, GitHub and Slack keys, JSON web tokens and private keys.

## Test your own server

```
sarab watch integrations/validation/events.jsonl --from-start --syslog tls://siem.example.com:6514 --heartbeat 60
sarab watch integrations/validation/events.jsonl --from-start --webhook https://hooks.slack.com/services/...
```

Stop each one with Ctrl+C. Check:

1. 17 findings arrived, about `SARAB-TEST-01` to `14`. Sarab's last line says `17 sent, 0 waiting, 0 lost`.
2. For syslog, an event with the id `heartbeat` comes every minute.
3. The characters are right: `[U+202E]` is written out, and Arabic is not `????`.
4. Stop your server for a minute while Sarab runs with `--state FILE`, start it, and see that the waiting findings come.

## Behaviour

| Part | Rule |
|---|---|
| Encryption | Nothing goes to the internet without TLS 1.2 or newer. The certificate and its name are always checked, and there is no option to turn that off |
| Your own certificate authority | Add it to the system, or start Sarab with `SSL_CERT_FILE=/path/to/ca.pem` |
| `--allow-private` | Allows addresses inside your network, and unencrypted sending to them. Cloud metadata and link-local addresses stay refused |
| Redirects | Never followed |
| The server does not answer, or says 408, 425, 429 or 5xx | Sarab tries again after 1, 2, 4... seconds, at most 5 minutes, or as long as `Retry-After` says. It keeps reading the log |
| Another error, such as 404, or a wrong certificate | No retry. The finding is counted and reported as lost |
| Waiting findings | At most 1,000 for syslog and 100 for a chat. More, and the oldest are lost and counted. With `--state` they survive a restart |
| Too many findings | At most 20 chat messages a minute. The next message says how many were not posted. Syslog has no limit |
| Long text | One value in syslog: 4,000 characters. The log text in a chat: 300. `[cut: 700 more characters]` says that something is missing |
| Passwords and keys | Replaced with `[hidden]` in a chat, for the usual ways to write them. **Syslog gets the whole text** |
| Links | `https://` becomes `https[:]//` in a chat, which prevents accidental clicks and link previews |
| Which finding is it | A chat message ends with the finding's id. The CEF event has the same one in `externalId` |

Masking cannot recognise every secret. Post only to channels whose members are allowed to read the log.

## Test status

All channels are tested against local servers. Live Slack and Teams channels, a production SIEM over TLS and a corporate
proxy are unconfirmed. See [support.md](support.md).
