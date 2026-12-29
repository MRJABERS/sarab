"""
Two small Wazuh decoders that read the Apache lines Wazuh 5.0.0 cannot.

Apache writes a hidden or non-English character in the user agent as \\xe2\\x80\\x8c. Wazuh's own Apache
decoder reads the user agent as a quoted text with \\ as an escape sign, does not know \\x, and gives up on
the whole line. The line is then "unclassified": no rule sees it, and by default Wazuh does not even
keep it. These decoders read the same line without giving \\ a special meaning.
"""


def _meta(title, description):
    return {"title": title, "author": "MRJABERS", "description": description, "references": [],
            "documentation": "", "supports": []}


MESSAGE = {"name": "decoder/sarab-message/0", "enabled": True,
           "metadata": _meta("Sarab: message", "Where every line starts in the lab's test space."),
           "normalize": [{"map": [{"_tmp_json": "parse_json($event.original)"}]}]}

APACHE = {"name": "decoder/sarab-apache/0", "enabled": True,
          "metadata": _meta("Sarab: Apache access log", "Reads Apache lines with \\x characters in the user agent."),
          "parents": ["decoder/sarab-message/0"],
          "parse|event.original": [
              '<source.address> - <user.name> [<event.start/HTTPDATE>] "<_http_request>" '
              '<http.response.status_code> <_bytes> "<_referrer>" "<_user_agent>"'],
          "normalize": [{"map": [{"event.category": "array_append(web)"},
                                 {"user_agent.original": "$_user_agent"}]},
                        {"parse|_http_request": ["<http.request.method> <url.original> HTTP/<http.version>"]}]}
