"""
Asks VirusTotal what it knows about a file, by hash. Only the hash is sent: never the log, the file or its name.
Nothing here runs unless the person asks for it, with their own key from virustotal.com.

A free key allows 4 questions a minute and 500 a day, and VirusTotal does not allow it in commercial products
or in business workflows. See https://docs.virustotal.com/reference/public-vs-premium-api
"""
import http.client
import json
import os
import re
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

from .display import reveal

API = "https://www.virustotal.com/api/v3/files/"
KEY = "VT_API_KEY"                                      # the environment variable with the person's key
WAIT = 60                                               # seconds until a free key can ask again
UNKNOWN = "VirusTotal does not know this file. That does not mean it is safe: new malware is often unknown."
_HASH = re.compile(r"[0-9a-f]{64}|[0-9a-f]{40}|[0-9a-f]{32}")
_KEY = re.compile(r"[0-9A-Za-z_-]{20,200}")


WELL_KNOWN = ("Microsoft", "Kaspersky", "BitDefender", "ESET-NOD32", "CrowdStrike", "SentinelOne", "Symantec",
              "Sophos", "TrendMicro", "Paloalto", "Fortinet", "McAfee", "Avast", "Malwarebytes", "ClamAV")


class VirusTotalError(Exception):
    """No answer. The message is written for the person using Sarab, and never contains the key."""


class LimitReached(VirusTotalError):
    pass


class BadKey(VirusTotalError):
    pass


class _NoRedirects(urllib.request.HTTPRedirectHandler):
    """The key must never follow a redirect to another site."""

    def redirect_request(self, *args):
        return None


_open = urllib.request.build_opener(_NoRedirects).open


def good_key(key):
    return bool(_KEY.fullmatch(key or ""))


def key_from_environment():
    key = os.environ.get(KEY, "").strip()
    return key if good_key(key) else ""


def _text(value):
    """People choose the names of the files they upload, so these can hold tricks too."""
    return reveal(value[:200]) if isinstance(value, str) else ""


def _day(value):
    return datetime.fromtimestamp(value, timezone.utc).date().isoformat() if isinstance(value, int) else ""


def _number(value):
    return value if isinstance(value, int) else 0


def _engines(results):
    """[(engine, what it calls the file)] for the engines that object, the best known ones first."""
    found = [(_text(r.get("engine_name")) or _text(name), _text(r.get("result")) or r["category"])
             for name, r in results.items() if r.get("category") in ("malicious", "suspicious")]
    return sorted(found, key=lambda e: (WELL_KNOWN.index(e[0]) if e[0] in WELL_KNOWN else 99, e[0].lower()))[:100]


def _sandboxes(verdicts):
    """[(sandbox, verdict, malware names)]: what happened when VirusTotal ran the file in a safe machine."""
    return [(_text(v.get("sandbox_name")) or _text(name), _text(v.get("category")),
             ", ".join(_text(n) for n in (v.get("malware_names") or [])[:3])) for name, v in verdicts.items()][:10]


def _summary(data):
    a = data["data"]["attributes"]
    stats = {k: v for k, v in (a.get("last_analysis_stats") or {}).items() if isinstance(v, int)}
    answered = sum(stats.get(k, 0) for k in ("malicious", "suspicious", "harmless", "undetected"))
    signed = a.get("signature_info") or {}
    return {"known": True, "malicious": stats.get("malicious", 0), "suspicious": stats.get("suspicious", 0),
            "engines": answered, "name": _text(a.get("meaningful_name")),
            "threat": _text((a.get("popular_threat_classification") or {}).get("suggested_threat_label")),
            "signed": _text(signed.get("signers")).split(";")[0].strip() if signed.get("verified") == "Signed" else "",
            "checked": _day(a.get("last_analysis_date")), "first_seen": _day(a.get("first_submission_date")),
            "times": _number(a.get("times_submitted")), "type": _text(a.get("type_description")),
            "size": _number(a.get("size")), "names": [_text(n) for n in (a.get("names") or [])[:6]],
            "tags": [_text(t) for t in (a.get("tags") or [])[:8]],
            "found_by": _engines(a.get("last_analysis_results") or {}),
            "sandboxes": _sandboxes(a.get("sandbox_verdicts") or {})}


def lookup(value, key):
    """What VirusTotal says about one hash: {"known": False}, or a summary of its last check."""
    if not _HASH.fullmatch(value):                      # it comes from a log, so it could be anything
        raise VirusTotalError("This is not a file hash.")
    if not good_key(key):
        raise BadKey("This does not look like a VirusTotal key.")
    headers = {"x-apikey": key, "Accept": "application/json"}
    request = urllib.request.Request(API + value, headers=headers)  # noqa: S310  API is https
    try:
        with _open(request, timeout=20) as answer:
            return _summary(json.loads(answer.read(20_000_000)))
    except urllib.error.HTTPError as e:
        e.close()
        if e.code == 404:
            return {"known": False}
        if e.code in (401, 403):
            raise BadKey("VirusTotal did not accept the key. Check it on your VirusTotal page.") from None
        if e.code == 429:
            raise LimitReached("Your VirusTotal key has reached its limit. A free key allows 4 questions a "
                               "minute and 500 a day.") from None
        raise VirusTotalError(f"VirusTotal answered with error {e.code}. Try again later.") from None
    except (OSError, http.client.HTTPException, ValueError, KeyError, TypeError, AttributeError, OverflowError,
            RecursionError):
        raise VirusTotalError("VirusTotal could not be reached, or its answer could not be read.") from None


def lookup_all(values, key, say=lambda message: None, sleep=time.sleep):
    """{hash: answer} for many hashes. When the limit is reached it waits a minute, once for each question.
    If that does not help, the day's limit is used up: it stops, and raises LimitReached with .done."""
    done = {}
    for value in dict.fromkeys(values):
        for again in (True, False):
            try:
                done[value] = lookup(value, key)
                break
            except LimitReached as e:
                if not again:
                    e.done = done
                    raise
                say(f"VirusTotal's limit for this minute is reached: waiting ({len(done)} files done)...")
                sleep(WAIT)
            except VirusTotalError as e:
                e.done = done
                raise
    return done


def describe(answer):
    """One line for people."""
    if not answer["known"]:
        return UNKNOWN
    bad = answer["malicious"]
    text = f"{bad} of {answer['engines']} antivirus engines call it malicious"
    if answer["suspicious"]:
        text += f", {answer['suspicious']} suspicious"
    if answer["threat"]:
        text += f" ({answer['threat']})"
    if answer["name"]:
        text += f". Known as {answer['name']}"
    if answer["signed"]:
        text += f", signed by {answer['signed']}"
    if answer["checked"]:
        text += f". Last checked {answer['checked']}"
    return text + "."
