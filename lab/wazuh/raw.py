"""
Turns Sarab's made-up events into the raw text that real programs write to their logs:
Sysmon on Windows, auditd on Linux and the Apache web server.
"""
import shlex
from xml.sax.saxutils import escape

ZERO = "{00000000-0000-0000-0000-000000000000}"


def sysmon(event):
    created = event["category"] == "file_event"
    data = {"UtcTime": "2026-12-28 06:00:00.000", "ProcessGuid": ZERO, "ProcessId": "4242", "Image": event["Image"]}
    if created:
        data["TargetFilename"] = event["TargetFilename"]
    else:
        parent = event["ParentImage"]
        data |= {"OriginalFileName": event.get("OriginalFileName", "-"), "CommandLine": event["CommandLine"],
                 "CurrentDirectory": "C:\\Users\\huda\\", "IntegrityLevel": "Medium", "ParentProcessGuid": ZERO,
                 "ParentProcessId": "4000", "ParentImage": parent, "ParentCommandLine": parent}
    data["User"] = event["User"]
    code = 11 if created else 1
    fields = "".join(f"<Data Name='{k}'>{escape(v)}</Data>" for k, v in data.items())
    return ("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
            "<Provider Name='Microsoft-Windows-Sysmon' Guid='{5770385f-c22a-43e0-bf4c-06f5698ffbd9}'/>"
            f"<EventID>{code}</EventID><Version>5</Version><Level>4</Level><Task>{code}</Task><Opcode>0</Opcode>"
            "<Keywords>0x8000000000000000</Keywords><TimeCreated SystemTime='2026-12-28T06:00:00.0000000Z'/>"
            "<EventRecordID>1</EventRecordID><Correlation/><Execution ProcessID='3000' ThreadID='3001'/>"
            "<Channel>Microsoft-Windows-Sysmon/Operational</Channel><Computer>LAB-PC</Computer>"
            f"<Security UserID='S-1-5-18'/></System><EventData>{fields}</EventData></Event>")


def auditd(event):
    def value(text):                                    # auditd writes anything unusual, even a space, as hex
        data = text.encode("utf-8")
        plain = all(0x20 < b < 0x7F and b != 0x22 for b in data)
        return f'"{text}"' if plain else data.hex().upper()
    try:
        args = shlex.split(event["CommandLine"])
    except ValueError:
        args = event["CommandLine"].split(" ")
    return (f"type=EXECVE msg=audit(1798437600.000:4242): argc={len(args)} "
            + " ".join(f"a{i}={value(a)}" for i, a in enumerate(args)))


def apache(event):
    def value(text):                                    # Apache writes special characters as \xhh
        return "".join(c if 0x20 <= ord(c) < 0x7F and c not in '"\\' else "\\" + c if c in '"\\'
                       else "".join(f"\\x{b:02x}" for b in c.encode("utf-8")) for c in text)
    if "c-uri" in event:                                # the same download, seen by the web server
        path, agent = "/" + event["c-uri"].split("://", 1)[-1].partition("/")[2], event["c-useragent"]
    else:
        path, agent = event["cs-uri-query"], event["cs-user-agent"]
    return (f'192.0.2.10 - - [28/Dec/2026:06:00:00 +0000] "{event["cs-method"]} {value(path)} HTTP/1.1" '
            f'{event.get("sc-status", "200")} 512 "-" "{value(agent)}"')


def raw(event):
    """(place the log would come from, raw text)"""
    if event["product"] == "windows":
        return "EventChannel", sysmon(event)
    if event["product"] == "linux":
        return "/var/log/audit/audit.log", auditd(event)
    return "/var/log/apache2/access.log", apache(event)
