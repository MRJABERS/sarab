"""
Turns Sarab's made-up events into Elastic Common Schema (ECS) documents, the shape that
Elastic Defend and Elastic's detection rules expect. Nothing is cleaned: hidden characters stay.
"""
import shlex

TIME = "2026-12-28T06:00:00.000Z"


def windows_args(command):
    """Splits a Windows command line the way Windows does for simple cases: spaces, and "quoted parts"."""
    args, current, quoted, started = [], [], False, False
    for ch in command:
        if ch == '"':
            quoted, started = not quoted, True
        elif ch in " \t" and not quoted:
            if started:
                args.append("".join(current))
            current, started = [], False
        else:
            current.append(ch)
            started = True
    if started:
        args.append("".join(current))
    return args


def base_name(path):
    return path.replace("/", "\\").rsplit("\\", 1)[-1]


def document(event):
    os_type = event["product"] or "linux"
    doc = {"@timestamp": TIME, "event": {"kind": "event"}, "host": {"name": "lab-pc", "os": {"type": os_type}}}
    if "User" in event:
        domain, _, name = event["User"].rpartition("\\")
        doc["user"] = {"name": name, **({"domain": domain} if domain else {})}
    category = event["category"]
    if category == "process_creation":
        command = event["CommandLine"]
        if os_type == "windows":
            args = windows_args(command)
        else:
            try:
                args = shlex.split(command)
            except ValueError:
                args = command.split(" ")
        doc["event"] |= {"category": ["process"], "type": ["start"], "action": "start"}
        doc["process"] = {"name": base_name(event["Image"]), "executable": event["Image"], "command_line": command,
                          "args": args, "args_count": len(args),
                          "parent": {"name": base_name(event["ParentImage"]), "executable": event["ParentImage"]}}
        if "OriginalFileName" in event:
            doc["process"]["pe"] = {"original_file_name": event["OriginalFileName"]}
    elif category == "file_event":
        name = base_name(event["TargetFilename"])
        doc["event"] |= {"category": ["file"], "type": ["creation"], "action": "creation"}
        doc["file"] = {"path": event["TargetFilename"], "name": name, "extension": name.rpartition(".")[2].lower()}
        doc["process"] = {"name": base_name(event["Image"]), "executable": event["Image"]}
    else:                                               # webserver or proxy
        doc["event"] |= {"category": ["web", "network"], "type": ["access"]}
        if "c-uri" in event:
            full = event["c-uri"]
            domain, _, path = full.split("://", 1)[-1].partition("/")
            doc["url"] = {"full": full, "original": full, "domain": domain, "path": "/" + path}
            agent = event["c-useragent"]
        else:
            original = event["cs-uri-query"]
            path, _, query = original.partition("?")
            doc["url"] = {"original": original, "path": path, **({"query": query} if query else {})}
            agent = event["cs-user-agent"]
            doc["http"] = {"response": {"status_code": int(event.get("sc-status", 200))}}
        doc["http"] = doc.get("http", {}) | {"request": {"method": event["cs-method"]}}
        doc["user_agent"] = {"original": agent}
    return doc
