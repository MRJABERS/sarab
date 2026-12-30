"""Who, where and when: the few fields of a log record that a person asks about first."""
from .display import reveal

# The names that Windows and Sysmon, Elastic, Microsoft Defender, Cortex and web servers use. First match wins.
NAMES = {
    "time": ("UtcTime", "SystemTime", "@timestamp", "TimeCreated", "TimeGenerated", "Timestamp", "_time", "time"),
    "computer": ("Computer", "host.name", "DeviceName", "agent_hostname", "Hostname", "ComputerName"),
    "user": ("User", "user.name", "AccountName", "actor_effective_username", "TargetUserName", "SubjectUserName"),
    "program": ("Image", "process.executable", "NewProcessName", "FolderPath", "action_process_image_path"),
    "parent": ("ParentImage", "process.parent.executable", "ParentProcessName", "InitiatingProcessFolderPath",
               "actor_process_image_path"),
    "command": ("CommandLine", "process.command_line", "ProcessCommandLine", "action_process_image_command_line"),
    "address": ("c-ip", "source.ip", "SourceIp", "RemoteIP", "DestinationIp"),
}
LONGEST = 500


def about(fields):
    """{"user": "LAB\\\\huda", ...} with only what the record has. Hidden characters are spelled out."""
    lower = {name.lower(): value for name, value in fields.items() if value.strip(" -")}
    out = {}
    for key, names in NAMES.items():
        for name in map(str.lower, names):
            value = lower.get(name) or next((v for k, v in lower.items() if k.endswith("." + name)), None)
            if value:
                out[key] = reveal(value[:LONGEST]) + ("…" if len(value) > LONGEST else "")
                break
    return out
