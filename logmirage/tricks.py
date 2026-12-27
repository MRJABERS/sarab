"""
The six tricks. Each one is a pair of made-up log events: the same action written plainly, and
written with the trick. Comparing the two shows exactly which detections the trick breaks.

These are only log lines. Nothing here runs a program or touches a file.
"""
from dataclasses import dataclass

DOWNLOADS = "C:\\Users\\huda\\Downloads\\"
TEMP = "C:\\Users\\huda\\AppData\\Local\\Temp\\"


@dataclass(frozen=True)
class Trick:
    id: str
    name: str
    how: str            # how it works, in simple words
    show: str           # the part of the event worth looking at
    plain: dict
    tricked: dict
    fix: str


def process(image, command=None, parent="C:\\Windows\\explorer.exe", **extra):
    return {"category": "process_creation", "Image": image, "CommandLine": command or f'"{image}"',
            "ParentImage": parent, "User": "LAB\\huda", **extra}


TRICKS = [
    Trick("reversed-name", "Reversed file name",
          "One hidden character (U+202E) makes the letters after it display backwards, so a program "
          "looks like a PDF. This trick is old and well known. It is here as the baseline.",
          "invoice\u202efdp.exe",
          process(DOWNLOADS + "invoice.pdf.exe"),
          process(DOWNLOADS + "invoice\u202efdp.exe"),
          "direction_control_in_program_name.yml"),
    Trick("arabic-direction", "Arabic direction marks",
          "Gets a similar result without U+202E. Two marks used in normal Arabic typing (U+2067 and "
          "U+200F) move the real ending, .exe, to the front, so the name appears to end in .pdf.",
          "\u2067invoice.pdf\u200f.exe",
          process(DOWNLOADS + "invoice.pdf.exe"),
          process(DOWNLOADS + "\u2067invoice.pdf\u200f.exe"),
          "direction_control_in_program_name.yml"),
    Trick("swapped-folders", "Swapped folders",
          "No hidden characters at all. Two Arabic names side by side are drawn right to left, so the "
          "source and destination of a copy appear swapped to someone reading the command left to "
          "right. Here an empty folder is mirrored over the payroll folder, which wipes it.",
          "robocopy \u0627\u0644\u0641\u0627\u0631\u063a \u0627\u0644\u0631\u0648\u0627\u062a\u0628 /MIR",
          process("C:\\Windows\\System32\\Robocopy.exe", "robocopy Empty Payroll /MIR",
                  "C:\\Windows\\System32\\cmd.exe", OriginalFileName="robocopy.exe"),
          process("C:\\Windows\\System32\\Robocopy.exe",
                  "robocopy \u0627\u0644\u0641\u0627\u0631\u063a \u0627\u0644\u0631\u0648\u0627\u062a\u0628 /MIR",
                  "C:\\Windows\\System32\\cmd.exe", OriginalFileName="robocopy.exe"),
          ""),
    Trick("hidden-joiner", "Hidden joiner in a tool name",
          "U+200C is a normal part of Persian and some Arabic typing and has no width. Put inside a "
          "tool's name, it looks the same but no longer matches a rule that searches for the name. This "
          "only beats checks on the name: if the attacker also types Mimikatz's usual commands, the "
          "public rule still catches them.",
          "mimi\u200ckatz.exe",
          process(TEMP + "mimikatz.exe", "mimikatz.exe", "C:\\Windows\\System32\\cmd.exe"),
          process(TEMP + "mimi\u200ckatz.exe", "mimi\u200ckatz.exe", "C:\\Windows\\System32\\cmd.exe"),
          "hidden_character_inside_latin_word.yml"),
    Trick("digit-lookalike", "Arabic digit as a letter",
          "The Arabic digit five (U+0665) is a small circle, close to the letter o. It can stand in "
          "for that letter in the name of a trusted Windows program.",
          "svch\u0665st.exe",
          process(TEMP + "svchost.exe"),
          process(TEMP + "svch\u0665st.exe"),
          "arabic_digit_inside_latin_word.yml"),
    Trick("arabic-port", "Port number in Arabic digits",
          "Some programs, including anything that uses Python's int(), read Arabic digits as normal "
          "numbers. A rule that searches for 4444 does not.",
          "python client.py --port \u0664\u0664\u0664\u0664",
          process("C:\\Python312\\python.exe", "python client.py --port 4444",
                  "C:\\Windows\\System32\\cmd.exe"),
          process("C:\\Python312\\python.exe", "python client.py --port \u0664\u0664\u0664\u0664",
                  "C:\\Windows\\System32\\cmd.exe"),
          "arabic_digits_as_port.yml"),
]
