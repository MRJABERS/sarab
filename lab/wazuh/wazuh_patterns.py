"""
Sarab's 12 rules, written for Wazuh 5. Tested in the lab on 28 Dec 2026, Wazuh's |re
patterns do not support (?i), \\s, or escapes such as \\. \\[ \\x1b, so these use
[.] [ \\t] [pP] and the real characters instead. Wazuh also checks each pattern with Java,
which rejects [[], so the terminal-code rule uses . after the escape character.
A pattern with / in it never matched, so "://" is written ":.." and the web address and
Linux script rules cannot stop at a slash: they look at the whole address or path. Each pattern starts and ends with .*
so it works whether Wazuh matches the whole value or part of it.
"""
DIRECTION = "\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069"
HIDDEN = "\u00ad\u200b-\u200d\u2060\ufeff"
ARABIC_DIGITS = "\u0660-\u0669\u06f0-\u06f9"


def anycase(word):
    return "".join(f"[{c.lower()}{c.upper()}]" if c.isalpha() else c for c in word)


# Sarab rule file: (Wazuh field, pattern)
PATTERNS = {
    "direction_control_in_program_name.yml": ("process.name", f".*[{DIRECTION}].*"),
    "hidden_character_inside_latin_word.yml": ("process.command_line", f".*[A-Za-z][{HIDDEN}]+[A-Za-z].*"),
    "arabic_digit_inside_latin_word.yml": ("process.command_line", f".*[A-Za-z][{ARABIC_DIGITS}]+[A-Za-z].*"),
    "arabic_mark_inside_latin_word.yml": ("process.command_line", ".*[A-Za-z][\u0640\u064b-\u065f\u0670]+[A-Za-z].*"),
    "arabic_digits_as_port.yml": (
        "process.command_line",
        f".*[ \t]--?({anycase('local')}|{anycase('remote')}|[lLrR])?-?[pP]({anycase('ort')})?[ =:]?"
        f"[{ARABIC_DIGITS}]{{2,5}}([ \t].*)?"),
    "long_dash_in_powershell.yml": (
        "process.command_line", f".*({anycase('powershell')}|{anycase('pwsh')}).*[ \t][\u2013-\u2015][A-Za-z].*"),
    "blank_padding_before_file_ending.yml": ("process.name", ".*[\u3164\u2800\uffa0\u115f\u1160]{2,}[.][A-Za-z0-9]+"),
    "wide_characters_in_web_address.yml": ("process.command_line",
                                           f".*{anycase('http')}[sS]?:..[^ \t]*[\uff01-\uff5e].*"),
    "terminal_codes_in_command.yml": (
        "process.command_line", ".*\u001b.[0-9;]*[A-HJKSTfsu].*|.*\u001b.([0-9;]*;)?8m.*"),
    "direction_control_in_linux_script.yml": (
        "process.command_line", f".*[{DIRECTION}][^ \t]*[.](sh|py|pl|elf|run|bin)([ \t].*)?"),
    "hidden_character_in_user_agent.yml": ("user_agent.original", f".*[{HIDDEN}{DIRECTION}].*"),
    "coded_direction_control_in_web_address.yml": ("url.original", ".*%[eE]2%80%[aA][dDeE].*"),
}
