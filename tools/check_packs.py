"""
Runs every pattern of the ready-made rule packs in the regex engine its product uses, against Sarab's tricks,
their 4,535 variants and thousands of harmless events in Arabic, Persian, Urdu, English and other languages.

    python tools/check_packs.py                 every pack
    python tools/check_packs.py qradar splunk   only these

  defender, sentinel-web, cortex   RE2, with the google-re2 package
  qradar                           Java, needs java 11 or newer
  splunk                           PCRE, through grep -P (GNU grep; on Windows the one that comes with Git)
  elastic-eql, elastic-lucene      Python's regex on the whole value; lab/elastic/packs.py runs the real Elasticsearch

First every query is compared with the only forms its product should get (see FORMS): the table, the field names, the
quotes, the escapes and the length. A pack that does not fit is refused before any pattern runs.

This cannot check that your own logs use these field names: only a search in the product itself can do that.
"""
import base64
import os
import re
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tools")]

# Query field -> Sarab's field. "Process Name" is the file name of Image.
FIELD = {"CommandLine": "CommandLine", "ProcessCommandLine": "CommandLine", "Command": "CommandLine",
         "process.command_line": "CommandLine", "Image": "Image", "FolderPath": "Image", "Process Path": "Image",
         "action_process_image_command_line": "CommandLine", "action_process_image_path": "Image",
         "process.executable": "Image", "Process Name": "Image:name",
         "http_user_agent": "agent", "HttpUserAgent": "agent", "User Agent": "agent", "user_agent.original": "agent",
         "cs-user-agent": "agent", "url": "uri", "Url": "uri", "URL": "uri", "url.original": "uri"}
QUOTED = re.compile(r'"((?:[^"\\]|\\.)*)"')
# The whole query of each pack. Anything else, such as another table or an unknown field, is refused.
# Inside "..." Splunk and Kusto want each \ and " with a \ before it. Cortex reads \ as it is, and has no way to
# write a " that the pattern would also need. AQL writes ' twice.
_DOUBLED = r'"(?:[^"\\\n]|\\["\\])+"'
FORMS = {
    "splunk": rf"(CommandLine|Image|http_user_agent|url)=\*\n\| regex \1={_DOUBLED}",
    "elastic-eql": r"any where (?:process\.(?:command_line|executable)|user_agent\.original|url\.original) regex "
                   + _DOUBLED,
    "elastic-lucene": r"(?:process\.(?:command_line|executable)|user_agent\.original|url\.original):"
                      r"/(?:[^/\\\n]|\\[^\n])+/",
    "defender": rf"DeviceProcessEvents\n\| where (?:ProcessCommandLine|FolderPath) matches regex {_DOUBLED}",
    "sentinel-web": rf"_Im_WebSession\(\)\n\| where (?:HttpUserAgent|Url) matches regex {_DOUBLED}",
    "cortex": r"config case_sensitive = false \| preset=xdr_process \| filter \(event_type = ENUM\.PROCESS and "
              r"event_sub_type = ENUM\.PROCESS_START\) and \(agent_os_type = ENUM\.AGENT_OS_(?:WINDOWS|LINUX) and "
              r'action_process_image_(?:command_line|path) ~= "[^"\n]*[^"\\\n]"\)',
    "qradar": r"SELECT \* FROM events WHERE (?:devicetype=1[12] AND )?(?:{one}|\({one} OR {one}\))".replace(
        "{one}", r'(?:Command|URL|"User Agent"|"Process Path"|"Process Name") MATCHES \'(?:[^\'\n]|\'\')+\'')}
LONGEST = {"elastic-eql": 1000, "elastic-lucene": 1000}        # index.max_regex_length in Elasticsearch
SENTINEL_LONGEST = 10_000                                      # a whole query in an analytics rule
NOT_EVERYWHERE = re.compile(r"\(\?(?:=|!|<|>|P=)|\\[1-9]|[*+?}]\+")   # RE2 and Lucene have none of these
# False alarms that a single pattern cannot avoid. The scanner does not have them.
KNOWN = {"direction_control_in_program_name.yml": lambda e: True,      # a mark that changes nothing you see
         "arabic_digits_as_port.yml": lambda e: re.match(r"(mkdir|cp) -p ", e.get("CommandLine", ""))}
JAVA = """
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.regex.*;
public class Match {
    static String text(String coded) { return new String(Base64.getDecoder().decode(coded), StandardCharsets.UTF_8); }
    public static void main(String[] a) throws Exception {
        List<String> lines = Files.readAllLines(Path.of(a[0]));
        Pattern p = Pattern.compile(text(lines.get(0).substring(1)));
        for (int i = 1; i < lines.size(); i++)
        {
            String line = text(lines.get(i).substring(1));
            boolean found = p.matcher(line).find();
            // see build_rule_packs.py: it is not known which of the two QRadar does, so both must agree
            if (found != p.matcher(line).matches()) throw new Exception("find() and matches() differ: " + i);
            if (found) System.out.println(i - 1);
        }
    }
}
"""


def unquote(text):
    return re.sub(r"\\(.)", r"\1", text)


def parts(target, query):
    """[(field, pattern, whole value)] from one query, the way the product reads its own text."""
    if target == "splunk":
        m = re.search(r'\| regex (\S+)=' + QUOTED.pattern + r'$', query)
        return [(m[1], unquote(m[2]), False)]
    if target in ("defender", "sentinel-web"):
        m = re.search(r'where (\S+) matches regex ' + QUOTED.pattern + r'$', query)
        return [(m[1], unquote(m[2]), False)]
    if target == "cortex":
        m = re.search(r'(\w+) ~= "([^"]*)"\)$', query, re.S)               # taken as it is: XQL has no escapes here
        return [(m[1], m[2], False)]
    if target == "qradar":
        return [(f.strip('"'), p.replace("''", "'"), False)
                for f, p in re.findall(r"(\"[^\"]+\"|\w+) MATCHES '((?:[^']|'')*)'", query)]
    if target == "elastic-eql":
        m = re.match(r'^any where `?([\w.\-]+)`? regex ' + QUOTED.pattern + r'$', query, re.S)
        return [(m[1], unquote(m[2]), True)]
    m = re.match(r'^([\w.\-]+):/(.*)/$', query, re.S)                     # elastic-lucene
    return [(m[1], m[2].replace("\\/", "/"), True)]


def problems(target, query):
    """What is wrong with how a query is written: a list of sentences, empty if nothing is."""
    if not re.fullmatch(FORMS[target], query):
        return ["the query is not written in a form this product should get"]
    found = []
    for field, pattern, _ in parts(target, query):
        if field not in FIELD:
            found.append(f"unknown field {field}")
        if len(pattern) > LONGEST.get(target, SENTINEL_LONGEST):
            found.append(f"the pattern has {len(pattern)} characters, more than this product takes")
        if m := NOT_EVERYWHERE.search(re.sub(r"\[(?:[^\]\\]|\\.)*\]", "[]", pattern)):
            found.append(f"{m[0]} does not work in every product")
    return found


def value(event, field):
    name = FIELD[field]
    if name == "agent":
        return event.get("cs-user-agent", event.get("c-useragent"))
    if name == "uri":
        return event.get("c-uri", event.get("cs-uri-query"))
    if name == "Image:name":
        return event.get("Image", "").replace("/", "\\").rsplit("\\", 1)[-1] or None
    return event.get(name)


def run_python(pattern, texts, whole):
    # Python has no \\x{202E}: the character itself means the same
    find = re.compile(re.sub(r"\\x\{([0-9A-F]+)\}", lambda m: chr(int(m[1], 16)), pattern), re.S)
    return {t for t in texts if (find.fullmatch if whole else find.search)(t)}


def run_re2(pattern, texts, _):
    import re2
    find = re2.compile(pattern)
    return {t for t in texts if find.search(t)}


def run_java(pattern, texts, _):
    with tempfile.TemporaryDirectory() as folder:
        code, data = Path(folder, "Match.java"), Path(folder, "data.txt")
        code.write_text(JAVA, encoding="ascii")
        # a letter before each code, so an empty text is not an empty line
        data.write_text("\n".join("=" + base64.b64encode(t.encode()).decode() for t in [pattern, *texts]), "ascii")
        done = subprocess.run(["java", str(code), str(data)], capture_output=True, text=True, check=True)
    return {texts[int(n)] for n in done.stdout.split()}


def grep():
    beside_git = [Path(p).parent.parent / "usr/bin/grep.exe" for p in [shutil.which("git")] if p]
    return next((str(p) for p in beside_git if p.exists()), None) or shutil.which("grep")


def run_pcre(pattern, texts, _):
    with tempfile.TemporaryDirectory() as folder:
        rule = Path(folder, "pattern")
        rule.write_bytes(pattern.encode())
        done = subprocess.run([grep(), "-P", "-z", "-n", "-a", "-f", str(rule)], input="\0".join(texts).encode(),
                              capture_output=True, env={**os.environ, "LC_ALL": "C.UTF-8"})
    if done.returncode > 1:
        raise ValueError(done.stderr.decode("utf-8", "replace"))
    return {texts[int(line.split(b":", 1)[0]) - 1] for line in done.stdout.split(b"\0") if line}


ENGINES = {"defender": run_re2, "sentinel-web": run_re2, "cortex": run_re2, "qradar": run_java, "splunk": run_pcre,
           "elastic-eql": run_python, "elastic-lucene": run_python}


def events():
    """[(kind, the rule that must find it or None, event)]"""
    import benign
    import variants

    from sarab.normal import NORMAL
    from sarab.tricks import TRICKS
    wanted = {t.id: t.fix for t in TRICKS}
    found = [("trick", t.fix, t.tricked) for t in TRICKS]
    found += [("variant", wanted[name], e) for name, make in variants.VARIANTS.items() for e in make()]
    found += [("plain", None, t.plain) for t in TRICKS] + [("normal", None, e) for e in NORMAL]
    found += [("harmless", None, e) for e in variants.normal()]
    return found + [("benign", None, e) for kind in benign.KINDS for e in kind()]


def check(target, everything, engine=None):
    """{"wanted", "missed", "harmless", "known", "alarms"}: numbers and lists for one pack."""
    from sarab import packs
    engine = engine or ENGINES[target]
    jobs = [(rule["file"], *part) for rule in packs.load(target)["rules"] if "query" in rule
            for part in parts(target, rule["query"])]
    texts = {field: sorted({t for _, _, e in everything if (t := value(e, field)) is not None})
             for _, field, _, _ in jobs}
    with ThreadPoolExecutor(4) as pool:                 # Java and grep are programs of their own
        results = list(pool.map(lambda job: engine(job[2], texts[job[1]], job[3]), jobs))
    hits = {}                                           # rule file -> [(query field, texts that match)]
    for (file, field, _, _), found in zip(jobs, results, strict=True):
        hits.setdefault(file, []).append((field, found))
    out = {"wanted": 0, "missed": [], "harmless": 0, "known": 0, "alarms": []}
    for kind, want, event in everything:
        fired = [f for f, found in hits.items() if any(value(event, field) in texts for field, texts in found)]
        if want:
            if want in hits:                            # the pack may lack a rule: see test_known_gaps_only
                out["wanted"] += 1
                if want not in fired:
                    out["missed"].append((kind, want, event))
            continue
        out["harmless"] += 1
        known = [f for f in fired if f in KNOWN and KNOWN[f](event)]
        out["known"] += bool(known)
        if fired != known:
            out["alarms"].append((kind, fired, event))
    return out


def main():
    from sarab import packs
    targets = sys.argv[1:] or list(ENGINES)
    if set(targets) - set(ENGINES):
        sys.exit(f"Name one or more of: {', '.join(ENGINES)}")
    everything, bad = events(), 0
    for target in targets:
        wrong = [(rule["file"], text) for rule in packs.load(target)["rules"] if "query" in rule
                 for text in problems(target, rule["query"])]
        for file, text in wrong:
            print(f"{target:15} {file}: {text}")
        if wrong:
            bad += len(wrong)
            continue
        r = check(target, everything)
        print(f"{target:15} {ENGINES[target].__name__[4:]:7} caught {r['wanted'] - len(r['missed'])} of {r['wanted']}, "
              f"{r['harmless']} harmless events: {len(r['alarms'])} unexpected false alarms, "
              f"{r['known']} known ones", flush=True)
        for kind, rule, event in (r["missed"] + r["alarms"])[:10]:
            print(f"    {kind} {rule} {ascii(event)[:200]}")
        bad += len(r["missed"]) + len(r["alarms"])
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
