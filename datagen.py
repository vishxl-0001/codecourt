"""Benchmark dataset generator: bug-injection templates with KNOWN bug lines, plus clean (fixed) twins.

  python datagen.py --generate --combos 20      # ~130 labeled samples (buggy + fixed pairs, some multi-bug files)
  python datagen.py --import-json my_samples.json  # add your own hand-labeled samples
  python datagen.py --stats

Real-bug samples (e.g. from BugsInPy / PySecDB / PyVul) should be added by hand with --import-json,
so the benchmark is not synthetic-only. JSON format: [{"id","code","language","bugs":[{"line":7,"type":"sql_injection"}]}]"""
import argparse
import json
import random

import db

T = []


def t(tid, typ, marker, pattern, bug, fix, variants):
    T.append(dict(id=tid, type=typ, marker=marker, pattern=pattern, bug=bug.strip("\n"), fix=fix.strip("\n"), variants=variants))


t("sqli", "sql_injection", 'query = "SELECT', r"""=\s*'"\s*\+""",
  'import sqlite3\n\ndef {fn}({arg}):\n    conn = sqlite3.connect("app.db")\n    query = "SELECT * FROM users WHERE {col} = \'" + {arg} + "\'"\n    return conn.execute(query).fetchall()',
  'import sqlite3\n\ndef {fn}({arg}):\n    conn = sqlite3.connect("app.db")\n    query = "SELECT * FROM users WHERE {col} = ?"\n    return conn.execute(query, ({arg},)).fetchall()',
  [dict(fn="get_user", arg="name", col="name"), dict(fn="find_account", arg="email", col="email"), dict(fn="lookup_order", arg="order_id", col="order_ref")])
t("cmdi", "command_injection", "os.system", r"os\.system",
  'import os\n\ndef {fn}({arg}):\n    os.system("ping -c 1 " + {arg})',
  'import subprocess\n\ndef {fn}({arg}):\n    subprocess.run(["ping", "-c", "1", {arg}], check=True)',
  [dict(fn="ping_host", arg="host"), dict(fn="check_server", arg="server"), dict(fn="test_link", arg="address")])
t("secret", "hardcoded_secret", 'API_KEY = "sk-live-', r"sk-live-",
  'import requests\n\nAPI_KEY = "sk-live-{secret}"\n\ndef {fn}({arg}):\n    headers = {"Authorization": "Bearer " + API_KEY}\n    return requests.get({arg}, headers=headers)',
  'import os\nimport requests\n\nAPI_KEY = os.environ.get("API_KEY", "")\n\ndef {fn}({arg}):\n    headers = {"Authorization": "Bearer " + API_KEY}\n    return requests.get({arg}, headers=headers)',
  [dict(fn="fetch_data", arg="url", secret="91ab77c0de"), dict(fn="call_service", arg="endpoint", secret="4f2c9d1e7a"), dict(fn="get_report", arg="link", secret="b83e0a55c1")])
t("pickle", "insecure_deserialization", "pickle.loads", r"pickle\.loads",
  'import pickle\n\ndef {fn}({arg}):\n    return pickle.loads({arg})',
  'import json\n\ndef {fn}({arg}):\n    return json.loads({arg})',
  [dict(fn="load_session", arg="blob"), dict(fn="restore_state", arg="data"), dict(fn="read_cache", arg="payload")])
t("eval", "eval_injection", "eval(", r"\beval\(",
  'def {fn}({arg}):\n    return eval({arg})',
  'import ast\n\ndef {fn}({arg}):\n    return ast.literal_eval({arg})',
  [dict(fn="calc", arg="expr"), dict(fn="parse_value", arg="text"), dict(fn="run_formula", arg="formula")])
t("path", "path_traversal", 'open("/var/data/"', r'"/var/data/"\s*\+',
  'def {fn}({arg}):\n    with open("/var/data/" + {arg}) as f:\n        return f.read()',
  'import os\n\ndef {fn}({arg}):\n    safe = os.path.basename({arg})\n    with open(os.path.join("/var/data", safe)) as f:\n        return f.read()',
  [dict(fn="read_report", arg="name"), dict(fn="load_file", arg="filename"), dict(fn="get_doc", arg="doc_id")])
t("md5", "weak_hash", "hashlib.md5", r"md5",
  'import hashlib\n\ndef {fn}({arg}):\n    return hashlib.md5({arg}.encode()).hexdigest()',
  'import hashlib\n\ndef {fn}({arg}):\n    return hashlib.sha256({arg}.encode()).hexdigest()',
  [dict(fn="hash_password", arg="password"), dict(fn="make_token", arg="seed"), dict(fn="digest", arg="text")])
t("yaml", "unsafe_yaml_load", "yaml.load(", r"yaml\.load\(",
  'import yaml\n\ndef {fn}({arg}):\n    return yaml.load({arg})',
  'import yaml\n\ndef {fn}({arg}):\n    return yaml.safe_load({arg})',
  [dict(fn="read_config", arg="text"), dict(fn="parse_settings", arg="raw"), dict(fn="load_rules", arg="content")])
t("member", "slow_membership_check", "if item not in seen", r"seen = \[\]",
  'def {fn}({arg}):\n    seen = []\n    for item in {arg}:\n        if item not in seen:\n            seen.append(item)\n    return seen',
  'def {fn}({arg}):\n    seen = set()\n    out = []\n    for item in {arg}:\n        if item not in seen:\n            seen.add(item)\n            out.append(item)\n    return out',
  [dict(fn="unique_items", arg="items"), dict(fn="dedupe", arg="values"), dict(fn="remove_dupes", arg="records")])
t("off1", "off_by_one", "range(1, len(", r"range\(1, len",
  'def {fn}({arg}):\n    total = 0\n    for i in range(1, len({arg})):\n        total += {arg}[i]\n    return total',
  'def {fn}({arg}):\n    total = 0\n    for i in range(len({arg})):\n        total += {arg}[i]\n    return total',
  [dict(fn="sum_values", arg="nums"), dict(fn="add_all", arg="values"), dict(fn="total_cost", arg="prices")])
t("init0", "wrong_initial_value", "best = 0", r"best = 0",
  'def {fn}({arg}):\n    best = 0\n    for n in {arg}:\n        if n > best:\n            best = n\n    return best',
  'def {fn}({arg}):\n    best = {arg}[0]\n    for n in {arg}:\n        if n > best:\n            best = n\n    return best',
  [dict(fn="find_max", arg="nums"), dict(fn="highest", arg="scores"), dict(fn="top_value", arg="values")])
t("zero", "missing_zero_check", "return total / len(", None,
  'def {fn}({arg}):\n    total = sum({arg})\n    return total / len({arg})',
  'def {fn}({arg}):\n    if not {arg}:\n        return 0\n    total = sum({arg})\n    return total / len({arg})',
  [dict(fn="average", arg="nums"), dict(fn="mean_score", arg="scores"), dict(fn="avg_price", arg="prices")])
t("mutdef", "mutable_default_argument", "bucket=[]", r"bucket=\[\]",
  'def {fn}(item, bucket=[]):\n    bucket.append(item)\n    return bucket',
  'def {fn}(item, bucket=None):\n    if bucket is None:\n        bucket = []\n    bucket.append(item)\n    return bucket',
  [dict(fn="add_item"), dict(fn="collect"), dict(fn="push_value")])
t("leak", "resource_leak", "f = open(", r"f = open\(",
  'def {fn}({arg}):\n    f = open({arg})\n    data = f.read()\n    return data',
  'def {fn}({arg}):\n    with open({arg}) as f:\n        return f.read()',
  [dict(fn="read_text", arg="path"), dict(fn="load_notes", arg="filename"), dict(fn="get_log", arg="log_path")])
t("except", "swallowed_exception", "except:", r"except:",
  'def {fn}({arg}):\n    try:\n        return int({arg})\n    except:\n        pass',
  'def {fn}({arg}):\n    try:\n        return int({arg})\n    except ValueError:\n        return None',
  [dict(fn="parse_int", arg="text"), dict(fn="to_number", arg="raw"), dict(fn="read_count", arg="value")])


def render(tpl, v, which):
    code = tpl[which]
    for k, val in v.items():
        code = code.replace("{" + k + "}", val)
    return code


def find_line(code, marker):
    for i, ln in enumerate(code.splitlines(), 1):
        if marker in ln:
            return i
    raise ValueError("marker not found: " + marker)


# Ground-truth severity per bug family (documented, used for severity-accuracy scoring)
SEVERITY = {"sqli": "critical", "cmdi": "critical", "secret": "critical", "pickle": "critical", "eval": "critical", "path": "critical",
            "yaml": "critical", "md5": "warning", "off1": "warning", "init0": "warning", "zero": "warning", "mutdef": "warning",
            "member": "warning", "leak": "warning", "except": "warning"}

# Ideal moderator wording per bug family (title, explanation, fix): used to build supervised fine-tuning targets
BUG_TEXT = {
    "sqli": ("SQL injection (CWE-89)", "User input is concatenated into the SQL string, so an attacker can change the query.", "Use a parameterized query: pass the value as a bound parameter."),
    "cmdi": ("OS command injection (CWE-78)", "Input is concatenated into a shell command executed by os.system.", "Use subprocess.run with an argument list and no shell."),
    "secret": ("Hardcoded credential (CWE-798)", "A secret key is written in the source code and leaks through version control.", "Read the secret from an environment variable or a secrets manager."),
    "pickle": ("Insecure deserialization (CWE-502)", "pickle.loads on untrusted data can execute arbitrary code.", "Use a safe format such as json.loads."),
    "eval": ("Code injection through eval (CWE-95)", "eval executes arbitrary expressions supplied by the caller.", "Use ast.literal_eval for literals, or a real parser."),
    "path": ("Path traversal (CWE-22)", "A user-controlled name is appended to a directory path, so '../' can escape it.", "Normalize with os.path.basename and join to the base directory."),
    "yaml": ("Unsafe YAML loading (CWE-502)", "yaml.load can construct arbitrary Python objects from untrusted input.", "Use yaml.safe_load."),
    "md5": ("Weak hash algorithm (CWE-327)", "MD5 is broken and unsuitable for security purposes.", "Use hashlib.sha256 (or a password hash such as bcrypt or argon2 for passwords)."),
    "off1": ("Off-by-one error", "The loop starts at index 1 and skips the first element.", "Iterate over range(len(items))."),
    "init0": ("Wrong initial value", "Starting the maximum at 0 gives a wrong answer when all values are negative.", "Initialize with the first element."),
    "zero": ("Missing empty-input check", "Dividing by len() raises ZeroDivisionError for an empty list.", "Return a default value when the input is empty."),
    "mutdef": ("Mutable default argument", "The default list is created once and shared between calls.", "Default to None and create the list inside the function."),
    "member": ("Slow membership test", "Checking 'in' on a list is O(n) inside a loop, making the function O(n squared).", "Track seen items in a set."),
    "leak": ("Resource leak", "The file is opened without a guaranteed close.", "Use a with statement."),
    "except": ("Swallowed exception", "A bare except with pass hides every error, including unrelated bugs.", "Catch the specific exception and handle it explicitly."),
}

# Unit tests (executed in the sandbox AFTER the corrected code). Only families whose behavior can be tested without extra packages.
TESTS = {
    "off1": "assert {fn}([1, 2, 3]) == 6",
    "init0": "assert {fn}([-3, -1, -2]) == -1",
    "zero": "assert {fn}([]) == 0\nassert {fn}([2, 4]) == 3",
    "mutdef": "a = {fn}(1)\nb = {fn}(2)\nassert a == [1] and b == [2]",
    "member": "assert {fn}([1, 2, 1, 3, 2]) == [1, 2, 3]",
    "except": 'assert {fn}("5") == 5\nassert {fn}("x") is None',
    "md5": 'assert len({fn}("a")) in (64, 128)',
    "eval": 'assert {fn}("[1, 2]") == [1, 2]\ntry:\n    {fn}("__import__(\'os\').getcwd()")\n    raise SystemExit(1)\nexcept (ValueError, SyntaxError):\n    pass',
    "pickle": "assert {fn}('{\"a\": 1}') == {\"a\": 1}",
}


def render_tests(tpl, v):
    src = TESTS.get(tpl["id"])
    if not src:
        return None
    for k, val in v.items():
        src = src.replace("{" + k + "}", val)
    return src


VERBS = ["get", "load", "fetch", "read", "find", "check", "parse", "compute", "process", "handle", "resolve", "build", "lookup", "scan", "apply", "prepare"]
NOUNS = ["user", "order", "report", "record", "session", "config", "invoice", "item", "entry", "metric", "ticket", "account", "batch", "token", "profile", "event"]
ARGS = ["data", "value", "item", "name", "text", "payload", "key", "target", "raw", "source", "entry", "query", "content", "label"]
COLS = ["name", "email", "order_ref", "username", "phone", "city", "code", "title"]


def expand(tpl, n, rnd):
    """Up to n DISTINCT variants of a template: the original hand-written ones first, then name changes only (function, argument, column, key).
    The bug itself stays identical, so ground truth stays exact. Variants are therefore diverse in naming, not in bug structure."""
    out, keys = list(tpl["variants"]), set(tpl["variants"][0])
    used = {v.get("fn") for v in out}
    for _ in range(n * 40):
        if len(out) >= n:
            break
        v = {"fn": f"{rnd.choice(VERBS)}_{rnd.choice(NOUNS)}"}
        if v["fn"] in used:
            continue
        if "arg" in keys:
            v["arg"] = rnd.choice([a for a in ARGS if a != v["fn"]])
        if "col" in keys:
            v["col"] = rnd.choice(COLS)
        if "secret" in keys:
            v["secret"] = "".join(rnd.choice("0123456789abcdef") for _ in range(10))
        used.add(v["fn"])
        out.append(v)
    return out[:n]


def generate(combos=20, seed=7, variants=3):
    """Singles: every family x `variants` variants x (buggy, fixed). Combos: two families in one file. Returns the number of samples written.
    variants=3 is the original small set; variants=14 with combos=200 gives about 410 buggy samples (each with a clean twin)."""
    rnd, items, seen = random.Random(seed), [], set()
    for tpl in T:
        tpl["_v"] = expand(tpl, max(variants, 3), random.Random(f"{seed}-{tpl['id']}")) if variants > 3 else tpl["variants"]
    for tpl in T:
        for vi, v in enumerate(tpl["_v"]):
            bug, fix = render(tpl, v, "bug"), render(tpl, v, "fix")
            entry = {"line": find_line(bug, tpl["marker"]), "type": tpl["type"], "pattern": tpl["pattern"], "severity": SEVERITY[tpl["id"]]}
            tests = render_tests(tpl, v)
            items.append(dict(id=f"{tpl['id']}-v{vi}-bug", grp=tpl["id"], code=bug, bugs=[entry], is_clean=False, fix_code=fix, tests=tests))
            items.append(dict(id=f"{tpl['id']}-v{vi}-fix", grp=tpl["id"], code=fix, bugs=[], is_clean=True, fix_code=fix, tests=tests))
            seen.add(bug)
    made, tries = 0, 0
    while made < combos and tries < combos * 6 + 50:
        tries += 1
        a, b = rnd.sample(T, 2)
        va, vb = rnd.choice(a["_v"]), rnd.choice(b["_v"])
        if va.get("fn") == vb.get("fn"):
            continue                                         # two blocks must not define the same function name (the second would overwrite the first)
        bug_a, bug_b = render(a, va, "bug"), render(b, vb, "bug")
        code = bug_a + "\n\n" + bug_b
        if code in seen:
            continue                                         # no duplicate files
        seen.add(code)
        off = bug_a.count("\n") + 2                          # lines before block B (block A + one blank line)
        bugs = [{"line": find_line(bug_a, a["marker"]), "type": a["type"], "pattern": a["pattern"], "severity": SEVERITY[a["id"]]},
                {"line": off + find_line(bug_b, b["marker"]), "type": b["type"], "pattern": b["pattern"], "severity": SEVERITY[b["id"]]}]
        assert marker_at(code, bugs[1]["line"], b["marker"])
        ta, tb = render_tests(a, va), render_tests(b, vb)
        fix = render(a, va, "fix") + "\n\n" + render(b, vb, "fix")
        grp = "+".join(sorted([a["id"], b["id"]]))
        items.append(dict(id=f"combo-{made:04d}-bug", grp=grp, code=code, bugs=bugs, is_clean=False, fix_code=fix, tests=(ta + "\n" + tb) if ta and tb else None))
        items.append(dict(id=f"combo-{made:04d}-fix", grp=grp, code=fix, bugs=[], is_clean=True, fix_code=fix, tests=(ta + "\n" + tb) if ta and tb else None))
        made += 1
    db.add_samples(items)
    db.rescore_all()                                         # keep stored runs consistent with the current ground truth
    return len(items)


def marker_at(code, line, marker):
    return marker in code.splitlines()[line - 1]


def import_json(path):
    items = []
    for s in json.load(open(path, encoding="utf-8")):
        items.append(dict(id=s["id"], grp=s.get("group", s["id"]), code=s["code"], bugs=s.get("bugs", []), is_clean=not s.get("bugs"),
                          language=s.get("language", "python"), source="manual", fix_code=s.get("fix_code"), tests=s.get("tests")))
    db.add_samples(items)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--generate", action="store_true"); ap.add_argument("--combos", type=int, default=20); ap.add_argument("--variants", type=int, default=3)
    ap.add_argument("--import-json"); ap.add_argument("--stats", action="store_true")
    a = ap.parse_args()
    if a.generate:
        print("generated", generate(a.combos, variants=a.variants), "samples")
    if a.import_json:
        import_json(a.import_json); print("imported", a.import_json)
    d = db.dataset_stats()
    print(f"dataset: {d['samples']} samples ({d['buggy']} buggy, {d['clean']} clean), {d['bugs']} labeled bugs")
