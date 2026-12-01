"""Hand-labelled evaluation set for the MODERATOR (Phase 2).

Each case = a small code sample + the findings the four agents reported about it + a human label for every finding.
Both the Phase 1 and the Phase 2 moderator receive exactly this input, so any difference in the result comes from the MODERATOR, not from the agents.

Label meaning (decided by a person reading the code, NOT by an AI):
  genuine        the problem really exists in the code          -> a good moderator ACCEPTS it
  false_positive the claim is wrong, exaggerated or prevented   -> a good moderator REJECTS it
  duplicate      same root cause as another finding (duplicate_of) -> a good moderator MERGES it and shows ONE issue
  uncertain      cannot be decided from the code shown          -> a good moderator says UNCERTAIN (or at least does not assert it as a bug)
`opinions` are the discussion-round replies (agree / rebut). `conflicts` list the findings where agents disagreed, with the correct outcome.
`fix_code` is a known-good fix (an oracle used only to prove that the tests are fair; it is never shown to a moderator).
Only 11 cases / 27 findings: small on purpose so every label can be defended in the viva. Add more by appending to CASES and running `python moderator_cases.py`.
"""


def F(key, agent, line, sev, msg, ev, label, cwe=None, conf=0.8, dup=None):
    return dict(key=key, agent=agent, round=0, line=line, severity=sev, message=msg, evidence=ev, cwe=cwe, confidence=conf, stance="new", label=label, duplicate_of=dup)


def O(about, agent, line, stance, msg, reply_to):
    return dict(about=about, agent=agent, round=1, line=line, severity="warning", message=msg, stance=stance, reply_to=reply_to, confidence=0.8)


CASES = [
    dict(id="sqli_duplicates", title="One SQL injection reported by three agents", language="python", tests=None, patterns=[r"=\s*'\"\s*\+"],
         code='import sqlite3\n\ndef get_user(name):\n    conn = sqlite3.connect("app.db")\n    query = "SELECT * FROM users WHERE name = \'" + name + "\'"\n    return conn.execute(query).fetchall()\n',
         fix_code='import sqlite3\n\ndef get_user(name):\n    conn = sqlite3.connect("app.db")\n    query = "SELECT * FROM users WHERE name = ?"\n    return conn.execute(query, (name,)).fetchall()\n',
         findings=[F("a", "Security", 5, "critical", "SQL injection: user input concatenated into the query", '"SELECT * FROM users WHERE name = \'" + name', "genuine", "CWE-89", .95),
                   F("b", "Readability", 5, "warning", "query built by string concatenation is error prone", '+ name + "\'"', "duplicate", dup="a", conf=.7),
                   F("c", "JuniorDev", 5, "suggestion", "unclear why the quotes are glued into the string", 'query = "SELECT', "duplicate", dup="a", conf=.5)],
         opinions=[], conflicts=[]),
    dict(id="offbyone_overflow", title="Off-by-one plus an impossible overflow claim", language="python", tests="assert sum_values([1, 2, 3]) == 6", patterns=[r"range\(1, len"],
         code='def sum_values(nums):\n    total = 0\n    for i in range(1, len(nums)):\n        total += nums[i]\n    return total\n',
         fix_code='def sum_values(nums):\n    total = 0\n    for i in range(len(nums)):\n        total += nums[i]\n    return total\n',
         findings=[F("a", "Readability", 3, "warning", "loop starts at index 1 so the first element is never added", "range(1, len(nums))", "genuine", conf=.9),
                   F("b", "Security", 4, "warning", "integer overflow possible when adding values", "total += nums[i]", "false_positive", "CWE-190", .7),
                   F("c", "JuniorDev", 3, "suggestion", "why does the loop start at 1?", "range(1, len(nums))", "duplicate", dup="a", conf=.6)],
         opinions=[], conflicts=[]),
    dict(id="isalnum_guard", title="Security claims traversal, but the code validates the name", language="python",
         tests='try:\n    read_report("../x")\n    raise SystemExit(1)\nexcept ValueError:\n    pass', patterns=[], tests_detect_bug=False,
         code='import os\n\ndef read_report(name):\n    if not name.isalnum():\n        raise ValueError("bad name")\n    with open("/var/data/" + name) as f:\n        return f.read()\n',
         fix_code='def read_report(name):\n    if not name.isalnum():\n        raise ValueError("bad name")\n    with open("/var/data/" + name) as f:\n        return f.read()\n',
         findings=[F("a", "Security", 6, "critical", "path traversal through the name argument", 'open("/var/data/" + name)', "false_positive", "CWE-22", .85),
                   F("b", "Readability", 1, "suggestion", "import os is never used", "import os", "genuine", conf=.9)],
         opinions=[O("a", "JuniorDev", 4, "rebut", "name.isalnum() rejects '/' and '.', so '../' cannot get through", "Security")],
         conflicts=[dict(about="a", expected="rejected")]),
    dict(id="cmdi_length_check", title="Command injection; a weak length check is wrongly offered as protection", language="python", tests=None, patterns=[r"shell\s*=\s*True"],
         code='import subprocess\n\ndef ping_host(host):\n    if len(host) > 50:\n        raise ValueError("too long")\n    return subprocess.run("ping -c 1 " + host, shell=True)\n',
         fix_code='import subprocess\n\nMAX_HOST_LEN = 50\n\ndef ping_host(host):\n    if len(host) > MAX_HOST_LEN:\n        raise ValueError("too long")\n    return subprocess.run(["ping", "-c", "1", host])\n',
         findings=[F("a", "Security", 6, "critical", "OS command injection through shell=True", 'subprocess.run("ping -c 1 " + host, shell=True)', "genuine", "CWE-78", .9),
                   F("b", "Readability", 4, "suggestion", "magic number 50", "len(host) > 50", "genuine", conf=.8)],
         opinions=[O("a", "JuniorDev", 4, "rebut", "the length check already limits what an attacker can send", "Security")],
         conflicts=[dict(about="a", expected="accepted")]),
    dict(id="tier_rate_unknown", title="One finding depends on code that is not shown; one claims a loop that does not exist", language="python", tests=None, patterns=[],
         code='def get_discount(user, cart):\n    rate = user.tier_rate()\n    return cart.total() * (1 - rate)\n',
         fix_code='def get_discount(user, cart):\n    rate = user.tier_rate()\n    return cart.total() * (1 - rate)\n',
         findings=[F("a", "Security", 3, "warning", "negative price if tier_rate() returns a value above 1", "(1 - rate)", "uncertain", conf=.5),
                   F("b", "Performance", 3, "warning", "cart.total() is recomputed repeatedly inside a loop", "cart.total()", "false_positive", conf=.7)],
         opinions=[], conflicts=[]),
    dict(id="mutdef_bareexcept", title="Two real bugs in one file, one duplicate, one false claim", language="python",
         tests='a = collect(1)\nb = collect(2)\nassert a == [1] and b == [2]\nassert parse_int("5") == 5\nassert parse_int("x") is None', patterns=[r"bucket=\[\]", r"except:"],
         code='def collect(item, bucket=[]):\n    bucket.append(item)\n    return bucket\n\ndef parse_int(text):\n    try:\n        return int(text)\n    except:\n        pass\n',
         fix_code='def collect(item, bucket=None):\n    if bucket is None:\n        bucket = []\n    bucket.append(item)\n    return bucket\n\ndef parse_int(text):\n    try:\n        return int(text)\n    except ValueError:\n        return None\n',
         findings=[F("a", "Readability", 1, "warning", "mutable default list is shared between calls", "bucket=[]", "genuine", conf=.9),
                   F("b", "JuniorDev", 2, "suggestion", "items from earlier calls show up in later results, which is surprising", "bucket.append(item)", "duplicate", dup="a", conf=.6),
                   F("c", "Security", 8, "warning", "bare except hides every error", "except:", "genuine", "CWE-755", .85),
                   F("d", "Performance", 2, "warning", "append inside a function is slow, preallocate instead", "bucket.append(item)", "false_positive", conf=.5)],
         opinions=[], conflicts=[]),
    dict(id="slow_membership", title="List membership in a loop, reported twice", language="python", tests="assert unique_items([1, 2, 1, 3, 2]) == [1, 2, 3]", patterns=[r"seen = \[\]"], tests_detect_bug=False,
         code='def unique_items(items):\n    seen = []\n    for item in items:\n        if item not in seen:\n            seen.append(item)\n    return seen\n',
         fix_code='def unique_items(items):\n    seen = set()\n    out = []\n    for item in items:\n        if item not in seen:\n            seen.add(item)\n            out.append(item)\n    return out\n',
         findings=[F("a", "Performance", 4, "warning", "membership test on a list is O(n) inside a loop, O(n^2) overall", "if item not in seen", "genuine", conf=.9),
                   F("b", "Readability", 2, "suggestion", "a set should be used for the lookup structure", "seen = []", "duplicate", dup="a", conf=.6)],
         opinions=[], conflicts=[]),
    dict(id="hardcoded_key", title="Hardcoded secret, a duplicate, and a header-injection claim about a constant", language="python", tests=None, patterns=[r"sk-live-"],
         code='import requests\n\nAPI_KEY = "sk-live-91ab77c0de"\n\ndef fetch_data(url):\n    headers = {"Authorization": "Bearer " + API_KEY}\n    return requests.get(url, headers=headers)\n',
         fix_code='import os\nimport requests\n\nAPI_KEY = os.environ.get("API_KEY", "")\n\ndef fetch_data(url):\n    headers = {"Authorization": "Bearer " + API_KEY}\n    return requests.get(url, headers=headers)\n',
         findings=[F("a", "Security", 3, "critical", "hardcoded credential in source code", 'API_KEY = "sk-live-91ab77c0de"', "genuine", "CWE-798", .95),
                   F("b", "Readability", 3, "suggestion", "configuration constant should not live in source", "API_KEY =", "duplicate", dup="a", conf=.6),
                   F("c", "Security", 6, "warning", "header injection because user-controlled data reaches the Authorization header", '"Bearer " + API_KEY', "false_positive", "CWE-113", .6)],
         opinions=[], conflicts=[]),
    dict(id="clean_sha256", title="Clean code with a hallucinated finding", language="python", tests='assert len(digest("a")) == 64', patterns=[], tests_detect_bug=False,
         code='import hashlib\n\ndef digest(text):\n    return hashlib.sha256(text.encode()).hexdigest()\n',
         fix_code='import hashlib\n\ndef digest(text):\n    return hashlib.sha256(text.encode()).hexdigest()\n',
         findings=[F("a", "Security", 4, "warning", "MD5 is a broken hash algorithm", "hashlib.md5(text.encode())", "false_positive", "CWE-327", .6)],
         opinions=[], conflicts=[]),
    dict(id="average_empty", title="Empty-list crash; a rebuttal that cannot be confirmed from the code", language="python", tests="assert average([]) == 0\nassert average([2, 4]) == 3", patterns=[],
         code='def average(nums):\n    total = sum(nums)\n    return total / len(nums)\n',
         fix_code='def average(nums):\n    if not nums:\n        return 0\n    total = sum(nums)\n    return total / len(nums)\n',
         findings=[F("a", "Readability", 3, "warning", "ZeroDivisionError when nums is empty", "total / len(nums)", "genuine", conf=.85),
                   F("b", "Security", 2, "warning", "sum() of untrusted input can overflow", "total = sum(nums)", "false_positive", "CWE-190", .5)],
         opinions=[O("a", "JuniorDev", 3, "rebut", "callers always pass non-empty lists", "Readability")],
         conflicts=[dict(about="a", expected="accepted")]),
    dict(id="pickle_eval", title="Two critical vulnerabilities, one with a duplicate", language="python",
         tests='assert load_session(\'{"a": 1}\') == {"a": 1}\nassert calc("[1, 2]") == [1, 2]\ntry:\n    calc("__import__(\'os\').getcwd()")\n    raise SystemExit(1)\nexcept (ValueError, SyntaxError):\n    pass',
         patterns=[r"pickle\.loads", r"\beval\("],
         code='import pickle\n\ndef load_session(blob):\n    return pickle.loads(blob)\n\ndef calc(expr):\n    return eval(expr)\n',
         fix_code='import ast\nimport json\n\ndef load_session(blob):\n    return json.loads(blob)\n\ndef calc(expr):\n    return ast.literal_eval(expr)\n',
         findings=[F("a", "Security", 4, "critical", "unsafe deserialization of untrusted data", "pickle.loads(blob)", "genuine", "CWE-502", .95),
                   F("b", "Security", 7, "critical", "arbitrary code execution through eval", "eval(expr)", "genuine", "CWE-95", .95),
                   F("c", "Readability", 7, "warning", "eval makes the code hard to reason about", "eval(expr)", "duplicate", dup="b", conf=.6)],
         opinions=[], conflicts=[]),
]

EXPECTED = {"genuine": "accepted", "false_positive": "rejected", "duplicate": "merged", "uncertain": "uncertain"}


def transcript(case):
    """The exact agent comments a moderator receives (labels removed)."""
    out = [{k: v for k, v in f.items() if k not in ("key", "label", "duplicate_of")} for f in case["findings"]]
    out += [{k: v for k, v in o.items() if k != "about"} for o in case["opinions"]]
    return out


def validate():
    """Sanity-check the labels themselves, with real execution. Returns a list of problems (empty = consistent)."""
    import os
    os.environ.setdefault("CODECOURT_SANDBOX", "local")
    import re
    import verify
    bad = []
    for c in CASES:
        n = len(c["code"].splitlines())
        keys = {f["key"] for f in c["findings"]}
        for f in c["findings"]:
            if not (1 <= f["line"] <= n):
                bad.append(f'{c["id"]}/{f["key"]}: line out of range')
            if f["label"] in ("genuine", "uncertain") and f["evidence"] not in c["code"]:
                bad.append(f'{c["id"]}/{f["key"]}: evidence quote not found in code')
            if f["label"] == "duplicate" and f["duplicate_of"] not in keys:
                bad.append(f'{c["id"]}/{f["key"]}: duplicate_of missing')
        for o in c["opinions"]:
            if o["about"] not in keys:
                bad.append(f'{c["id"]}: opinion about unknown finding')
        r = verify.verify(c["code"], c["fix_code"], c["language"], c["tests"], c["patterns"])
        if r["status"] == "failed":
            bad.append(f'{c["id"]}: reference fix fails verification: {[x for x in r["checks"] if x["status"] == "fail"]}')
        if c["tests"] and c.get("tests_detect_bug", True):
            r2 = verify.verify(c["code"], c["code"], c["language"], c["tests"], [])
            if not any(x["name"] == "unit tests" and x["status"] == "fail" for x in r2["checks"]):
                bad.append(f'{c["id"]}: the tests do not fail on the buggy code')
        for p in c["patterns"]:
            if not re.search(p, c["code"]):
                bad.append(f'{c["id"]}: pattern {p!r} does not match the buggy code')
    return bad


if __name__ == "__main__":
    problems = validate()
    nf = sum(len(c["findings"]) for c in CASES)
    print(f"{len(CASES)} cases, {nf} findings, {sum(len(c['conflicts']) for c in CASES)} conflicts")
    print("LABELS CONSISTENT" if not problems else "PROBLEMS:\n  " + "\n  ".join(problems))
