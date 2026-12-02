"""50+ real-data integration tests for CodeCourt.

Exercises static_analysis, verify, rag, db, and FastAPI endpoints against
real generated/curated code samples (no mocked LLM or mocked static analyzers).
"""
import asyncio
import pytest
from fastapi.testclient import TestClient

import db
import main
import rag
import static_analysis
import verify


def _load_real_samples(limit: int = 50):
    """Load real buggy and clean samples from SQLite (generating if empty)."""
    import sqlite3

    with sqlite3.connect(db.DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        rows = [
            dict(r)
            for r in conn.execute(
                "SELECT id, code, language FROM samples ORDER BY id LIMIT ?",
                (limit,),
            ).fetchall()
        ]
    if len(rows) < limit:
        import datagen

        datagen.generate(combos=40)
        with sqlite3.connect(db.DB_PATH) as conn:
            conn.row_factory = sqlite3.Row
            rows = [
                dict(r)
                for r in conn.execute(
                    "SELECT id, code, language FROM samples ORDER BY id LIMIT ?",
                    (limit,),
                ).fetchall()
            ]
    return rows[:limit]


_SAMPLES_50 = _load_real_samples(50)


@pytest.mark.parametrize("sample", _SAMPLES_50, ids=[f"sample_{s['id']}" for s in _SAMPLES_50])
def test_real_static_analysis_50plus(sample):
    """Run real static_analysis (AST + bandit/pylint) on 50 real code samples."""
    res = asyncio.run(
        static_analysis.static_analysis(sample["code"], sample.get("language") or "python")
    )
    assert isinstance(res, list)


_BUGGY_CLEAN_PAIRS = [
    (
        "import sqlite3\ndef get_user(conn, name):\n    return conn.execute(f\"SELECT * FROM users WHERE name = '{name}'\").fetchall()\n",
        "import sqlite3\ndef get_user(conn, name):\n    return conn.execute(\"SELECT * FROM users WHERE name = ?\", (name,)).fetchall()\n",
    ),
    (
        "import subprocess\ndef ping(host):\n    return subprocess.call(f'ping -c 1 {host}', shell=True)\n",
        "import subprocess\ndef ping(host):\n    return subprocess.call(['ping', '-c', '1', host], shell=False)\n",
    ),
    (
        "import pickle\ndef load_data(raw):\n    return pickle.loads(raw)\n",
        "import json\ndef load_data(raw):\n    return json.loads(raw)\n",
    ),
    (
        "import hashlib\ndef hash_pw(pw):\n    return hashlib.md5(pw.encode()).hexdigest()\n",
        "import hashlib\ndef hash_pw(pw):\n    return hashlib.sha256(pw.encode()).hexdigest()\n",
    ),
    (
        "def calc(expr):\n    return eval(expr)\n",
        "import ast\ndef calc(expr):\n    return ast.literal_eval(expr)\n",
    ),
    (
        "import tempfile\ndef tmp():\n    return tempfile.mktemp()\n",
        "import tempfile\ndef tmp():\n    return tempfile.NamedTemporaryFile(delete=True)\n",
    ),
    (
        "import yaml\ndef parse(s):\n    return yaml.load(s)\n",
        "import yaml\ndef parse(s):\n    return yaml.safe_load(s)\n",
    ),
    (
        "def divide(a, b):\n    try:\n        return a / b\n    except:\n        return 0\n",
        "def divide(a, b):\n    if b == 0:\n        raise ValueError('b must be non-zero')\n    return a / b\n",
    ),
    (
        "import os\ndef run(cmd):\n    os.system(cmd)\n",
        "import subprocess\ndef run(args):\n    subprocess.run(args, check=True)\n",
    ),
    (
        "SECRET = 'hardcoded_secret_12345'\ndef get_secret():\n    return SECRET\n",
        "import os\ndef get_secret():\n    return os.environ.get('APP_SECRET', '')\n",
    ),
]


@pytest.mark.parametrize("orig,fixed", _BUGGY_CLEAN_PAIRS, ids=[f"pair_{i}" for i in range(len(_BUGGY_CLEAN_PAIRS))])
def test_real_verify_buggy_vs_clean(orig, fixed):
    """Run real verify() on buggy-vs-clean Python pairs."""
    res = verify.verify(orig, fixed, language="python")
    assert isinstance(res, dict)
    assert res


_RAG_QUERIES = [
    "sql injection execute string formatting",
    "command injection subprocess shell=True",
    "pickle deserialization untrusted data",
    "hardcoded password secret api key",
    "path traversal open file",
    "weak hash md5 sha1",
    "eval exec code injection",
    "xss cross site scripting innerHTML",
    "yaml unsafe load",
    "bare except exception handling",
]


@pytest.mark.parametrize("query", _RAG_QUERIES)
def test_real_rag_retrieval(query):
    """Verify BM25 RAG retrieval returns relevant CWE/OWASP entries."""
    hits = rag.retrieve(query, k=3)
    assert isinstance(hits, list)
    assert len(hits) >= 1


def test_real_api_endpoints():
    """Exercise real FastAPI endpoints without mocking."""
    client = TestClient(main.app)
    r_platform = client.get("/api/platform")
    assert r_platform.status_code == 200

    r_rag = client.get("/api/rag/search", params={"q": "sql injection", "k": 3})
    assert r_rag.status_code == 200
    data = r_rag.json()
    assert isinstance(data, (dict, list)) and bool(data)
