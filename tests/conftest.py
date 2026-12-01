import asyncio, os, sys, tempfile, types
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT); sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
_tmp = tempfile.mkdtemp()
os.environ.update(CODECOURT_DB=os.path.join(_tmp, "t.db"), CODECOURT_MODELS=os.path.join(_tmp, "models"), CODECOURT_SANDBOX="local", RATE_LIMIT_PER_MIN="0")
os.environ.pop("CODECOURT_API_KEYS", None)
import pytest
import config
config.PROVIDERS["groq"]["api_key"] = "test-key"
import fakellm
fakellm.install()                      # simulated LLM: tests check plumbing, never model quality


@pytest.fixture(scope="session")
def populated():
    import benchmark, datagen, db
    datagen.generate(40)
    asyncio.run(benchmark.main(types.SimpleNamespace(systems=["baseline", "court_r1"], limit=150, buggy=None, clean=None, repeat=1, sleep=0, seed=1, rescore=False)))
    return db
