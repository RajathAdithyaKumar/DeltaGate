from pathlib import Path
import json
import pytest
from deltagate.models import Snapshot


@pytest.fixture(scope="session")
def corpus():
    return json.loads((Path(__file__).parent / "fixtures" / "scenarios.json").read_text())


@pytest.fixture
def sample(corpus):
    item = corpus[0]
    return Snapshot.from_dict(item["baseline"]), item
