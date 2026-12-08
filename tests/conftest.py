import importlib.util
import sys
from pathlib import Path

import pytest

TESTS = Path(__file__).resolve().parent
ROOT = TESTS.parent
TEMPLATES = ROOT / "ddslab" / "templates"
FAKE_DIR = TESTS / "fakedds"

if str(TESTS) not in sys.path:
    sys.path.insert(0, str(TESTS))


def have_rti() -> bool:
    try:
        import rti.connextdds  # noqa: F401
        return True
    except ImportError:
        return False


@pytest.fixture
def fake_dds():
    """The in-process fake of rti.connextdds (tests/fakedds), loaded under its own name
    so the real package (if installed) stays importable for other tests."""
    spec = importlib.util.spec_from_file_location("fake_connextdds", FAKE_DIR / "rti" / "connextdds.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod.reset()
    return mod


@pytest.fixture
def template_model():
    from ddslab.model import load_model
    return load_model(TEMPLATES / "traffic_model.yaml")


@pytest.fixture
def template_matrix(template_model):
    from ddslab.matrix import load_matrix
    return load_matrix(TEMPLATES / "matrix.yaml", template_model)
