"""
tests/conftest.py — Shared fixtures and test helpers.
"""

import sys
import os
import pytest
from pathlib import Path

# Add project root to path
ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))

# Use a shared test DB file in temp
import tempfile
TEST_DB = str(Path(tempfile.gettempdir()) / "test_cert_verify.db")
os.environ["CERT_VERIFY_DB"] = TEST_DB

from core.db import init_db

@pytest.fixture(autouse=True)
def fresh_db():
    """Reinitialize a fresh DB before each test."""
    if os.path.exists(TEST_DB):
        try:
            os.remove(TEST_DB)
        except OSError:
            pass
    init_db()
    yield
    if os.path.exists(TEST_DB):
        try:
            os.remove(TEST_DB)
        except OSError:
            pass
