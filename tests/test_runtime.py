"""Минимальные требования к среде, без подключения к Docker."""
import socket
import sqlite3
import sys

import pydantic
import pytest
import yaml


@pytest.mark.unit
def test_runtime():
    assert sys.version_info >= (3, 12)
    assert hasattr(socket, "SO_PEERCRED")
    assert yaml.safe_load("mode: enforce") == {"mode": "enforce"}
    assert pydantic.TypeAdapter(int).validate_python(10001, strict=True) == 10001
    db = sqlite3.connect(":memory:")
    try:
        db.execute("PRAGMA foreign_keys=ON")
        assert db.execute("PRAGMA foreign_keys").fetchone() == (1,)
    finally:
        db.close()
