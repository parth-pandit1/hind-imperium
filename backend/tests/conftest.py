"""Shared pytest fixtures with file-backed SQLite DB and Celery eager execution."""

import os
import tempfile
from collections.abc import Generator
from pathlib import Path
import pytest
from fastapi.testclient import TestClient

# Configure file-backed SQLite database so FastAPI and Celery tasks share the same database
TEST_DB_PATH = Path(tempfile.gettempdir()) / "test_hind_imperium.db"
os.environ["DATABASE_URL"] = f"sqlite:///{TEST_DB_PATH.as_posix()}"
os.environ["REDIS_URL"] = "redis://localhost:6379/0"

from app.db.session import SessionLocal, engine, get_db
from app.main import app
from app.models.scan import Base
from app.workers.celery_app import celery

# Configure Celery in eager mode for tests (no Redis required)
celery.conf.update(
    task_always_eager=True,
    task_eager_propagates=True,
)


@pytest.fixture(scope="session", autouse=True)
def setup_test_db():
    """Create all database tables once for the test session in test SQLite file."""
    TEST_DB_PATH.unlink(missing_ok=True)
    Base.metadata.create_all(bind=engine)
    yield
    try:
        Base.metadata.drop_all(bind=engine)
        engine.dispose()
        TEST_DB_PATH.unlink(missing_ok=True)
    except Exception:
        pass


@pytest.fixture
def db_session() -> Generator[Any, None, None]:  # type: ignore[name-defined]
    """Provide a clean DB session for a test."""
    session = SessionLocal()
    try:
        yield session
    finally:
        session.close()


@pytest.fixture
def client() -> Generator[TestClient, None, None]:
    """TestClient wired to the application."""
    with TestClient(app) as c:
        yield c


# ── Harmless Test File Fixtures ────────────────────────────────────────────────
@pytest.fixture
def eicar_file(tmp_path: Path) -> Path:
    """Standard benign EICAR antivirus test string."""
    f = tmp_path / "eicar_sample.txt"
    f.write_text(r"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")
    return f


@pytest.fixture
def text_file(tmp_path: Path) -> Path:
    """Harmless clean text document."""
    f = tmp_path / "document.txt"
    f.write_text("Hind Imperium malware analysis test document.\nDeterministic static disassembly.")
    return f


@pytest.fixture
def random_bytes_file(tmp_path: Path) -> Path:
    """Random high-entropy byte file."""
    f = tmp_path / "random_payload.bin"
    f.write_bytes(os.urandom(8192))
    return f


@pytest.fixture
def tiny_pe_file(tmp_path: Path) -> Path:
    """Minimal handcrafted valid 32-bit PE binary."""
    b = bytearray(b"MZ" + b"\x00" * 58 + b"\x80\x00\x00\x00" + b"\x00" * 64)
    b.extend(b"PE\x00\x00")
    b.extend(b"\x4c\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xe0\x00\x02\x01")
    opt = bytearray(224)
    opt[0:2] = b"\x0b\x01"  # magic PE32
    opt[16:20] = b"\x00\x10\x00\x00"  # entry point
    opt[28:32] = b"\x00\x00\x40\x00"  # image base
    opt[32:36] = b"\x00\x10\x00\x00"  # section align
    opt[36:40] = b"\x00\x02\x00\x00"  # file align
    opt[56:60] = b"\x00\x20\x00\x00"  # size of image
    opt[60:64] = b"\x00\x02\x00\x00"  # size of headers
    opt[68:70] = b"\x03\x00"  # subsystem CUI
    opt[92:96] = b"\x10\x00\x00\x00"  # number of RVA
    b.extend(opt)
    sec = bytearray(40)
    sec[0:5] = b".text"
    sec[8:12] = b"\x00\x01\x00\x00"  # virtual size
    sec[12:16] = b"\x00\x10\x00\x00"  # virtual address
    sec[16:20] = b"\x00\x02\x00\x00"  # raw size
    sec[20:24] = b"\x00\x02\x00\x00"  # raw offset
    sec[36:40] = b"\x20\x00\x00\x60"  # characteristics (CODE | EXECUTE | READ)
    b.extend(sec)
    if len(b) < 0x200:
        b.extend(b"\x00" * (0x200 - len(b)))
    b.extend(b"\x90" * 0x200)

    f = tmp_path / "sample.exe"
    f.write_bytes(bytes(b))
    return f
