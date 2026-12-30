from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient

from app.config import Settings
from app.db import Base, seed_default_app_settings
from app.main import create_app


@pytest.fixture
def test_settings(tmp_path: Path) -> Settings:
    db_file = tmp_path / "test_wifi_scanner.db"
    return Settings(
        db_path=db_file,
        frontend_dist_dir=tmp_path / "nonexistent_dist",
        log_level="WARNING",
    )


@pytest.fixture
def app(test_settings: Settings):
    application = create_app(test_settings)
    Base.metadata.create_all(bind=application.state.engine)
    with application.state.session_factory() as db:
        seed_default_app_settings(db)
    yield application
    application.state.engine.dispose()


@pytest.fixture
async def client(app):
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://127.0.0.1:8000") as ac:
        yield ac
