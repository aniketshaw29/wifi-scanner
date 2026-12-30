from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import inspect, select, text
from sqlalchemy.exc import IntegrityError

from app.config import BACKEND_DIR
from app.db import create_db_engine, seed_default_app_settings
from app.models import (
    AppSettings,
    Device,
    DeviceIPAddress,
    DeviceObservation,
    DeviceStatusHistory,
    Scan,
)


def test_alembic_upgrade_downgrade_upgrade(tmp_path: Path):
    db_file = tmp_path / "migration_test.db"
    alembic_cfg = Config(str(BACKEND_DIR / "alembic.ini"))
    alembic_cfg.set_main_option("script_location", str(BACKEND_DIR / "alembic"))
    alembic_cfg.set_main_option("sqlalchemy.url", f"sqlite:///{db_file}")

    command.upgrade(alembic_cfg, "head")
    engine = create_db_engine(f"sqlite:///{db_file}")
    tables = set(inspect(engine).get_table_names())
    expected = {
        "app_settings",
        "auth_config",
        "auth_sessions",
        "devices",
        "device_ip_addresses",
        "device_observations",
        "device_status_history",
        "notifications",
        "scans",
    }
    assert expected.issubset(tables)
    engine.dispose()

    command.downgrade(alembic_cfg, "base")
    engine = create_db_engine(f"sqlite:///{db_file}")
    remaining = set(inspect(engine).get_table_names()) - {"alembic_version"}
    assert remaining == set()
    engine.dispose()

    command.upgrade(alembic_cfg, "head")


def test_sqlite_constraints_and_cascades(app):
    with app.state.session_factory() as db:
        # WAL / foreign keys active
        fk_enabled = db.execute(text("PRAGMA foreign_keys")).scalar()
        assert fk_enabled == 1

        # Default settings seeded
        settings_row = db.scalar(select(AppSettings).where(AppSettings.id == 1))
        assert settings_row is not None
        assert settings_row.scan_interval_seconds == 300
        assert settings_row.offline_miss_threshold == 3
        assert settings_row.auto_scan_enabled is False

        # Duplicate non-null MAC rejected
        d1 = Device(mac_address="aa:bb:cc:dd:ee:01", current_ip="10.0.0.2", status="online")
        d2 = Device(mac_address="aa:bb:cc:dd:ee:01", current_ip="10.0.0.3", status="online")
        db.add_all([d1, d2])
        with pytest.raises(IntegrityError):
            db.commit()
        db.rollback()

        # Multiple NULL MAC provisional devices allowed
        p1 = Device(mac_address=None, is_provisional=True, current_ip="10.0.0.10", status="online")
        p2 = Device(mac_address=None, is_provisional=True, current_ip="10.0.0.11", status="online")
        db.add_all([p1, p2])
        db.commit()

        # UTC-aware datetimes round-trip
        assert p1.first_seen.tzinfo is not None

        # Foreign-key cascade deletes child history rows
        scan = Scan(subnet="10.0.0.0/24", status="completed")
        db.add(scan)
        db.flush()
        db.add(DeviceIPAddress(device_id=p1.id, ip_address="10.0.0.10"))
        db.add(DeviceObservation(scan_id=scan.id, device_id=p1.id, ip_address="10.0.0.10"))
        db.add(DeviceStatusHistory(device_id=p1.id, previous_status="unknown", new_status="online"))
        db.commit()

        db.delete(p1)
        db.commit()

        assert db.query(DeviceIPAddress).count() == 0
        assert db.query(DeviceObservation).count() == 0
        assert db.query(DeviceStatusHistory).count() == 0

        # Invalid device status rejected by CHECK constraint
        db.add(Device(mac_address="aa:bb:cc:dd:ee:99", status="invalid_status"))
        with pytest.raises(IntegrityError):
            db.commit()
        db.rollback()

        # Re-seeding settings is idempotent
        seed_default_app_settings(db)
        assert db.query(AppSettings).count() == 1
