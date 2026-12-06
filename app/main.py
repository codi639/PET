"""Console entry point for PET."""

from __future__ import annotations

import argparse
import filecmp
import os
import platform
import shutil
import sys
from pathlib import Path

project_root = Path(__file__).resolve().parents[1]
if str(project_root) not in sys.path:
    sys.path.insert(0, str(project_root))

from core.database import DatabaseManager
from core.user_manager import UserManager
from ui.cli import run_console
from app.web import run_web_server


def _application_data_directory() -> Path:
    """Return PET's per-user data directory for the current operating system."""

    system = platform.system()
    if system == "Windows":
        local_app_data = os.environ.get("LOCALAPPDATA")
        base_directory = (
            Path(local_app_data)
            if local_app_data
            else Path.home() / "AppData" / "Local"
        )
    elif system == "Darwin":
        base_directory = Path.home() / "Library" / "Application Support"
    else:
        xdg_data_home = os.environ.get("XDG_DATA_HOME")
        if xdg_data_home and Path(xdg_data_home).is_absolute():
            base_directory = Path(xdg_data_home)
        else:
            base_directory = Path.home() / ".local" / "share"
    return base_directory / "PET"


def migrate_legacy_database(source_path: Path, destination_path: Path) -> None:
    """Move a legacy database if the new per-user location has no database yet."""

    if not source_path.exists():
        return
    if destination_path.exists():
        if filecmp.cmp(source_path, destination_path, shallow=False):
            source_path.unlink()
            return
        raise FileExistsError(
            "Both legacy and per-user PET databases exist and differ; "
            "neither database was changed."
        )
    destination_path.parent.mkdir(parents=True, exist_ok=True)
    shutil.move(str(source_path), str(destination_path))


def build_user_manager() -> UserManager:
    """Build the application user manager with the default database path."""

    database_path = _application_data_directory() / "pet.db"
    migrate_legacy_database(project_root / "tests" / "pet.db", database_path)
    database_manager = DatabaseManager(database_path)
    database_manager.initialize()
    return UserManager(database_manager)


def main(arguments: list[str] | None = None) -> None:
    """Start the console or local web application."""

    parser = argparse.ArgumentParser(description="Run PET.")
    parser.add_argument(
        "--web",
        action="store_true",
        help="start the local HTTPS web application instead of the CLI",
    )
    options = parser.parse_args(arguments)

    user_manager = build_user_manager()
    if options.web:
        run_web_server(user_manager)
        return
    run_console(user_manager)


if __name__ == "__main__":
    main()
