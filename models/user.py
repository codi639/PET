"""User model for PET."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(slots=True)
class User:
    """Represent a PET user account."""

    id: int | None
    uuid: str
    username: str
    created_at: str

    @property
    def is_contact(self) -> bool:
        """Return False because local accounts are not imported contacts."""

        return False
