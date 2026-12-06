"""User management for PET."""

from __future__ import annotations

from datetime import datetime, timezone
from uuid import UUID

from keyring.errors import KeyringError
from nacl.encoding import Base64Encoder
from nacl.public import PrivateKey, PublicKey

from core.credential_manager import CredentialManager
from core.database import DatabaseManager
from core.key_manager import KeyManager
from core.password_manager import PasswordManager
from models.identity import AccountCreationResult, Contact
from models.user import User


class ExistingUserIdentityError(ValueError):
    """Signal that a matching existing identity needs explicit confirmation."""

    def __init__(self, user_uuid: str) -> None:
        self.user_uuid = user_uuid
        super().__init__(f"An account with UUID {user_uuid} already exists.")


class UserManager:
    """Create accounts, log in users, and retrieve user records."""

    def __init__(self, database_manager: DatabaseManager) -> None:
        self.database_manager = database_manager
        self.password_manager = PasswordManager()
        self.key_manager = KeyManager()
        self.credential_manager = CredentialManager()

    def create_account(self, username: str, password: str) -> AccountCreationResult:
        """Create a new account and return the created user details."""

        normalized_username = username.strip()
        if not normalized_username:
            raise ValueError("Username cannot be empty.")
        if not password:
            raise ValueError("Password cannot be empty.")
        if self.username_exists(normalized_username):
            raise ValueError("Username already exists.")

        generated_identity = self.key_manager.generate_key_pair()
        password_hash = self.password_manager.hash_password(password)
        private_key_encoded = self.key_manager.encode_private_key(
            generated_identity.private_key
        )
        public_key_encoded = self.key_manager.encode_public_key(
            generated_identity.public_key
        )

        self.credential_manager.store_private_key(
            generated_identity.uuid,
            private_key_encoded,
        )

        created_at = datetime.now(timezone.utc).isoformat()
        try:
            self.database_manager.execute(
                """
                INSERT INTO users (uuid, username, password_hash, public_key, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    generated_identity.uuid,
                    normalized_username,
                    password_hash,
                    public_key_encoded,
                    created_at,
                ),
            )
        except Exception:
            self.credential_manager.delete_private_key(generated_identity.uuid)
            raise

        user = self.get_user_by_username(normalized_username)
        if user is None:
            self.credential_manager.delete_private_key(generated_identity.uuid)
            raise RuntimeError("User was created but could not be reloaded.")

        fingerprint = self.key_manager.public_key_fingerprint(
            generated_identity.public_key
        )
        return AccountCreationResult(user=user, public_key_fingerprint=fingerprint)

    def login(self, username: str, password: str) -> User:
        """Verify credentials and return the matching user."""

        record = self.database_manager.fetch_one(
            """
            SELECT id, uuid, username, password_hash, created_at
            FROM users
            WHERE username = ?
            """,
            (username.strip(),),
        )
        if record is None:
            raise ValueError("Invalid username or password.")

        if not self.password_manager.verify_password(password, record["password_hash"]):
            raise ValueError("Invalid username or password.")

        return User(
            id=record["id"],
            uuid=record["uuid"],
            username=record["username"],
            created_at=record["created_at"],
        )

    def change_password(
        self,
        user_uuid: str,
        current_password: str,
        new_password: str,
    ) -> User:
        """Change a user's password without changing their UUID or keys."""

        record = self.database_manager.fetch_one(
            """
            SELECT id, uuid, username, password_hash, created_at
            FROM users
            WHERE uuid = ?
            """,
            (user_uuid,),
        )
        if record is None:
            raise ValueError("Unknown user.")

        if not self.password_manager.verify_password(
            current_password, record["password_hash"]
        ):
            raise ValueError("Invalid current password.")

        normalized_new_password = new_password.strip()
        if not normalized_new_password:
            raise ValueError("New password cannot be empty.")

        new_password_hash = self.password_manager.hash_password(normalized_new_password)
        self.database_manager.execute(
            "UPDATE users SET password_hash = ? WHERE uuid = ?",
            (new_password_hash, user_uuid),
        )

        return User(
            id=record["id"],
            uuid=record["uuid"],
            username=record["username"],
            created_at=record["created_at"],
        )

    def delete_account(self, user_uuid: str, password: str) -> None:
        """Delete a user account after verifying its password."""

        record = self.database_manager.fetch_one(
            """
            SELECT password_hash
            FROM users
            WHERE uuid = ?
            """,
            (user_uuid,),
        )
        if record is None:
            raise ValueError("Unknown user.")

        if not self.password_manager.verify_password(password, record["password_hash"]):
            raise ValueError("Invalid password.")

        deleted_rows = self.database_manager.execute(
            "DELETE FROM users WHERE uuid = ? AND password_hash = ?",
            (user_uuid, record["password_hash"]),
        )
        if deleted_rows != 1:
            raise ValueError("Account changed during deletion. Please try again.")

        try:
            self.credential_manager.delete_private_key(user_uuid)
        except KeyringError as error:
            raise RuntimeError(
                "Account deleted, but its private key could not be removed "
                "from the system keyring."
            ) from error

    def import_user_identity(
        self,
        username: str,
        user_uuid: str,
        public_key: str,
        private_key: str,
        password: str,
        created_at: str,
        *,
        confirm_existing: bool = False,
    ) -> User:
        """Import a user identity while keeping the UUID and keys stable."""

        normalized_username = username.strip()
        normalized_uuid = user_uuid.strip()
        normalized_public_key = public_key.strip()
        normalized_private_key = private_key.strip()
        normalized_created_at = (
            created_at.strip() or datetime.now(timezone.utc).isoformat()
        )

        if not normalized_username:
            raise ValueError("Username cannot be empty.")
        if not normalized_uuid:
            raise ValueError("UUID cannot be empty.")
        if not normalized_public_key:
            raise ValueError("Public key cannot be empty.")
        if not normalized_private_key:
            raise ValueError("Private key cannot be empty.")
        if not password:
            raise ValueError("Password cannot be empty.")

        normalized_public_key, normalized_private_key = (
            self._normalize_identity_key_pair(
                normalized_public_key,
                normalized_private_key,
            )
        )
        existing_by_uuid = self.database_manager.fetch_one(
            """
            SELECT id, uuid, username, password_hash, public_key, created_at
            FROM users
            WHERE uuid = ?
            """,
            (normalized_uuid,),
        )
        previous_private_key: str | None = None
        if existing_by_uuid is not None:
            existing_public_key = existing_by_uuid["public_key"]
            if not isinstance(existing_public_key, str) or not existing_public_key:
                previous_private_key = self.credential_manager.get_private_key(
                    normalized_uuid
                )
                if previous_private_key is None:
                    raise ValueError(
                        "The existing account has no public key or keyring key "
                        "to verify. Identity import was cancelled."
                    )
                try:
                    stored_private_key = PrivateKey(
                        Base64Encoder.decode(previous_private_key.encode("ascii"))
                    )
                    stored_public_key = stored_private_key.public_key.encode(
                        encoder=Base64Encoder
                    ).decode("utf-8")
                except (TypeError, ValueError):
                    raise ValueError(
                        "The existing account keyring key is invalid. "
                        "Identity import was cancelled."
                    ) from None
            else:
                try:
                    stored_public_key = PublicKey(
                        Base64Encoder.decode(existing_public_key.encode("ascii"))
                    ).encode(encoder=Base64Encoder).decode("utf-8")
                except (TypeError, ValueError):
                    raise ValueError(
                        "The existing account public key is invalid. "
                        "Identity import was cancelled."
                    ) from None
            if stored_public_key != normalized_public_key:
                raise ValueError(
                    "This UUID already belongs to a different identity. "
                    "Identity import was cancelled to protect that account."
                )
            if not confirm_existing:
                raise ExistingUserIdentityError(normalized_uuid)
            if previous_private_key is None:
                previous_private_key = self.credential_manager.get_private_key(
                    normalized_uuid
                )

        conflicting_username = self.get_user_by_username(normalized_username)
        if (
            conflicting_username is not None
            and conflicting_username.uuid != normalized_uuid
        ):
            raise ValueError("Username already exists.")
        contact_username_conflict = self.database_manager.fetch_one(
            """
            SELECT 1
            FROM contacts
            WHERE username = ? COLLATE NOCASE AND uuid != ?
            LIMIT 1
            """,
            (normalized_username, normalized_uuid),
        )
        if contact_username_conflict is not None:
            raise ValueError("Username already exists.")

        password_hash = self.password_manager.hash_password(password)

        if existing_by_uuid is None:
            try:
                self.database_manager.execute(
                    """
                    INSERT INTO users (uuid, username, password_hash, public_key, created_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        normalized_uuid,
                        normalized_username,
                        password_hash,
                        normalized_public_key,
                        normalized_created_at,
                    ),
                )
                self.credential_manager.store_private_key_verified(
                    normalized_uuid,
                    normalized_private_key,
                )
            except Exception:
                self.database_manager.execute(
                    "DELETE FROM users WHERE uuid = ?",
                    (normalized_uuid,),
                )
                self.credential_manager.delete_private_key(normalized_uuid)
                raise
        else:
            try:
                self.database_manager.execute(
                    """
                    UPDATE users
                    SET username = ?, password_hash = ?, public_key = ?, created_at = ?
                    WHERE uuid = ?
                    """,
                    (
                        normalized_username,
                        password_hash,
                        normalized_public_key,
                        normalized_created_at,
                        normalized_uuid,
                    ),
                )
                self.credential_manager.store_private_key_verified(
                    normalized_uuid,
                    normalized_private_key,
                )
            except Exception:
                self.database_manager.execute(
                    """
                    UPDATE users
                    SET username = ?, password_hash = ?, public_key = ?, created_at = ?
                    WHERE uuid = ?
                    """,
                    (
                        existing_by_uuid["username"],
                        existing_by_uuid["password_hash"],
                        existing_by_uuid["public_key"],
                        existing_by_uuid["created_at"],
                        normalized_uuid,
                    ),
                )
                if previous_private_key is None:
                    self.credential_manager.delete_private_key(normalized_uuid)
                else:
                    self.credential_manager.store_private_key_verified(
                        normalized_uuid,
                        previous_private_key,
                    )
                raise

        user = self.get_user_by_uuid(normalized_uuid)
        if user is None:
            raise RuntimeError("User was imported but could not be reloaded.")

        self.database_manager.execute(
            "DELETE FROM contacts WHERE uuid = ?",
            (normalized_uuid,),
        )
        return user

    def _normalize_identity_key_pair(
        self,
        public_key_encoded: str,
        private_key_encoded: str,
    ) -> tuple[str, str]:
        try:
            public_key = PublicKey(
                Base64Encoder.decode(public_key_encoded.encode("ascii"))
            )
            private_key = PrivateKey(
                Base64Encoder.decode(private_key_encoded.encode("ascii"))
            )
        except (TypeError, ValueError):
            raise ValueError("Identity keys are invalid.") from None

        encoded_public_key = public_key.encode(encoder=Base64Encoder)
        if private_key.public_key.encode(encoder=Base64Encoder) != encoded_public_key:
            raise ValueError("Identity private and public keys do not match.")

        return (
            encoded_public_key.decode("utf-8"),
            private_key.encode(encoder=Base64Encoder).decode("utf-8"),
        )

    def username_exists(self, username: str) -> bool:
        """Return True when a username already exists."""

        record = self.database_manager.fetch_one(
            """
            SELECT 1 FROM users WHERE username = ?
            UNION ALL
            SELECT 1 FROM contacts WHERE username = ? COLLATE NOCASE
            LIMIT 1
            """,
            (username.strip(), username.strip()),
        )
        return record is not None

    def get_user_by_username(self, username: str) -> User | None:
        """Retrieve one user by username."""

        return self.database_manager.fetch_one(
            """
            SELECT id, uuid, username, created_at
            FROM users
            WHERE username = ?
            """,
            (username.strip(),),
            mapper=lambda row: User(
                id=row["id"],
                uuid=row["uuid"],
                username=row["username"],
                created_at=row["created_at"],
            ),
        )

    def get_user_by_uuid(self, user_uuid: str) -> User | None:
        """Retrieve one user by UUID."""

        return self.database_manager.fetch_one(
            """
            SELECT id, uuid, username, created_at
            FROM users
            WHERE uuid = ?
            """,
            (user_uuid,),
            mapper=lambda row: User(
                id=row["id"],
                uuid=row["uuid"],
                username=row["username"],
                created_at=row["created_at"],
            ),
        )

    def retrieve_users(self) -> list[User]:
        """Return all users stored in the database."""

        return self.database_manager.fetch_all(
            """
            SELECT id, uuid, username, created_at
            FROM users
            ORDER BY id ASC
            """,
            mapper=lambda row: User(
                id=row["id"],
                uuid=row["uuid"],
                username=row["username"],
                created_at=row["created_at"],
            ),
        )

    def import_contact(
        self,
        username: str,
        user_uuid: str,
        public_key: str,
    ) -> Contact:
        """Store a public identity without creating an account or private key."""

        normalized_username = username.strip()
        if not normalized_username:
            raise ValueError("Identity username cannot be empty.")
        try:
            normalized_uuid = str(UUID(user_uuid.strip()))
        except ValueError:
            raise ValueError("Identity UUID is invalid.") from None
        try:
            public_key_bytes = Base64Encoder.decode(
                public_key.strip().encode("ascii")
            )
            normalized_public_key = PublicKey(public_key_bytes).encode(
                encoder=Base64Encoder
            ).decode("utf-8")
        except (TypeError, ValueError):
            raise ValueError("Identity public key is invalid.") from None

        if self.get_user_by_uuid(normalized_uuid) is not None:
            raise ValueError("This identity is already a local account.")

        existing_contact = self.database_manager.fetch_one(
            """
            SELECT username, public_key, created_at
            FROM contacts
            WHERE uuid = ?
            """,
            (normalized_uuid,),
        )
        if existing_contact is not None:
            if existing_contact["public_key"] != normalized_public_key:
                raise ValueError(
                    "This identity UUID is already associated with a different public key."
                )
            return Contact(
                uuid=normalized_uuid,
                username=existing_contact["username"],
                created_at=existing_contact["created_at"],
            )

        username_conflict = self.database_manager.fetch_one(
            """
            SELECT 1 FROM users WHERE username = ? COLLATE NOCASE
            UNION ALL
            SELECT 1 FROM contacts WHERE username = ? COLLATE NOCASE
            LIMIT 1
            """,
            (normalized_username, normalized_username),
        )
        if username_conflict is not None:
            raise ValueError("An identity with this username already exists.")

        created_at = datetime.now(timezone.utc).isoformat()
        self.database_manager.execute(
            """
            INSERT INTO contacts (uuid, username, public_key, created_at)
            VALUES (?, ?, ?, ?)
            """,
            (
                normalized_uuid,
                normalized_username,
                normalized_public_key,
                created_at,
            ),
        )
        return Contact(
            uuid=normalized_uuid,
            username=normalized_username,
            created_at=created_at,
        )

    def get_contact_by_uuid(self, user_uuid: str) -> Contact | None:
        """Retrieve a public contact without treating it as an account."""

        return self.database_manager.fetch_one(
            """
            SELECT uuid, username, created_at
            FROM contacts
            WHERE uuid = ?
            """,
            (user_uuid,),
            mapper=lambda row: Contact(
                uuid=row["uuid"],
                username=row["username"],
                created_at=row["created_at"],
            ),
        )

    def get_identity_by_uuid(self, user_uuid: str) -> User | Contact | None:
        """Retrieve an account or public contact for recipient selection."""

        user = self.get_user_by_uuid(user_uuid)
        if user is not None:
            return user
        return self.get_contact_by_uuid(user_uuid)

    def get_public_key_by_uuid(self, user_uuid: str) -> str | None:
        """Retrieve a public key from either a local account or contact."""

        record = self.database_manager.fetch_one(
            "SELECT public_key FROM users WHERE uuid = ?",
            (user_uuid,),
        )
        if record is None:
            record = self.database_manager.fetch_one(
                "SELECT public_key FROM contacts WHERE uuid = ?",
                (user_uuid,),
            )
        if record is None:
            return None
        return record["public_key"] or None

    def retrieve_contacts(self) -> list[Contact]:
        """Return all imported public contacts."""

        return self.database_manager.fetch_all(
            """
            SELECT uuid, username, created_at
            FROM contacts
            ORDER BY username COLLATE NOCASE ASC
            """,
            mapper=lambda row: Contact(
                uuid=row["uuid"],
                username=row["username"],
                created_at=row["created_at"],
            ),
        )

    def delete_contact(self, contact_uuid: str) -> Contact:
        """Remove one imported public contact."""

        contact = self.get_contact_by_uuid(contact_uuid)
        if contact is None:
            raise ValueError("Unknown contact.")

        deleted_rows = self.database_manager.execute(
            "DELETE FROM contacts WHERE uuid = ?",
            (contact_uuid,),
        )
        if deleted_rows != 1:
            raise ValueError("Contact changed during removal. Please try again.")
        return contact

    def retrieve_identities(self) -> list[User | Contact]:
        """Return local accounts and imported public contacts."""

        identities: list[User | Contact] = [
            *self.retrieve_users(),
            *self.retrieve_contacts(),
        ]
        return sorted(
            identities,
            key=lambda identity: (identity.username.casefold(), identity.uuid),
        )
