"""PET identity export and import using encrypted .petkey files."""

from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import TypedDict, cast

from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from nacl.encoding import Base64Encoder
from nacl.public import PublicKey

from core.credential_manager import CredentialManager
from core.key_manager import KeyManager
from core.user_manager import UserManager
from models.identity import Contact
from models.user import User

PETKEY_MAGIC = b"PETKEY\xae\x42"
PETKEY_VERSION = 1
PETID_FORMAT = "PET_PUBLIC_IDENTITY"
PETID_VERSION = 1
SALT_SIZE = 16
NONCE_SIZE = 12
DERIVED_KEY_SIZE = 32
TIME_COST = 3
MEMORY_COST = 64 * 1024
PARALLELISM = 4


@dataclass(slots=True)
class PetKeyPayload:
    """Identity payload stored inside a .petkey file."""

    schema_version: int
    username: str
    uuid: str
    public_key: str
    private_key: str
    created_at: str


class PetIdPayload(TypedDict):
    """Public identity fields safe to include in a shareable .petid file."""

    format: str
    schema_version: int
    username: str
    uuid: str
    public_key: str
    fingerprint: str


@dataclass(slots=True)
class ParsedPetKeyFile:
    """Parsed PETKEY file header and encrypted payload."""

    salt: bytes
    nonce: bytes
    time_cost: int
    memory_cost: int
    parallelism: int
    header_bytes: bytes
    encrypted_payload: bytes


class PetKeyManager:
    """Export and import PET identities as encrypted .petkey files."""

    def __init__(self, user_manager: UserManager) -> None:
        self.user_manager = user_manager
        self.credential_manager = CredentialManager()

    def export_identity(
        self,
        user_uuid: str,
        output_path: str | Path | None,
        passphrase: str,
    ) -> Path:
        """Export a user identity to an encrypted .petkey file."""

        user = self.user_manager.get_user_by_uuid(user_uuid)
        if user is None:
            raise ValueError("Unknown user.")

        record = self.user_manager.database_manager.fetch_one(
            "SELECT public_key FROM users WHERE uuid = ?",
            (user_uuid,),
        )
        if record is None or not record["public_key"]:
            raise ValueError("Public key not found for this user.")

        private_key = self.credential_manager.get_private_key(user_uuid)
        if private_key is None:
            raise ValueError("Private key not found for this user.")

        payload = PetKeyPayload(
            schema_version=1,
            username=user.username,
            uuid=user.uuid,
            public_key=record["public_key"],
            private_key=private_key,
            created_at=user.created_at,
        )
        payload_bytes = json.dumps(asdict(payload), sort_keys=True).encode("utf-8")

        salt = os.urandom(SALT_SIZE)
        nonce = os.urandom(NONCE_SIZE)
        header_bytes = self._serialize_header(salt, nonce)
        derived_key = self._derive_key(
            passphrase, salt, TIME_COST, MEMORY_COST, PARALLELISM
        )
        encrypted_payload = AESGCM(derived_key).encrypt(
            nonce, payload_bytes, header_bytes
        )

        output_file = self._resolve_output_path(output_path, user.username)
        if output_file.exists():
            raise FileExistsError(f"Output file already exists: {output_file}")

        output_file.write_bytes(header_bytes + encrypted_payload)
        return output_file

    def export_public_identity(
        self,
        user_uuid: str,
        output_path: str | Path | None,
    ) -> tuple[Path, str]:
        """Export a public-only identity file that is safe to share."""

        user = self.user_manager.get_user_by_uuid(user_uuid)
        if user is None:
            raise ValueError("Unknown user.")

        record = self.user_manager.database_manager.fetch_one(
            "SELECT public_key FROM users WHERE uuid = ?",
            (user_uuid,),
        )
        if record is None or not record["public_key"]:
            raise ValueError("Public key not found for this user.")

        public_key_value: object = record["public_key"]
        if not isinstance(public_key_value, str):
            raise ValueError("Public key is invalid.")
        public_key_encoded = public_key_value
        public_key = self._decode_public_key(public_key_encoded)
        fingerprint = KeyManager().public_key_fingerprint(public_key)
        payload: PetIdPayload = {
            "format": PETID_FORMAT,
            "schema_version": PETID_VERSION,
            "username": user.username,
            "uuid": user.uuid,
            "public_key": public_key_encoded,
            "fingerprint": fingerprint,
        }
        output_file = self._resolve_output_path(
            output_path, user.username, extension=".petid"
        )
        if output_file.exists():
            raise FileExistsError(f"Output file already exists: {output_file}")
        output_file.write_text(
            json.dumps(payload, sort_keys=True, indent=2) + "\n",
            encoding="utf-8",
        )
        return output_file, fingerprint

    def import_identity(
        self,
        input_path: str | Path,
        passphrase: str,
        password: str,
        *,
        confirm_existing: bool = False,
    ) -> User:
        """Import a private PET identity from an encrypted .petkey file."""

        input_file = Path(input_path)
        if not input_file.exists():
            raise FileNotFoundError(f"Input file not found: {input_file}")
        if not input_file.is_file():
            raise ValueError(f"Path is not a file: {input_file}")

        parsed_file = self._parse_file(input_file)
        derived_key = self._derive_key(
            passphrase,
            parsed_file.salt,
            parsed_file.time_cost,
            parsed_file.memory_cost,
            parsed_file.parallelism,
        )

        try:
            payload_bytes = AESGCM(derived_key).decrypt(
                parsed_file.nonce,
                parsed_file.encrypted_payload,
                parsed_file.header_bytes,
            )
        except (InvalidTag, ValueError):
            raise PermissionError("Unable to open the .petkey file.") from None

        try:
            parsed_payload: object = json.loads(payload_bytes.decode("utf-8"))
        except json.JSONDecodeError:
            raise PermissionError("Unable to open the .petkey file.") from None

        payload = self._as_json_object(parsed_payload)
        required_fields = {
            "schema_version",
            "username",
            "uuid",
            "public_key",
            "private_key",
            "created_at",
        }
        if payload is None or type(payload.get("schema_version")) is not int:
            raise PermissionError("Unable to open the .petkey file.")
        if payload["schema_version"] != 1:
            raise PermissionError("Unable to open the .petkey file.")
        if not required_fields.issubset(payload):
            raise PermissionError("Unable to open the .petkey file.")

        username = payload["username"]
        user_uuid = payload["uuid"]
        public_key = payload["public_key"]
        private_key = payload["private_key"]
        created_at = payload["created_at"]
        if not isinstance(username, str):
            raise PermissionError("Unable to open the .petkey file.")
        if not isinstance(user_uuid, str):
            raise PermissionError("Unable to open the .petkey file.")
        if not isinstance(public_key, str):
            raise PermissionError("Unable to open the .petkey file.")
        if not isinstance(private_key, str):
            raise PermissionError("Unable to open the .petkey file.")
        if not isinstance(created_at, str):
            raise PermissionError("Unable to open the .petkey file.")

        return self.user_manager.import_user_identity(
            username=username,
            user_uuid=user_uuid,
            public_key=public_key,
            private_key=private_key,
            password=password,
            created_at=created_at,
            confirm_existing=confirm_existing,
        )

    def import_public_identity(
        self,
        input_path: str | Path,
    ) -> tuple[Contact, str]:
        """Import a public-only .petid contact without storing a private key."""

        input_file = Path(input_path)
        if not input_file.exists():
            raise FileNotFoundError(f"Input file not found: {input_file}")
        if not input_file.is_file():
            raise ValueError(f"Path is not a file: {input_file}")
        try:
            parsed_payload: object = json.loads(
                input_file.read_text(encoding="utf-8")
            )
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise ValueError("Not a valid .petid public identity file.") from None

        payload = self._as_json_object(parsed_payload)
        if payload is None:
            raise ValueError("Not a valid .petid public identity file.")
        if "private_key" in payload:
            raise ValueError(
                "Private .petkey files cannot be imported as contacts. "
                "Only share .petid public identity files."
            )
        if (
            payload.get("format") != PETID_FORMAT
            or type(payload.get("schema_version")) is not int
            or payload.get("schema_version") != PETID_VERSION
        ):
            raise ValueError("Unsupported .petid public identity format.")

        username = payload.get("username")
        user_uuid = payload.get("uuid")
        public_key_encoded = payload.get("public_key")
        fingerprint = payload.get("fingerprint")
        if not isinstance(username, str):
            raise ValueError("Incomplete .petid public identity file.")
        if not isinstance(user_uuid, str):
            raise ValueError("Incomplete .petid public identity file.")
        if not isinstance(public_key_encoded, str):
            raise ValueError("Incomplete .petid public identity file.")
        if not isinstance(fingerprint, str):
            raise ValueError("Incomplete .petid public identity file.")

        public_key = self._decode_public_key(public_key_encoded)
        expected_fingerprint = KeyManager().public_key_fingerprint(public_key)
        if fingerprint != expected_fingerprint:
            raise ValueError("The .petid public key fingerprint is invalid.")

        contact = self.user_manager.import_contact(
            username=username,
            user_uuid=user_uuid,
            public_key=public_key_encoded,
        )
        return contact, expected_fingerprint

    @staticmethod
    def _decode_public_key(encoded_public_key: str) -> PublicKey:
        try:
            return PublicKey(Base64Encoder.decode(encoded_public_key.encode("ascii")))
        except (TypeError, ValueError):
            raise ValueError("Identity public key is invalid.") from None

    @staticmethod
    def _as_json_object(value: object) -> dict[str, object] | None:
        if not isinstance(value, dict):
            return None
        object_mapping = cast(dict[object, object], value)
        if not all(isinstance(key, str) for key in object_mapping):
            return None
        return cast(dict[str, object], object_mapping)

    def _derive_key(
        self,
        passphrase: str,
        salt: bytes,
        time_cost: int,
        memory_cost: int,
        parallelism: int,
    ) -> bytes:
        return hash_secret_raw(
            secret=passphrase.encode("utf-8"),
            salt=salt,
            time_cost=time_cost,
            memory_cost=memory_cost,
            parallelism=parallelism,
            hash_len=DERIVED_KEY_SIZE,
            type=Type.ID,
        )

    def _serialize_header(self, salt: bytes, nonce: bytes) -> bytes:
        header = bytearray()
        header.extend(PETKEY_MAGIC)
        header.append(PETKEY_VERSION)
        header.extend(salt)
        header.extend(nonce)
        header.extend(TIME_COST.to_bytes(4, byteorder="big"))
        header.extend(MEMORY_COST.to_bytes(4, byteorder="big"))
        header.extend(PARALLELISM.to_bytes(1, byteorder="big"))
        return bytes(header)

    def _parse_file(self, input_file: Path) -> ParsedPetKeyFile:
        data = input_file.read_bytes()
        minimum_size = len(PETKEY_MAGIC) + 1 + SALT_SIZE + NONCE_SIZE + 4 + 4 + 1
        if len(data) < minimum_size:
            raise ValueError("File is too small to be a valid .petkey file.")

        offset = 0
        magic = data[offset : offset + len(PETKEY_MAGIC)]
        offset += len(PETKEY_MAGIC)
        if magic != PETKEY_MAGIC:
            raise ValueError("Not a valid .petkey file.")

        version = data[offset]
        offset += 1
        if version != PETKEY_VERSION:
            raise ValueError(f"Unsupported .petkey version: {version}")

        salt = data[offset : offset + SALT_SIZE]
        offset += SALT_SIZE
        if len(salt) != SALT_SIZE:
            raise ValueError("Corrupted .petkey file: missing salt.")

        nonce = data[offset : offset + NONCE_SIZE]
        offset += NONCE_SIZE
        if len(nonce) != NONCE_SIZE:
            raise ValueError("Corrupted .petkey file: missing nonce.")

        time_cost = int.from_bytes(data[offset : offset + 4], byteorder="big")
        offset += 4
        memory_cost = int.from_bytes(data[offset : offset + 4], byteorder="big")
        offset += 4
        parallelism = data[offset]
        offset += 1

        header_bytes = data[:offset]
        encrypted_payload = data[offset:]
        if not encrypted_payload:
            raise ValueError("Corrupted .petkey file: missing encrypted payload.")

        return ParsedPetKeyFile(
            salt=salt,
            nonce=nonce,
            time_cost=time_cost,
            memory_cost=memory_cost,
            parallelism=parallelism,
            header_bytes=header_bytes,
            encrypted_payload=encrypted_payload,
        )

    def _resolve_output_path(
        self,
        output_path: str | Path | None,
        username: str,
        *,
        extension: str = ".petkey",
    ) -> Path:
        default_name = f"{username}{extension}"
        if output_path is None:
            return Path(default_name)

        resolved_path = Path(output_path)
        if not str(resolved_path):
            return Path(default_name)
        if resolved_path.is_dir():
            return resolved_path / default_name
        if resolved_path.suffix.lower() != extension:
            return resolved_path.with_suffix(extension)
        return resolved_path
