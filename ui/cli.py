"""Console interface for PET."""

from __future__ import annotations

from getpass import getpass
from pathlib import Path

from core.decryption_manager import DecryptionManager
from core.encryption_manager import EncryptionManager
from core.petkey_manager import PetKeyManager
from core.user_manager import ExistingUserIdentityError, UserManager
from models.identity import Contact
from models.user import User

Identity = User | Contact


def run_console(user_manager: UserManager) -> None:
    """Run the interactive console menu."""

    current_user: User | None = None

    while True:
        print()
        print("1 Create Account")
        print("2 Login")
        print("3 Show or Select Users")
        print("4 Encrypt File")
        print("5 Decrypt File")
        print("6 Export/Import")
        print("7 Manage Account")
        print("8 Manage Contacts")
        print("9 Exit")
        choice = input("Choose an option: ").strip()

        if choice == "1":
            current_user = create_account(user_manager)
        elif choice == "2":
            current_user = login(user_manager)
        elif choice == "3":
            browse_users(user_manager)
        elif choice == "4":
            current_user = encrypt_file(user_manager, current_user)
        elif choice == "5":
            current_user = decrypt_file(user_manager, current_user)
        elif choice == "6":
            current_user = identity_file_menu(user_manager, current_user)
        elif choice == "7":
            current_user = account_security_menu(user_manager, current_user)
        elif choice == "8":
            current_user = contact_menu(user_manager, current_user)
        elif choice == "9":
            print("Goodbye.")
            return
        else:
            print("Invalid option.")


def identity_file_menu(
    user_manager: UserManager, current_user: User | None
) -> User | None:
    """Show identity export and import options."""

    while True:
        print()
        print("Export/Import")
        print("1 Export private .petkey identity")
        print("2 Import private .petkey identity")
        print("3 Import public .petid contact")
        print("4 Export public .petid identity")
        print("5 Back")
        choice = input("Choose an option: ").strip()

        if choice == "1":
            current_user = export_identity(user_manager, current_user)
        elif choice == "2":
            current_user = import_identity(user_manager, current_user)
        elif choice == "3":
            current_user = import_public_identity(user_manager, current_user)
        elif choice == "4":
            current_user = export_public_identity(user_manager, current_user)
        elif choice == "5":
            return current_user
        else:
            print("Invalid option.")


def account_security_menu(
    user_manager: UserManager, current_user: User | None
) -> User | None:
    """Show account password and deletion options."""

    while True:
        print()
        print("Account Security")
        print("1 Change Password")
        print("2 Delete Account")
        print("3 Back")
        choice = input("Choose an option: ").strip()

        if choice == "1":
            current_user = change_password(user_manager, current_user)
        elif choice == "2":
            current_user = delete_account(user_manager, current_user)
        elif choice == "3":
            return current_user
        else:
            print("Invalid option.")


def contact_menu(
    user_manager: UserManager, current_user: User | None
) -> User | None:
    """Show contact management options."""

    while True:
        print()
        print("Manage Contacts")
        print("1 Remove Contact")
        print("2 Back")
        choice = input("Choose an option: ").strip()

        if choice == "1":
            current_user = remove_contact(user_manager, current_user)
        elif choice == "2":
            return current_user
        else:
            print("Invalid option.")


def show_users(user_manager: UserManager) -> None:
    """Display all local accounts and imported public contacts."""

    identities = user_manager.retrieve_identities()
    if not identities:
        print("No identities found.")
        return

    print("Known identities:")
    for identity in identities:
        kind = " (contact)" if identity.is_contact else ""
        print(f"- {identity.username}{kind}: {identity.uuid}")


def browse_users(user_manager: UserManager) -> None:
    """Prompt for usernames and show their UUIDs, or list all users when blank."""

    selected_users = prompt_recipient_users(
        user_manager,
        blank_mode="list_all",
    )
    if selected_users is None:
        return

    print("Selected users:")
    for identity in selected_users:
        kind = " (contact)" if identity.is_contact else ""
        print(f"- {identity.username}{kind}: {identity.uuid}")


def prompt_recipient_users(
    user_manager: UserManager,
    *,
    blank_mode: str,
) -> list[Identity] | None:
    """Prompt for usernames and return matching recipient identities."""

    while True:
        recipient_input = input(
            "Usernames (comma-separated, leave blank for connected user only): "
        ).strip()
        if not recipient_input:
            if blank_mode == "list_all":
                show_users(user_manager)
                return None
            return []

        recipient_usernames = [
            recipient.strip()
            for recipient in recipient_input.split(",")
            if recipient.strip()
        ]
        if not recipient_usernames:
            print("Please enter at least one username.")
            continue

        users_by_username = {
            identity.username: identity
            for identity in user_manager.retrieve_identities()
        }
        selected_users: list[Identity] = []
        missing_usernames: list[str] = []

        for username in recipient_usernames:
            identity = users_by_username.get(username)
            if identity is None:
                missing_usernames.append(username)
                continue
            if all(
                existing_identity.uuid != identity.uuid
                for existing_identity in selected_users
            ):
                selected_users.append(identity)

        if missing_usernames:
            print("Unknown usernames: " + ", ".join(missing_usernames))
            continue

        return selected_users


def encrypt_file(user_manager: UserManager, current_user: User | None) -> User | None:
    """Prompt for a file and recipient usernames, then encrypt the file."""

    if current_user is None:
        print("Authentication required.")
        current_user = login(user_manager)
        if current_user is None:
            return None

    input_path = input("File path: ").strip()
    selected_users = prompt_recipient_users(
        user_manager,
        blank_mode="self_only",
    )
    if selected_users is None:
        return current_user

    recipient_uuids = [user.uuid for user in selected_users]
    if current_user.uuid not in recipient_uuids:
        recipient_uuids.insert(0, current_user.uuid)

    encryption_manager = EncryptionManager(user_manager.database_manager, user_manager)
    try:
        result = encryption_manager.encrypt_file(
            Path(input_path),
            recipient_uuids,
            owner_uuid=current_user.uuid,
        )
    except Exception as error:
        print(error)
        return current_user

    print(f"Encrypted file created: {result.output_path}")
    return current_user


def decrypt_file(user_manager: UserManager, current_user: User | None) -> User | None:
    """Prompt for a PET file and decrypt it for the connected user."""

    if current_user is None:
        print("Authentication required.")
        current_user = login(user_manager)
        if current_user is None:
            return None

    input_path = input("PET file path: ").strip()
    decryption_manager = DecryptionManager(user_manager)
    try:
        result = decryption_manager.decrypt_file(Path(input_path), current_user.uuid)
    except Exception as error:
        print(error)
        return current_user

    print(f"Decrypted file created: {result.output_path}")
    return current_user


def change_password(
    user_manager: UserManager, current_user: User | None
) -> User | None:
    """Prompt the connected user to change their password."""

    if current_user is None:
        print("Authentication required.")
        current_user = login(user_manager)
        if current_user is None:
            return None

    current_password = getpass("Current password: ")
    new_password = getpass("New password: ")
    confirm_password = getpass("Confirm new password: ")

    if new_password != confirm_password:
        print("Passwords do not match.")
        return current_user

    try:
        updated_user = user_manager.change_password(
            current_user.uuid,
            current_password,
            new_password,
        )
    except ValueError as error:
        print(error)
        return current_user

    print(f"Password updated for {updated_user.username}.")
    return current_user


def delete_account(
    user_manager: UserManager, current_user: User | None
) -> User | None:
    """Confirm and delete the connected user's account."""

    if current_user is None:
        print("Authentication required. Log in before deleting an account.")
        return None

    confirmation = input(
        "Are you sure you want to delete your account? (y/N): "
    ).strip().lower()
    if confirmation != "y":
        print("Account deletion cancelled.")
        return current_user

    password = getpass("Password: ")
    typed_confirmation = input(
        'Type exactly "I want to delete my account" to confirm: '
    )
    if typed_confirmation != "I want to delete my account":
        print("Confirmation text did not match. Account not deleted.")
        return current_user

    try:
        user_manager.delete_account(current_user.uuid, password)
    except ValueError as error:
        print(error)
        return current_user
    except RuntimeError as error:
        print(error)
        return None

    print("Your account has been deleted.")
    return None


def remove_contact(
    user_manager: UserManager, current_user: User | None
) -> User | None:
    """Remove a public contact while authenticated."""

    if current_user is None:
        print("Authentication required.")
        current_user = login(user_manager)
        if current_user is None:
            return None

    contacts = user_manager.retrieve_contacts()
    if not contacts:
        print("No public contacts found.")
        return current_user

    print("Public contacts:")
    for contact in contacts:
        print(f"- {contact.username}: {contact.uuid}")

    selected_contact = input("Contact username or UUID to remove: ").strip()
    contact = next(
        (
            candidate
            for candidate in contacts
            if candidate.uuid == selected_contact
            or candidate.username.casefold() == selected_contact.casefold()
        ),
        None,
    )
    if contact is None:
        print("Unknown contact.")
        return current_user

    confirmation = input(
        f'Remove contact "{contact.username}"? (y/N): '
    ).strip().lower()
    if confirmation != "y":
        print("Contact removal cancelled.")
        return current_user

    try:
        removed_contact = user_manager.delete_contact(contact.uuid)
    except ValueError as error:
        print(error)
        return current_user

    print(f"Contact removed: {removed_contact.username}.")
    return current_user


def export_identity(
    user_manager: UserManager, current_user: User | None
) -> User | None:
    """Export the connected user's private identity to an encrypted .petkey file."""

    if current_user is None:
        print("Authentication required.")
        current_user = login(user_manager)
        if current_user is None:
            return None

    print("This .petkey file contains your private key. Do not share it.")
    output_path = input("Export path (.petkey, optional): ").strip()
    export_passphrase = getpass("Export passphrase: ")
    confirm_passphrase = getpass("Confirm export passphrase: ")
    if export_passphrase != confirm_passphrase:
        print("Passphrases do not match.")
        return current_user

    petkey_manager = PetKeyManager(user_manager)
    try:
        result_path = petkey_manager.export_identity(
            current_user.uuid,
            output_path or None,
            export_passphrase,
        )
    except Exception as error:
        print(error)
        return current_user

    print(f"Identity exported: {result_path}")
    return current_user


def import_identity(
    user_manager: UserManager, current_user: User | None
) -> User | None:
    """Import a private .petkey file without switching the active user."""

    if current_user is None:
        print("Authentication required.")
        current_user = login(user_manager)
        if current_user is None:
            return None

    print("Only import your own private identity file; never import a friend's.")
    input_path = input("PETKEY file path: ").strip()
    export_passphrase = getpass("Export passphrase: ")
    user_password = getpass("User password: ")
    confirm_password = getpass("Confirm user password: ")
    if user_password != confirm_password:
        print("Passwords do not match.")
        return current_user

    petkey_manager = PetKeyManager(user_manager)
    try:
        imported_user = petkey_manager.import_identity(
            Path(input_path), export_passphrase, user_password
        )
    except ExistingUserIdentityError as error:
        confirmation = input(
            f"An account with UUID {error.user_uuid} already exists. "
            "This permanently replaces its account details and password. "
            "Restore this identity? (y/N): "
        ).strip().lower()
        if confirmation != "y":
            print("Identity restore cancelled.")
            return current_user
        try:
            imported_user = petkey_manager.import_identity(
                Path(input_path),
                export_passphrase,
                user_password,
                confirm_existing=True,
            )
        except (OSError, PermissionError, ValueError, RuntimeError) as import_error:
            print(import_error)
            return current_user
    except (OSError, PermissionError, ValueError, RuntimeError) as error:
        print(error)
        return current_user

    print(
        f"Identity restored for {imported_user.username} ({imported_user.uuid})."
    )
    print("Your active connection was not changed.")
    return user_manager.get_user_by_uuid(current_user.uuid)


def import_public_identity(
    user_manager: UserManager,
    current_user: User | None,
) -> User | None:
    """Import a public identity as a contact without creating an account."""

    if current_user is None:
        print("Authentication required.")
        current_user = login(user_manager)
        if current_user is None:
            return None

    input_path = input("Public identity file path (.petid): ").strip()
    petkey_manager = PetKeyManager(user_manager)
    try:
        contact, fingerprint = petkey_manager.import_public_identity(
            Path(input_path)
        )
    except (OSError, ValueError, RuntimeError) as error:
        print(error)
        return current_user

    print(f"Public contact imported: {contact.username} ({contact.uuid})")
    print(f"Fingerprint: {fingerprint}")
    print("Verify the fingerprint with your contact through another trusted channel.")
    return current_user


def export_public_identity(
    user_manager: UserManager, current_user: User | None
) -> User | None:
    """Export the connected user's public identity for sharing."""

    if current_user is None:
        print("Authentication required.")
        current_user = login(user_manager)
        if current_user is None:
            return None

    output_path = input("Public identity export path (.petid, optional): ").strip()
    petkey_manager = PetKeyManager(user_manager)
    try:
        result_path, fingerprint = petkey_manager.export_public_identity(
            current_user.uuid,
            output_path or None,
        )
    except (OSError, ValueError) as error:
        print(error)
        return current_user

    print(f"Public identity exported: {result_path}")
    print(f"Fingerprint: {fingerprint}")
    print("Share this .petid file, not your private .petkey file.")
    return current_user


def create_account(user_manager: UserManager) -> User | None:
    """Prompt for account details and create a new user."""

    username = input("Username: ").strip()
    password = getpass("Password: ")
    confirm_password = getpass("Confirm password: ")

    if password != confirm_password:
        print("Passwords do not match.")
        return

    try:
        result = user_manager.create_account(username, password)
    except ValueError as error:
        print(error)
        return None

    print("User created successfully")
    print(result.user.uuid)
    print(result.public_key_fingerprint)
    return result.user


def login(user_manager: UserManager) -> User | None:
    """Prompt for credentials and log the user in."""

    username = input("Username: ").strip()
    password = getpass("Password: ")

    try:
        user = user_manager.login(username, password)
    except ValueError as error:
        print(error)
        return None

    print(f"Welcome back, {user.username}.")
    return user
