"""Durable JSON account records with SQL workspace identities."""

from contextlib import contextmanager
from datetime import datetime
import os
from pathlib import Path
from secrets import token_urlsafe
from tempfile import NamedTemporaryFile
from typing import Iterator, Literal

from filelock import FileLock
from pydantic import BaseModel, Field, ValidationError
from sqlalchemy import select

from app.core.config import settings
from app.models.user_model import UserModel
from app.repositories.db import SessionLocal


class Account(BaseModel):
    id: str
    email: str
    hashed_password: str
    tenant_id: str
    role: Literal["admin", "analyst", "viewer"]
    is_active: bool
    created_at: datetime


class AccountFile(BaseModel):
    version: Literal[1] = 1
    accounts: dict[str, Account] = Field(default_factory=dict)


class AccountConflict(Exception):
    """A saved account conflicts with a different SQL identity."""


def _atomic_write(path: Path, contents: str) -> None:
    with NamedTemporaryFile(
        mode="w", encoding="utf-8", dir=path.parent, prefix=path.name + ".", delete=False,
    ) as temporary:
        temp_path = Path(temporary.name)
        try:
            temporary.write(contents)
            temporary.flush()
            os.fsync(temporary.fileno())
            temporary.close()
            os.replace(temp_path, path)
        finally:
            temporary.close()
            temp_path.unlink(missing_ok=True)


@contextmanager
def locked_accounts() -> Iterator[tuple[Path, AccountFile]]:
    path = Path(settings.AUTH_ACCOUNTS_FILE).expanduser().resolve()
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with FileLock(str(path) + ".lock", timeout=5):
        try:
            data = AccountFile.model_validate_json(path.read_text(encoding="utf-8")) if path.exists() else AccountFile()
        except ValidationError:
            raise ValueError("The JSON account file has an invalid format") from None
        yield path, data


def save_accounts(path: Path, data: AccountFile) -> None:
    _atomic_write(path, data.model_dump_json(indent=2) + "\n")


def account_from_user(user: UserModel) -> Account:
    return Account(
        id=user.id,
        email=user.email,
        hashed_password=user.hashed_password,
        tenant_id=user.tenant_id,
        role=user.role,
        is_active=user.is_active,
        created_at=user.created_at,
    )


def project_account(session, account: Account) -> UserModel:
    user = session.get(UserModel, account.id)
    if user is None:
        user = UserModel(**account.model_dump())
        session.add(user)
    elif user.email.casefold() != account.email.casefold() or user.tenant_id != account.tenant_id:
        raise AccountConflict("The saved account and database identity disagree")
    else:
        user.hashed_password = account.hashed_password
        user.role = account.role
        user.is_active = account.is_active
    return user


def initialize_accounts() -> None:
    """Import legacy SQL accounts and restore missing SQL identities at startup."""
    with locked_accounts() as (path, data), SessionLocal() as session:
        changed = not path.exists()
        for user in session.scalars(select(UserModel)):
            key = user.email.casefold()
            if key not in data.accounts:
                data.accounts[key] = account_from_user(user)
                changed = True
            elif data.accounts[key].id != user.id:
                raise AccountConflict("Two accounts use the same email address")
        for key, account in data.accounts.items():
            if key != account.email.casefold():
                raise AccountConflict("An account email key is invalid")
            project_account(session, account)
        session.flush()
        if changed:
            save_accounts(path, data)
        session.commit()


def initialize_signing_key() -> None:
    """Keep a generated local signing key across restarts when none is configured."""
    if settings.JWT_SECRET_KEY or settings.SECRET_KEY:
        return
    with locked_accounts() as (path, _):
        key_path = path.with_suffix(".jwt-key")
        if not key_path.exists():
            _atomic_write(key_path, token_urlsafe(48) + "\n")
        key = key_path.read_text(encoding="utf-8").strip()
        if len(key) < 32:
            raise ValueError("The local JWT signing key is invalid")
        settings.JWT_SECRET_KEY = key
