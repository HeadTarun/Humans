"""Public account signup, sign-in, and tenant-scoped user administration."""

import os
from contextlib import nullcontext
from datetime import datetime, timezone
from secrets import compare_digest
from typing import Literal
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.routing import APIRoute
from filelock import Timeout
from pydantic import BaseModel, EmailStr, Field, field_validator
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError

from app.api.auth import check_rate_limit, verify_jwt_token
from app.api.jwt_auth import create_access_token, get_current_user, require_role
from app.core.config import settings
from app.core.security import hash_password, verify_password
from app.models.user_model import UserModel
from app.repositories.auth_accounts import Account, AccountFile, account_from_user, locked_accounts, project_account, save_accounts
from app.repositories.db import SessionLocal

Role = Literal["admin", "analyst", "viewer"]


class AccountRoute(APIRoute):
    def get_route_handler(self):
        handle = super().get_route_handler()

        async def private_handler(request: Request):
            try:
                return await handle(request)
            except RequestValidationError as error:
                detail = [{key: item[key] for key in ("loc", "msg", "type")} for item in error.errors()]
                return JSONResponse({"detail": detail}, status_code=422)
            except Timeout:
                raise HTTPException(503, "The account store is busy. Please try again.") from None

        return private_handler


router = APIRouter(route_class=AccountRoute)


class LoginRequest(BaseModel):
    email: EmailStr = Field(max_length=255)
    password: str = Field(min_length=1, max_length=72, repr=False)

    @field_validator("password")
    @classmethod
    def bcrypt_size(cls, value: str) -> str:
        if len(value.encode("utf-8")) > 72:
            raise ValueError("Password must fit within 72 UTF-8 bytes")
        return value


class SignupRequest(LoginRequest):
    password: str = Field(min_length=8, max_length=72, repr=False)


class RegisterRequest(SignupRequest):
    role: Role = "analyst"
    tenant_id: str = Field("default_tenant", min_length=2, max_length=64)


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int
    user_id: str
    email: str
    role: Role
    tenant_id: str


class UserResponse(BaseModel):
    id: str
    email: str
    role: Role
    tenant_id: str
    is_active: bool
    created_at: datetime
    last_login: datetime | None


class RoleUpdateRequest(BaseModel):
    role: Role


async def limit_auth_requests(request: Request) -> None:
    check_rate_limit(request, scope="accounts")


def user_response(user: UserModel) -> UserResponse:
    return UserResponse.model_validate(user, from_attributes=True)


def account_backup():
    if settings.APP_ENV == "production":
        return nullcontext((None, AccountFile()))
    return locked_accounts()


def new_account(body: SignupRequest, role: Role, tenant_id: str) -> UserResponse:
    email = body.email.casefold()
    credential = hash_password(body.password)
    account = Account(
        id=str(uuid4()), email=email, hashed_password=credential, role=role,
        tenant_id=tenant_id, is_active=True, created_at=datetime.now(timezone.utc),
    )
    with account_backup() as (path, data), SessionLocal() as session:
        exists = session.scalar(select(UserModel.id).where(func.lower(UserModel.email) == email).limit(1))
        if email in data.accounts or exists:
            raise HTTPException(409, "Email already registered")
        user = project_account(session, account)
        try:
            session.flush()
        except IntegrityError:
            raise HTTPException(409, "Email already registered") from None
        response = user_response(user)
        if path is not None:
            data.accounts[email] = account
            save_accounts(path, data)
        session.commit()
        return response


@router.post(
    "/signup", response_model=UserResponse, status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(limit_auth_requests)],
)
def signup(body: SignupRequest):
    """Register a standard account with a server-assigned private workspace."""
    return new_account(body, "analyst", f"personal-{uuid4().hex}")


def matches_configured_secret(provided: str, configured: str) -> bool:
    return bool(provided and configured and compare_digest(provided.encode(), configured.encode()))


@router.post(
    "/register", response_model=UserResponse, status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(limit_auth_requests)],
)
async def register(body: RegisterRequest, request: Request):
    """Provision an account through an authorized administrator or server operator."""
    from starlette.concurrency import run_in_threadpool

    bootstrap = matches_configured_secret(
        request.headers.get("X-Bootstrap-Token", ""), os.environ.get("ADMIN_BOOTSTRAP_TOKEN", settings.ADMIN_BOOTSTRAP_TOKEN),
    )
    service = matches_configured_secret(request.headers.get("X-API-Key", ""), settings.SECRET_KEY)
    if not (bootstrap or service):
        administrator = await verify_jwt_token(request)
        if not administrator.is_admin() or administrator.tenant_id != body.tenant_id:
            raise HTTPException(403, "An administrator can provision accounts only in their workspace")

    return await run_in_threadpool(new_account, body, "admin" if bootstrap else body.role, body.tenant_id)


@router.post("/login", response_model=TokenResponse, dependencies=[Depends(limit_auth_requests)])
def login(body: LoginRequest):
    key = body.email.casefold()
    with account_backup() as (path, data), SessionLocal() as session:
        account = data.accounts.get(key)
        migrated = False
        if account is None:
            legacy = session.scalar(select(UserModel).where(func.lower(UserModel.email) == key).limit(1))
            if legacy is not None:
                account = account_from_user(legacy)
                migrated = True

        if account is None or not verify_password(body.password, account.hashed_password):
            raise HTTPException(401, "Invalid email or password")
        if not account.is_active:
            raise HTTPException(403, "Account is disabled")

        user = project_account(session, account)
        user.last_login = datetime.now(timezone.utc)
        if migrated and path is not None:
            data.accounts[key] = account
            save_accounts(path, data)
        session.commit()
        token = create_access_token(user.id, user.email, user.role, user.tenant_id)
        return TokenResponse(
            access_token=token, expires_in=settings.JWT_EXPIRE_MINUTES * 60,
            user_id=user.id, email=user.email, role=user.role, tenant_id=user.tenant_id,
        )


@router.get("/me", response_model=UserResponse)
def me(current_user: UserModel = Depends(get_current_user)):
    return user_response(current_user)


@router.get("/", response_model=list[UserResponse])
def list_users(admin: UserModel = Depends(require_role("admin"))):
    with SessionLocal() as session:
        users = session.scalars(select(UserModel).where(
            UserModel.tenant_id == admin.tenant_id,
        ).order_by(UserModel.created_at))
        return [user_response(user) for user in users]


def update_user(user_id: str, admin: UserModel, *, role: Role | None = None, deactivate: bool = False):
    with account_backup() as (path, data), SessionLocal() as session:
        user = session.get(UserModel, user_id, with_for_update=True)
        if user is None or user.tenant_id != admin.tenant_id:
            raise HTTPException(404, "User not found")
        key = user.email.casefold()
        account = data.accounts.get(key) or account_from_user(user)
        if role is not None:
            account.role = role
        if deactivate:
            account.is_active = False
        user = project_account(session, account)
        session.flush()
        if path is not None:
            data.accounts[key] = account
            save_accounts(path, data)
        response = user_response(user)
        session.commit()
        return response


@router.patch("/{user_id}/role", response_model=UserResponse)
def update_role(user_id: str, body: RoleUpdateRequest, admin: UserModel = Depends(require_role("admin"))):
    return update_user(user_id, admin, role=body.role)


@router.delete("/{user_id}", status_code=status.HTTP_204_NO_CONTENT)
def deactivate_user(user_id: str, admin: UserModel = Depends(require_role("admin"))):
    update_user(user_id, admin, deactivate=True)
