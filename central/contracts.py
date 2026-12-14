from datetime import datetime
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field


class Input(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)


class Login(Input):
    username: str = Field(min_length=1, max_length=80)
    password: str = Field(min_length=1, max_length=256)
    otp: str = Field(pattern=r"^[0-9]{6}$")


class NewOperator(Input):
    username: str = Field(pattern=r"^[a-zA-Z0-9_.@-]{1,80}$")
    password: str = Field(min_length=12, max_length=256)
    role: Literal["support", "senior", "server_admin", "super_admin"]
    server_ids: List[int] = Field(default_factory=list, max_length=1000)


class NewServer(Input):
    name: str = Field(min_length=1, max_length=120, pattern=r"\S")


class Enroll(Input):
    token: str = Field(min_length=16, max_length=256)


class AccountData(BaseModel):
    model_config = ConfigDict(extra="allow", allow_inf_nan=False)
    username: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$")
    domain: Optional[str] = Field(None, max_length=255)
    domains: List[str] = Field(default_factory=list, max_length=5000)
    status: Optional[str] = Field(None, max_length=64)
    metrics: Dict[str, Any] = Field(default_factory=dict, max_length=200)
    processes: List[Dict[str, Any]] = Field(default_factory=list, max_length=500)
    services: Dict[str, Any] = Field(default_factory=dict, max_length=100)
    events: List[Dict[str, Any]] = Field(default_factory=list, max_length=1000)


class Batch(Input):
    batch_id: str = Field(min_length=1, max_length=128)
    observed_at: datetime
    hostname: str = Field(default="", max_length=255)
    metrics: Dict[str, Any] = Field(default_factory=dict, max_length=200)
    capabilities: Dict[str, Any] = Field(default_factory=dict, max_length=200)
    services: Dict[str, Any] = Field(default_factory=dict, max_length=100)
    accounts: List[AccountData] = Field(default_factory=list, max_length=20000)
    inventory_complete: bool = False
    events: List[Dict[str, Any]] = Field(default_factory=list, max_length=2000)


class NewOperation(Input):
    kind: Literal["diagnostics", "backup_home", "restore_preview"]
    account_id: int
    confirmation: bool
    idempotency_key: str = Field(min_length=8, max_length=128)
    otp: Optional[str] = Field(None, pattern=r"^[0-9]{6}$")
    params: Dict[str, str] = Field(default_factory=dict, max_length=1)


class OperationResult(Input):
    status: Literal["success", "failed"]
    result: Dict[str, Any] = Field(default_factory=dict, max_length=200)


class NoteText(Input):
    text: str = Field(min_length=1, max_length=4000)


class ThresholdValues(Input):
    warning: float = Field(ge=0, le=100)
    critical: float = Field(gt=0, le=100)


class OperatorAccess(Input):
    role: Literal["support", "senior", "server_admin", "super_admin"]
    server_ids: List[int] = Field(default_factory=list, max_length=1000)
    disabled: bool
