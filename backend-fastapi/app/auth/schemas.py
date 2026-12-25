from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field
from pydantic.alias_generators import to_camel


class CamelModel(BaseModel):
    """Pydantic base matching the frontend camelCase REST contract."""

    model_config = ConfigDict(
        alias_generator=to_camel,
        populate_by_name=True,
        from_attributes=True,
    )


class LoginRequest(CamelModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class UserInfo(CamelModel):
    id: int
    username: str
    display_name: str
    role: str


class CsrfInfo(CamelModel):
    header_name: str
    parameter_name: str
    token: str
