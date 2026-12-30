from pydantic import BaseModel, Field


class HealthResponse(BaseModel):
    status: str
    database: str
    version: str
    phase: int
    auth_configured: bool
    auto_scan_enabled: bool


class AuthStatusResponse(BaseModel):
    is_configured: bool
    is_authenticated: bool


class PasscodeRequest(BaseModel):
    passcode: str = Field(min_length=8, max_length=128)


class AuthActionResponse(BaseModel):
    is_configured: bool
    is_authenticated: bool
    message: str
