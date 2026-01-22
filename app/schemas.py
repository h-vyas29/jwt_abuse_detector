from pydantic import BaseModel


class JWTRequest(BaseModel):
    token: str


class Issue(BaseModel):
    type: str
    severity: str
    message: str


class JWTAnalysisResponse(BaseModel):
    overall_risk: str
    issues: list[Issue]
