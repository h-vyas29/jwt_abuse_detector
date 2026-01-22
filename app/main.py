from fastapi import FastAPI
from schemas import JWTRequest, JWTAnalysisResponse, Issue
from detector import analyze_jwt

app = FastAPI(title="JWT Abuse Detector")


def calculate_risk(issues):
    if any(i["severity"] == "CRITICAL" for i in issues):
        return "CRITICAL"
    if any(i["severity"] == "HIGH" for i in issues):
        return "HIGH"
    if issues:
        return "MEDIUM"
    return "LOW"


@app.post("/analyze", response_model=JWTAnalysisResponse)
def analyze(request: JWTRequest):
    issues = analyze_jwt(request.token)
    risk = calculate_risk(issues)

    return {
        "overall_risk": risk,
        "issues": issues
    }


@app.get("/")
def health():
    return {"status": "JWT Abuse Detector running"}
