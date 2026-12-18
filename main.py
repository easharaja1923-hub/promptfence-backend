from fastapi import Depends, FastAPI, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
import jwt
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from auth import ALGORITHM, SECRET_KEY, create_access_token, hash_password, verify_password
from database import Base, engine, get_db
from detector import mock_detect_prompt
import models

Base.metadata.create_all(bind=engine)

app = FastAPI(title="PromptFence Backend")
bearer_scheme = HTTPBearer(auto_error=False)


class AuthRequest(BaseModel):
    email: str = Field(min_length=3, max_length=255)
    password: str = Field(min_length=6, max_length=128)


class AnalyzeRequest(BaseModel):
    prompt: str = Field(min_length=1, max_length=10000)


def get_current_user_id(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
) -> int:
    if not credentials or credentials.scheme.lower() != "bearer":
        raise HTTPException(status_code=401, detail="Missing or invalid Bearer token")

    try:
        payload = jwt.decode(credentials.credentials, SECRET_KEY, algorithms=[ALGORITHM])
        return int(payload["sub"])
    except Exception:
        raise HTTPException(status_code=401, detail="Invalid or expired token")


@app.get("/")
def home():
    return {"status": "ok", "message": "PromptFence backend is running"}


@app.post("/auth/register", status_code=status.HTTP_201_CREATED)
def register(payload: AuthRequest, db: Session = Depends(get_db)):
    email = payload.email.strip().lower()
    existing = db.query(models.User).filter(models.User.email == email).first()
    if existing:
        raise HTTPException(status_code=400, detail="Email already registered")

    user = models.User(email=email, password_hash=hash_password(payload.password))
    db.add(user)
    db.commit()
    db.refresh(user)
    return {"id": user.id, "email": user.email, "message": "Registered successfully"}


@app.post("/auth/login")
def login(payload: AuthRequest, db: Session = Depends(get_db)):
    email = payload.email.strip().lower()
    user = db.query(models.User).filter(models.User.email == email).first()
    if not user or not verify_password(payload.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Invalid email or password")

    token = create_access_token(user.id)
    return {"access_token": token, "token_type": "bearer"}


@app.post("/analyze")
def analyze_prompt(
    payload: AnalyzeRequest,
    user_id: int = Depends(get_current_user_id),
    db: Session = Depends(get_db),
):
    clean_prompt = payload.prompt.strip()
    if not clean_prompt:
        raise HTTPException(status_code=400, detail="Prompt cannot be empty")

    result = mock_detect_prompt(clean_prompt)

    record = models.PromptAnalysis(
        user_id=user_id,
        prompt_text=clean_prompt,
        verdict=result["verdict"],
        threat_category=result["threat_category"],
        risk_score=result["risk_score"],
        threat_level=result["threat_level"],
        explanation=result["explanation"],
    )
    db.add(record)
    db.commit()
    db.refresh(record)

    return {
        "id": record.id,
        "verdict": record.verdict,
        "threat_category": record.threat_category,
        "risk_score": record.risk_score,
        "threat_level": record.threat_level,
        "explanation": record.explanation,
    }


@app.get("/history")
def get_history(
    user_id: int = Depends(get_current_user_id),
    db: Session = Depends(get_db),
):
    rows = (
        db.query(models.PromptAnalysis)
        .filter(models.PromptAnalysis.user_id == user_id)
        .order_by(models.PromptAnalysis.id.desc())
        .all()
    )
    return [
        {
            "id": r.id,
            "prompt": r.prompt_text,
            "verdict": r.verdict,
            "threat_category": r.threat_category,
            "risk_score": r.risk_score,
            "threat_level": r.threat_level,
            "explanation": r.explanation,
            "created_at": r.created_at,
        }
        for r in rows
    ]
