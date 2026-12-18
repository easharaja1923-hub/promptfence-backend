from datetime import datetime
from sqlalchemy import Boolean, Column, DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import relationship
from database import Base


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    email = Column(String, unique=True, index=True, nullable=False)
    password_hash = Column(String, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)

    analyses = relationship("PromptAnalysis", back_populates="user")


class PromptAnalysis(Base):
    __tablename__ = "prompt_analyses"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)

    prompt_text = Column(Text, nullable=False)
    verdict = Column(String, nullable=False)          # "Safe" or "Malicious"
    threat_category = Column(String, nullable=False)  # e.g. "prompt_injection", "none"
    risk_score = Column(Float, nullable=False)        # e.g. 0.0 to 100.0
    threat_level = Column(String, nullable=False)     # e.g. "low", "medium", "high"
    explanation = Column(Text, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)

    user = relationship("User", back_populates="analyses")
