# PromptFence Backend

FastAPI + SQLAlchemy + SQLite backend for PromptFence with `HTTPBearer` JWT auth, `/analyze`, and `/history`.

## Run Locally (Windows PowerShell)
```powershell
cd C:\Users\acer\OneDrive\Desktop\promptfence-backend
.\.venv\Scripts\Activate.ps1
uvicorn main:app --reload
