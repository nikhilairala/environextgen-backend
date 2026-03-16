# main.py — EnviroNextGen FastAPI Backend
# Upgraded: Refresh tokens + token blacklisting (logout invalidation)

from fastapi import FastAPI, HTTPException, Depends, status, Body
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel, EmailStr
from typing import Optional
import psycopg2, psycopg2.extras
import bcrypt, jwt, os, secrets, smtplib
from email.mime.text import MIMEText
from datetime import datetime, timedelta
from dotenv import load_dotenv

load_dotenv()

app = FastAPI(title="EnviroNextGen API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

security = HTTPBearer()

# ── Root route ─────────────────────────────────────
@app.get("/")
def root():
    return {"status": "ok", "message": "🌱 EnviroNextGen FastAPI is running"}

# ── In-memory token blacklist ──────────────────────
blacklisted_tokens: set = set()

# ── DB connection ──────────────────────────────────
def get_db():
    conn = psycopg2.connect(os.getenv("DATABASE_URL"))
    conn.autocommit = True
    try:
        yield conn
    finally:
        conn.close()

# ── JWT helpers ────────────────────────────────────
SECRET = os.getenv("JWT_SECRET", "change_me")
ACCESS_TOKEN_EXPIRE_MINUTES = 15
REFRESH_TOKEN_EXPIRE_DAYS = 7

def create_access_token(data: dict) -> str:
    payload = {
        **data,
        "type": "access",
        "exp": datetime.utcnow() + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    }
    return jwt.encode(payload, SECRET, algorithm="HS256")

def create_refresh_token(data: dict) -> str:
    payload = {
        **data,
        "type": "refresh",
        "exp": datetime.utcnow() + timedelta(days=REFRESH_TOKEN_EXPIRE_DAYS)
    }
    return jwt.encode(payload, SECRET, algorithm="HS256")

def verify_token(credentials: HTTPAuthorizationCredentials = Depends(security)):
    token = credentials.credentials
    try:
        payload = jwt.decode(token, SECRET, algorithms=["HS256"])
        if payload.get("type") != "access":
            raise HTTPException(status_code=403, detail="Invalid token type. Use access token.")
        return payload
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Access token expired. Please refresh.")
    except Exception:
        raise HTTPException(status_code=403, detail="Invalid token.")

# ── Schemas ────────────────────────────────────────
class SignupRequest(BaseModel):
    username: str
    email: EmailStr
    password: str
    first_name: Optional[str] = None
    last_name: Optional[str] = None

class LoginRequest(BaseModel):
    identity: str
    password: str

class RefreshRequest(BaseModel):
    refresh_token: str

class LogoutRequest(BaseModel):
    refresh_token: str

class ForgotPasswordRequest(BaseModel):
    email: EmailStr

class ResetPasswordRequest(BaseModel):
    token: str
    password: str

class EmissionCreate(BaseModel):
    scope: int
    category: Optional[str] = None
    activity: str
    quantity: float
    unit: str
    co2_equivalent: Optional[float] = None
    recorded_date: Optional[str] = None
    notes: Optional[str] = None

# ── Auth routes ────────────────────────────────────
@app.post("/api/auth/signup", status_code=201)
def signup(body: SignupRequest, db=Depends(get_db)):
    cur = db.cursor(cursor_factory=psycopg2.extras.RealDictCursor)

    cur.execute("SELECT id FROM profiles WHERE email=%s OR username=%s", (body.email, body.username))
    if cur.fetchone():
        raise HTTPException(status_code=409, detail="Email or username already registered.")

    hashed = bcrypt.hashpw(body.password.encode(), bcrypt.gensalt(12)).decode()
    cur.execute(
        "INSERT INTO profiles (username,email,password_hash,first_name,last_name) VALUES (%s,%s,%s,%s,%s) RETURNING id,username,email",
        (body.username, body.email, hashed, body.first_name, body.last_name)
    )
    user = cur.fetchone()
    token_data = {"id": str(user["id"]), "email": user["email"], "username": user["username"]}

    return {
        "message": "Account created!",
        "access_token": create_access_token(token_data),
        "refresh_token": create_refresh_token(token_data),
        "token_type": "bearer",
        "user": dict(user)
    }

@app.post("/api/auth/login")
def login(body: LoginRequest, db=Depends(get_db)):
    cur = db.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
    cur.execute("SELECT * FROM profiles WHERE email=%s OR username=%s", (body.identity, body.identity))
    user = cur.fetchone()

    if not user or not bcrypt.checkpw(body.password.encode(), user["password_hash"].encode()):
        raise HTTPException(status_code=401, detail="Invalid credentials.")

    token_data = {"id": str(user["id"]), "email": user["email"], "username": user["username"]}

    return {
        "message": "Login successful!",
        "access_token": create_access_token(token_data),
        "refresh_token": create_refresh_token(token_data),
        "token_type": "bearer",
        "user": {
            "id": str(user["id"]),
            "username": user["username"],
            "email": user["email"],
            "first_name": user["first_name"],
            "last_name": user["last_name"]
        }
    }

@app.post("/api/auth/refresh")
def refresh_token(body: RefreshRequest):
    token = body.refresh_token

    if token in blacklisted_tokens:
        raise HTTPException(status_code=401, detail="Refresh token has been revoked. Please log in again.")

    try:
        payload = jwt.decode(token, SECRET, algorithms=["HS256"])
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Refresh token expired. Please log in again.")
    except Exception:
        raise HTTPException(status_code=403, detail="Invalid refresh token.")

    if payload.get("type") != "refresh":
        raise HTTPException(status_code=403, detail="Invalid token type.")

    token_data = {"id": payload["id"], "email": payload["email"], "username": payload["username"]}
    return {
        "access_token": create_access_token(token_data),
        "token_type": "bearer"
    }

@app.post("/api/auth/logout")
def logout(body: LogoutRequest):
    blacklisted_tokens.add(body.refresh_token)
    return {"message": "Logged out successfully."}

@app.post("/api/auth/forgot-password")
def forgot_password(body: ForgotPasswordRequest, db=Depends(get_db)):
    cur = db.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
    cur.execute("SELECT id FROM profiles WHERE email=%s", (body.email,))
    user = cur.fetchone()

    if user:
        token = secrets.token_hex(32)
        expires = datetime.utcnow() + timedelta(hours=1)
        cur.execute("UPDATE profiles SET reset_token=%s, reset_token_expires=%s WHERE id=%s",
                    (token, expires, user["id"]))

        reset_url = f"{os.getenv('FRONTEND_URL', 'http://localhost')}/reset-password.html?token={token}"
        try:
            msg = MIMEText(
                f"Hi,\n\nReset your EnviroNextGen password here:\n{reset_url}\n\nExpires in 1 hour.\n\n— EnviroNextGen Team",
                "plain"
            )
            msg["Subject"] = "EnviroNextGen — Reset Your Password"
            msg["From"] = os.getenv("EMAIL_USER")
            msg["To"] = body.email
            with smtplib.SMTP(os.getenv("EMAIL_HOST", "smtp.gmail.com"), int(os.getenv("EMAIL_PORT", 587))) as s:
                s.starttls()
                s.login(os.getenv("EMAIL_USER"), os.getenv("EMAIL_PASS"))
                s.send_message(msg)
        except Exception as e:
            print("Email send error:", e)

    return {"message": "If that email exists, a reset link has been sent."}

@app.post("/api/auth/reset-password")
def reset_password(body: ResetPasswordRequest, db=Depends(get_db)):
    cur = db.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
    cur.execute(
        "SELECT id FROM profiles WHERE reset_token=%s AND reset_token_expires > NOW()", (body.token,)
    )
    user = cur.fetchone()
    if not user:
        raise HTTPException(status_code=400, detail="Invalid or expired token.")

    hashed = bcrypt.hashpw(body.password.encode(), bcrypt.gensalt(12)).decode()
    cur.execute(
        "UPDATE profiles SET password_hash=%s, reset_token=NULL, reset_token_expires=NULL WHERE id=%s",
        (hashed, user["id"])
    )
    return {"message": "Password reset successfully. You can now log in."}

# ── Emissions routes ───────────────────────────────
@app.get("/api/emissions")
def get_emissions(user=Depends(verify_token), db=Depends(get_db)):
    cur = db.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
    cur.execute("SELECT * FROM emissions WHERE user_id=%s ORDER BY recorded_date DESC", (user["id"],))
    return {"emissions": [dict(r) for r in cur.fetchall()]}

@app.get("/api/emissions/summary")
def emissions_summary(user=Depends(verify_token), db=Depends(get_db)):
    cur = db.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
    cur.execute(
        "SELECT scope, SUM(co2_equivalent) as total FROM emissions WHERE user_id=%s GROUP BY scope",
        (user["id"],)
    )
    summary = {"scope1": 0.0, "scope2": 0.0, "scope3": 0.0, "total": 0.0}
    for row in cur.fetchall():
        key = f"scope{row['scope']}"
        val = float(row["total"] or 0)
        summary[key] = val
        summary["total"] += val
    return {"summary": summary}

@app.post("/api/emissions", status_code=201)
def log_emission(body: EmissionCreate, user=Depends(verify_token), db=Depends(get_db)):
    cur = db.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
    cur.execute(
        """INSERT INTO emissions
             (user_id, scope, category, activity, quantity, unit, co2_equivalent, recorded_date, notes)
           VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING *""",
        (
            user["id"], body.scope, body.category, body.activity,
            body.quantity, body.unit, body.co2_equivalent,
            body.recorded_date or datetime.utcnow().date(), body.notes
        )
    )
    return {"message": "Emission logged!", "emission": dict(cur.fetchone())}

@app.delete("/api/emissions/{emission_id}")
def delete_emission(emission_id: str, user=Depends(verify_token), db=Depends(get_db)):
    cur = db.cursor()
    cur.execute(
        "DELETE FROM emissions WHERE id=%s AND user_id=%s RETURNING id",
        (emission_id, user["id"])
    )
    if not cur.fetchone():
        raise HTTPException(status_code=404, detail="Record not found.")
    return {"message": "Emission record deleted."}

# ── Health check ───────────────────────────────────
@app.get("/api/health")
def health():
    return {"status": "ok", "message": "🌱 EnviroNextGen FastAPI is running"}