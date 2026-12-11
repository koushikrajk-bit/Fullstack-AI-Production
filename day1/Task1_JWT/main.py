
import sqlite3
import os
from pathlib import Path
from dotenv import load_dotenv

from datetime import datetime, timedelta, timezone

from dotenv import load_dotenv
from jose import jwt, JWTError, ExpiredSignatureError
from passlib.context import CryptContext
from fastapi import FastAPI, HTTPException

# Load environment variables
load_dotenv()

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")

SECRET_KEY = os.getenv("SECRET_KEY")
ALGORITHM = os.getenv("ALGORITHM", "HS256")
ACCESS_TOKEN_EXPIRE_MINUTES = int(
    os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "30")
)

app = FastAPI(title="Week 7 - Task 1 JWT Authentication")

# Password hashing
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")


# Database connection
def get_db():
    return sqlite3.connect("users.db")


# Create users table
def create_database():
    conn = get_db()
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL
        )
    """)

    users = [
        ("arun", hash_password("arun123")),
        ("kumar", hash_password("kumar123"))
    ]

    for username, password in users:
        cursor.execute(
            "INSERT OR IGNORE INTO users (username, password) VALUES (?, ?)",
            (username, password)
        )

    conn.commit()
    conn.close()


# Hash password
def hash_password(password: str):
    return pwd_context.hash(password)


# Verify password
def verify_password(plain_password: str, hashed_password: str):
    return pwd_context.verify(plain_password, hashed_password)


# Create JWT access token
def create_access_token(data: dict, expires_minutes=30):
    to_encode = data.copy()

    expire = datetime.now(timezone.utc) + timedelta(
        minutes=expires_minutes
    )

    to_encode.update({"exp": expire})

    token = jwt.encode(
        to_encode,
        SECRET_KEY,
        algorithm=ALGORITHM
    )

    return token


# Decode and verify JWT token
def decode_token(token: str):
    try:
        payload = jwt.decode(
            token,
            SECRET_KEY,
            algorithms=[ALGORITHM]
        )
        return payload

    except ExpiredSignatureError:
        raise HTTPException(
            status_code=401,
            detail="Token expired"
        )

    except JWTError:
        raise HTTPException(
            status_code=401,
            detail="Invalid token"
        )


# Create database on startup
@app.on_event("startup")
def startup():
    create_database()


# Test JWT functions
@app.get("/test-jwt")
def test_jwt():
    token = create_access_token({"sub": "arun"})

    decoded = decode_token(token)

    return {
        "message": "Token created (30 min)",
        "token": token,
        "decoded": decoded
    }


# Test expired token
@app.get("/test-expired")
def test_expired():
    token = create_access_token(
        {"sub": "arun"},
        expires_minutes=-1
    )

    decode_token(token)

    return {"message": "Unexpected success"}


# Test tampered token
@app.get("/test-tampered")
def test_tampered():
    token = create_access_token({"sub": "arun"})

    tampered_token = token[:-5] + "XXXXX"

    decode_token(tampered_token)

    return {"message": "Unexpected success"}


# Test password hashing
@app.get("/test-password")
def test_password():
    conn = get_db()
    cursor = conn.cursor()

    cursor.execute("SELECT username, password FROM users")
    users = cursor.fetchall()

    conn.close()

    return [
        {
            "username": username,
            "password_hashed": password.startswith("$2"),
            "password_verified": verify_password(
                "arun123" if username == "arun" else "kumar123",
                password
            )
        }
        for username, password in users
    ]


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=8000)
