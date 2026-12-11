
import os
from pathlib import Path
from datetime import datetime, timedelta, timezone
from contextlib import asynccontextmanager

import psycopg2
from psycopg2.extras import RealDictCursor

from dotenv import load_dotenv
from jose import jwt, JWTError, ExpiredSignatureError
from passlib.context import CryptContext

from fastapi import FastAPI, Depends, HTTPException
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from pydantic import BaseModel


# --------------------------------------------------
# 1. CONFIGURATION
# --------------------------------------------------

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")

SECRET_KEY = os.getenv("SECRET_KEY")
ALGORITHM = os.getenv("ALGORITHM", "HS256")
EXPIRE_MINUTES = int(
    os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "30")
)

if not SECRET_KEY:
    raise ValueError("SECRET_KEY is missing from .env")

DB_CONFIG = {
    "host": os.getenv("DB_HOST", "localhost"),
    "port": int(os.getenv("DB_PORT", "5432")),
    "database": os.getenv("DB_NAME", "week7_multitenancy"),
    "user": os.getenv("DB_USER", "postgres"),
    "password": os.getenv("DB_PASSWORD")
}

if not DB_CONFIG["password"]:
    raise ValueError("DB_PASSWORD is missing from .env")


# --------------------------------------------------
# 2. FASTAPI AND SECURITY
# --------------------------------------------------

pwd_context = CryptContext(
    schemes=["bcrypt"],
    deprecated="auto"
)

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="login")


# --------------------------------------------------
# 3. DATABASE CONNECTION
# --------------------------------------------------

def get_db():
    return psycopg2.connect(**DB_CONFIG)


# --------------------------------------------------
# 4. PASSWORD HASHING
# --------------------------------------------------

def hash_password(password: str):
    return pwd_context.hash(password)


def verify_password(password: str, hashed_password: str):
    return pwd_context.verify(password, hashed_password)


# --------------------------------------------------
# 5. CREATE TABLES AND SAMPLE DATA
# --------------------------------------------------

def initialize_database():

    conn = get_db()

    try:
        with conn.cursor(cursor_factory=RealDictCursor) as cursor:

            # Tenants table
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS tenants (
                    id SERIAL PRIMARY KEY,
                    name VARCHAR(100) UNIQUE NOT NULL
                )
            """)

            # Users table
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS users (
                    id SERIAL PRIMARY KEY,
                    username VARCHAR(50) UNIQUE NOT NULL,
                    password VARCHAR(255) NOT NULL,
                    role VARCHAR(20) NOT NULL DEFAULT 'user',
                    tenant_id INTEGER NOT NULL
                        REFERENCES tenants(id)
                )
            """)

            # Documents table
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS documents (
                    id SERIAL PRIMARY KEY,
                    title VARCHAR(200) NOT NULL,
                    content TEXT NOT NULL,
                    tenant_id INTEGER NOT NULL
                        REFERENCES tenants(id),
                    UNIQUE(title, tenant_id)
                )
            """)

            # Chats table
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS chats (
                    id SERIAL PRIMARY KEY,
                    message TEXT NOT NULL,
                    tenant_id INTEGER NOT NULL
                        REFERENCES tenants(id),
                    user_id INTEGER NOT NULL
                        REFERENCES users(id),
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)

            # Create two tenants
            cursor.execute("""
                INSERT INTO tenants (name)
                VALUES ('Acme'), ('Globex')
                ON CONFLICT (name) DO NOTHING
            """)

            # Get tenant IDs
            cursor.execute("""
                SELECT id, name FROM tenants
                WHERE name IN ('Acme', 'Globex')
            """)

            tenants = {
                row["name"]: row["id"]
                for row in cursor.fetchall()
            }

            acme_id = tenants["Acme"]
            globex_id = tenants["Globex"]

            # Create two users per tenant
            users = [
                ("arun", "arun123", "user", acme_id),
                ("priya", "priya123", "admin", acme_id),
                ("kumar", "kumar123", "user", globex_id),
                ("neha", "neha123", "admin", globex_id)
            ]

            for username, password, role, tenant_id in users:

                cursor.execute("""
                    INSERT INTO users
                    (username, password, role, tenant_id)
                    VALUES (%s, %s, %s, %s)
                    ON CONFLICT (username) DO NOTHING
                """, (
                    username,
                    hash_password(password),
                    role,
                    tenant_id
                ))

            # Create sample documents
            documents = [
                (
                    "Acme Report",
                    "Acme confidential business report.",
                    acme_id
                ),
                (
                    "Acme Project",
                    "Acme internal project details.",
                    acme_id
                ),
                (
                    "Globex Report",
                    "Globex confidential business report.",
                    globex_id
                ),
                (
                    "Globex Project",
                    "Globex internal project details.",
                    globex_id
                )
            ]

            for title, content, tenant_id in documents:

                cursor.execute("""
                    INSERT INTO documents
                    (title, content, tenant_id)
                    VALUES (%s, %s, %s)
                    ON CONFLICT (title, tenant_id) DO NOTHING
                """, (title, content, tenant_id))

        conn.commit()
        print("Database tables created successfully.")
        print("Two tenants and four users initialized.")
        print("Sample documents created successfully.")

    except Exception:
        conn.rollback()
        raise

    finally:
        conn.close()


# --------------------------------------------------
# 6. GET USER
# --------------------------------------------------

def get_user(username: str):

    conn = get_db()

    try:
        with conn.cursor(cursor_factory=RealDictCursor) as cursor:

            cursor.execute("""
                SELECT id, username, password, role, tenant_id
                FROM users
                WHERE username = %s
            """, (username,))

            return cursor.fetchone()

    finally:
        conn.close()


# --------------------------------------------------
# 7. CREATE JWT WITH TENANT ID
# --------------------------------------------------

def create_access_token(user: dict):

    expire = datetime.now(timezone.utc) + timedelta(
        minutes=EXPIRE_MINUTES
    )

    payload = {
        "sub": user["username"],
        "tenant_id": user["tenant_id"],
        "role": user["role"],
        "exp": expire
    }

    return jwt.encode(
        payload,
        SECRET_KEY,
        algorithm=ALGORITHM
    )


# --------------------------------------------------
# 8. GET CURRENT USER FROM JWT
# --------------------------------------------------

def get_current_user(token: str = Depends(oauth2_scheme)):

    try:
        payload = jwt.decode(
            token,
            SECRET_KEY,
            algorithms=[ALGORITHM]
        )

        username = payload.get("sub")
        tenant_id = payload.get("tenant_id")

        if not username or tenant_id is None:
            raise HTTPException(
                status_code=401,
                detail="Invalid token"
            )

        user = get_user(username)

        if user is None or user["tenant_id"] != tenant_id:
            raise HTTPException(
                status_code=401,
                detail="Invalid token"
            )

        return user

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


# --------------------------------------------------
# 9. REQUEST MODEL
# --------------------------------------------------

class ChatRequest(BaseModel):
    message: str


# --------------------------------------------------
# 10. FASTAPI STARTUP
# --------------------------------------------------

@asynccontextmanager
async def lifespan(app: FastAPI):
    initialize_database()
    yield


app = FastAPI(
    title="Week 7 - Task 3 Multi-Tenancy",
    lifespan=lifespan
)


# --------------------------------------------------
# 11. LOGIN ENDPOINT
# --------------------------------------------------

@app.post("/login")
def login(form_data: OAuth2PasswordRequestForm = Depends()):

    user = get_user(form_data.username)

    if not user or not verify_password(
        form_data.password,
        user["password"]
    ):
        raise HTTPException(
            status_code=401,
            detail="Incorrect username or password"
        )

    token = create_access_token(user)

    return {
        "access_token": token,
        "token_type": "bearer",
        "tenant_id": user["tenant_id"]
    }


# --------------------------------------------------
# 12. GET ALL DOCUMENTS FOR CURRENT TENANT
# --------------------------------------------------

@app.get("/documents")
def get_documents(
    current_user: dict = Depends(get_current_user)
):

    conn = get_db()

    try:
        with conn.cursor(cursor_factory=RealDictCursor) as cursor:

            cursor.execute("""
                SELECT id, title, content, tenant_id
                FROM documents
                WHERE tenant_id = %s
                ORDER BY id
            """, (current_user["tenant_id"],))

            return cursor.fetchall()

    finally:
        conn.close()


# --------------------------------------------------
# 13. GET ONE DOCUMENT WITH TENANT FILTER
# --------------------------------------------------

@app.get("/documents/{document_id}")
def get_document(
    document_id: int,
    current_user: dict = Depends(get_current_user)
):

    conn = get_db()

    try:
        with conn.cursor(cursor_factory=RealDictCursor) as cursor:

            cursor.execute("""
                SELECT id, title, content, tenant_id
                FROM documents
                WHERE id = %s AND tenant_id = %s
            """, (
                document_id,
                current_user["tenant_id"]
            ))

            document = cursor.fetchone()

            if document is None:
                raise HTTPException(
                    status_code=404,
                    detail="Document not found"
                )

            return document

    finally:
        conn.close()


# --------------------------------------------------
# 14. CREATE CHAT FOR CURRENT TENANT
# --------------------------------------------------

@app.post("/chats")
def create_chat(
    request: ChatRequest,
    current_user: dict = Depends(get_current_user)
):

    conn = get_db()

    try:
        with conn.cursor(cursor_factory=RealDictCursor) as cursor:

            cursor.execute("""
                INSERT INTO chats
                (message, tenant_id, user_id)
                VALUES (%s, %s, %s)
                RETURNING id, message, tenant_id, user_id
            """, (
                request.message,
                current_user["tenant_id"],
                current_user["id"]
            ))

            result = cursor.fetchone()

        conn.commit()
        return result

    except Exception:
        conn.rollback()
        raise

    finally:
        conn.close()


# --------------------------------------------------
# 15. GET CHATS FOR CURRENT TENANT
# --------------------------------------------------

@app.get("/chats")
def get_chats(
    current_user: dict = Depends(get_current_user)
):

    conn = get_db()

    try:
        with conn.cursor(cursor_factory=RealDictCursor) as cursor:

            cursor.execute("""
                SELECT id, message, tenant_id, user_id, created_at
                FROM chats
                WHERE tenant_id = %s
                ORDER BY id
            """, (current_user["tenant_id"],))

            return cursor.fetchall()

    finally:
        conn.close()


# --------------------------------------------------
# 16. RUN APPLICATION
# --------------------------------------------------

if __name__ == "__main__":
    import uvicorn

    uvicorn.run(
        app,
        host="127.0.0.1",
        port=8002
    )
