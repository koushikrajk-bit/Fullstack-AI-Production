
import os
from pathlib import Path
from datetime import datetime, timedelta, timezone
from contextlib import asynccontextmanager

import psycopg2
from psycopg2 import sql
from psycopg2.extras import RealDictCursor

from dotenv import load_dotenv
from jose import jwt, JWTError
from passlib.context import CryptContext

from fastapi import FastAPI, Depends, HTTPException
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm

import uvicorn


# --------------------------------------------------
# CONFIGURATION
# --------------------------------------------------

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")

SECRET_KEY = os.getenv("SECRET_KEY")
ALGORITHM = os.getenv("ALGORITHM", "HS256")
EXPIRE_MINUTES = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "30"))

if not SECRET_KEY:
    raise ValueError("SECRET_KEY is missing in .env")

ADMIN_CONFIG = {
    "host": os.getenv("DB_HOST", "localhost"),
    "port": int(os.getenv("DB_PORT", "5432")),
    "database": os.getenv("DB_NAME", "week7_multitenancy"),
    "user": os.getenv("DB_USER", "postgres"),
    "password": os.getenv("DB_PASSWORD"),
}

APP_CONFIG = {
    **ADMIN_CONFIG,
    "user": os.getenv("APP_DB_USER"),
    "password": os.getenv("APP_DB_PASSWORD"),
}

if not ADMIN_CONFIG["password"]:
    raise ValueError("DB_PASSWORD is missing in .env")

if not APP_CONFIG["user"] or not APP_CONFIG["password"]:
    raise ValueError("APP_DB_USER or APP_DB_PASSWORD is missing in .env")

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="login")


# --------------------------------------------------
# DATABASE CONNECTIONS
# --------------------------------------------------

def get_admin_db():
    return psycopg2.connect(**ADMIN_CONFIG)


def get_app_db():
    return psycopg2.connect(**APP_CONFIG)


# --------------------------------------------------
# DATABASE INITIALIZATION AND RLS
# --------------------------------------------------

def initialize_database():
    conn = get_admin_db()

    try:
        with conn.cursor(cursor_factory=RealDictCursor) as cursor:

            # Create a restricted application database role.
            role_name = APP_CONFIG["user"]
            role_password = APP_CONFIG["password"]

            cursor.execute(
                "SELECT 1 FROM pg_roles WHERE rolname = %s",
                (role_name,)
            )

            if cursor.fetchone():
                cursor.execute(
                    sql.SQL("ALTER ROLE {} WITH LOGIN PASSWORD {}").format(
                        sql.Identifier(role_name),
                        sql.Literal(role_password)
                    )
                )
            else:
                cursor.execute(
                    sql.SQL("CREATE ROLE {} WITH LOGIN PASSWORD {}").format(
                        sql.Identifier(role_name),
                        sql.Literal(role_password)
                    )
                )

            # Create a separate table for RLS testing.
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS rls_documents (
                    id SERIAL PRIMARY KEY,
                    title VARCHAR(200) NOT NULL,
                    content TEXT NOT NULL,
                    tenant_id INTEGER NOT NULL
                        REFERENCES tenants(id)
                )
            """)

            # Enable and force Row-Level Security.
            cursor.execute("""
                ALTER TABLE rls_documents
                ENABLE ROW LEVEL SECURITY
            """)

            cursor.execute("""
                ALTER TABLE rls_documents
                FORCE ROW LEVEL SECURITY
            """)

            # Remove an old policy if it exists.
            cursor.execute("""
                DROP POLICY IF EXISTS tenant_isolation_policy
                ON rls_documents
            """)

            # Each query can see only the active tenant.
            cursor.execute("""
                CREATE POLICY tenant_isolation_policy
                ON rls_documents
                USING (
                    tenant_id =
                    NULLIF(
                        current_setting('app.current_tenant', true),
                        ''
                    )::INTEGER
                )
                WITH CHECK (
                    tenant_id =
                    NULLIF(
                        current_setting('app.current_tenant', true),
                        ''
                    )::INTEGER
                )
            """)

            # Insert sample documents only once.
            cursor.execute("""
                SELECT id, name FROM tenants
                WHERE name IN ('Acme', 'Globex')
            """)

            tenants = {
                row["name"]: row["id"]
                for row in cursor.fetchall()
            }

            for tenant_name in ("Acme", "Globex"):
                tenant_id = tenants[tenant_name]

                cursor.execute("""
                    INSERT INTO rls_documents
                        (title, content, tenant_id)
                    VALUES (%s, %s, %s)
                    ON CONFLICT DO NOTHING
                """, (
                    f"{tenant_name} RLS Report",
                    f"Confidential document for {tenant_name}.",
                    tenant_id
                ))

            # Grant only the required permissions.
            cursor.execute(
                sql.SQL("GRANT CONNECT ON DATABASE {} TO {}").format(
                    sql.Identifier(ADMIN_CONFIG["database"]),
                    sql.Identifier(role_name)
                )
            )

            cursor.execute(
                sql.SQL("GRANT USAGE ON SCHEMA public TO {}").format(
                    sql.Identifier(role_name)
                )
            )

            cursor.execute(
                sql.SQL("GRANT SELECT ON users TO {}").format(
                    sql.Identifier(role_name)
                )
            )

            cursor.execute(
                sql.SQL("GRANT SELECT ON rls_documents TO {}").format(
                    sql.Identifier(role_name)
                )
            )

            cursor.execute(
                sql.SQL(
                    "GRANT USAGE, SELECT ON SEQUENCE "
                    "rls_documents_id_seq TO {}"
                ).format(sql.Identifier(role_name))
            )

        conn.commit()

        print("RLS database setup completed.")
        print("Restricted application role created.")
        print("Row-Level Security enabled and forced.")
        print("Tenant isolation policy created.")
        print("Sample RLS documents initialized.")

    except Exception:
        conn.rollback()
        raise

    finally:
        conn.close()


# --------------------------------------------------
# AUTHENTICATION
# --------------------------------------------------

def get_user(username):
    conn = get_admin_db()

    try:
        with conn.cursor(cursor_factory=RealDictCursor) as cursor:
            cursor.execute("""
                SELECT id, username, password, role, tenant_id
                FROM users
                WHERE username = %s
            """, (username,))

            user = cursor.fetchone()
            return dict(user) if user else None
    finally:
        conn.close()


def create_access_token(user):
    payload = {
        "sub": user["username"],
        "tenant_id": user["tenant_id"],
        "role": user["role"],
        "exp": datetime.now(timezone.utc)
        + timedelta(minutes=EXPIRE_MINUTES)
    }

    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)


def get_current_user(token=Depends(oauth2_scheme)):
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

        if not user or user["tenant_id"] != tenant_id:
            raise HTTPException(
                status_code=401,
                detail="Invalid token"
            )

        return user

    except JWTError:
        raise HTTPException(
            status_code=401,
            detail="Invalid or expired token"
        )


# --------------------------------------------------
# APPLICATION
# --------------------------------------------------

@asynccontextmanager
async def lifespan(app: FastAPI):
    initialize_database()
    yield


app = FastAPI(
    title="Week 7 - Task 4 PostgreSQL Row-Level Security",
    description="Tenant isolation enforced by PostgreSQL RLS.",
    lifespan=lifespan
)


# --------------------------------------------------
# LOGIN
# --------------------------------------------------

@app.post("/login")
def login(form_data: OAuth2PasswordRequestForm = Depends()):
    user = get_user(form_data.username)

    if not user or not pwd_context.verify(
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
        "username": user["username"],
        "tenant_id": user["tenant_id"]
    }


# --------------------------------------------------
# RLS DOCUMENT ENDPOINT
# --------------------------------------------------

@app.get("/documents")
def get_documents(user=Depends(get_current_user)):
    conn = get_app_db()

    try:
        with conn.cursor(cursor_factory=RealDictCursor) as cursor:

            # Set tenant context for this transaction only.
            cursor.execute(
                "SELECT set_config('app.current_tenant', %s, true)",
                (str(user["tenant_id"]),)
            )

            # No tenant_id filter here.
            # PostgreSQL RLS applies the restriction.
            cursor.execute("""
                SELECT id, title, content, tenant_id
                FROM rls_documents
                ORDER BY id
            """)

            documents = cursor.fetchall()

        conn.commit()
        return documents

    except Exception:
        conn.rollback()
        raise

    finally:
        conn.close()


# --------------------------------------------------
# CROSS-TENANT SECURITY TEST
# --------------------------------------------------

@app.get("/documents/{document_id}")
def get_document(
    document_id: int,
    user=Depends(get_current_user)
):
    conn = get_app_db()

    try:
        with conn.cursor(cursor_factory=RealDictCursor) as cursor:

            cursor.execute(
                "SELECT set_config('app.current_tenant', %s, true)",
                (str(user["tenant_id"]),)
            )

            # PostgreSQL RLS filters out other tenants' rows.
            cursor.execute("""
                SELECT id, title, content, tenant_id
                FROM rls_documents
                WHERE id = %s
            """, (document_id,))

            document = cursor.fetchone()

        conn.commit()

        if not document:
            raise HTTPException(
                status_code=404,
                detail="Document not found"
            )

        return document

    except HTTPException:
        raise

    except Exception:
        conn.rollback()
        raise

    finally:
        conn.close()


# --------------------------------------------------
# RUN SERVER
# --------------------------------------------------

if __name__ == "__main__":
    uvicorn.run(
        app,
        host="127.0.0.1",
        port=8003
    )
