import os
DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./sentinelx.db")
# RFC 7518 HS256 compliant (>= 32 bytes / 256 bits) default secret for local offline mode
JWT_SECRET = os.getenv(
    "SENTINELX_JWT_SECRET",
    "sentinelx-offline-local-hs256-signing-key-v1-change-in-production-9f4c2b8a",
)
JWT_ALGORITHM = "HS256"
JWT_EXPIRE_MINUTES = 60
