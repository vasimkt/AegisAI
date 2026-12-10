import pymysql
from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, sessionmaker

from app.core.config import get_settings


class Base(DeclarativeBase):
    pass


def ensure_database_exists() -> None:
    settings = get_settings()
    conn = pymysql.connect(
        host=settings.mysql_host,
        port=settings.mysql_port,
        user=settings.mysql_user,
        password=settings.mysql_password,
        charset="utf8mb4",
        autocommit=True,
    )
    try:
        with conn.cursor() as cursor:
            try:
                cursor.execute(
                    f"CREATE DATABASE IF NOT EXISTS `{settings.mysql_database}` "
                    "CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;"
                )
            except pymysql.err.OperationalError as exc:
                # Non-root Ubuntu MySQL accounts (e.g. mptcadmn) may only own pre-created DBs
                if exc.args and exc.args[0] in (1044, 1045):
                    cursor.execute("SHOW DATABASES LIKE %s", (settings.mysql_database,))
                    if not cursor.fetchone():
                        raise
                else:
                    raise
    finally:
        conn.close()


settings = get_settings()
engine = create_engine(
    settings.mysql_url,
    pool_pre_ping=True,
    pool_recycle=1800,
    future=True,
)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def get_mptc_connection():
    """Read-only short-timeout PyMySQL connection to the MPTC college database (if present)."""
    cfg = get_settings().effective_mptc_mysql_config
    return pymysql.connect(
        host=cfg["host"],
        port=int(cfg["port"]),
        user=cfg["user"],
        password=cfg["password"],
        database=cfg["database"],
        charset="utf8mb4",
        connect_timeout=2,
        read_timeout=3,
        cursorclass=pymysql.cursors.DictCursor,
    )
