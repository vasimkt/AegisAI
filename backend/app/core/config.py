from functools import lru_cache
from pathlib import Path
from typing import List, Optional
from pydantic_settings import BaseSettings, SettingsConfigDict


PROJECT_ROOT = Path(__file__).resolve().parents[3]


class Settings(BaseSettings):
    aegis_app_name: str = "AegisAI"
    aegis_env: str = "development"
    aegis_secret_key: str = "aegisai-dev-secret-change-me-32-chars-minimum"
    aegis_jwt_algorithm: str = "HS256"
    aegis_jwt_expire_minutes: int = 480

    mysql_host: str = "127.0.0.1"
    mysql_port: int = 3306
    mysql_user: str = "root"
    mysql_password: str = ""
    mysql_database: str = "aegis_ai"

    # Read-only external integration with MPTC college website + XAMPP logs
    mptc_monitor_enabled: bool = True
    mptc_poll_interval_seconds: int = 12
    mptc_project_path: str = ""
    mptc_base_url: str = "http://127.0.0.1/mptc-project"
    mptc_mysql_host: str = ""
    mptc_mysql_port: int = 0
    mptc_mysql_user: str = ""
    mptc_mysql_password: Optional[str] = None
    mptc_mysql_database: str = "mptc_vadakara"
    apache_log_dir: str = ""

    cors_origins: str = "*"

    model_config = SettingsConfigDict(
        env_file=str(PROJECT_ROOT / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    @property
    def mysql_url(self) -> str:
        pwd = f":{self.mysql_password}" if self.mysql_password else ""
        return f"mysql+pymysql://{self.mysql_user}{pwd}@{self.mysql_host}:{self.mysql_port}/{self.mysql_database}?charset=utf8mb4"

    @property
    def effective_mptc_mysql_config(self) -> dict:
        return {
            "host": self.mptc_mysql_host or self.mysql_host,
            "port": self.mptc_mysql_port or self.mysql_port,
            "user": self.mptc_mysql_user or self.mysql_user,
            "password": self.mysql_password if self.mptc_mysql_password is None else self.mptc_mysql_password,
            "database": self.mptc_mysql_database,
        }

    @property
    def resolved_mptc_path(self) -> Optional[Path]:
        candidates = []
        if self.mptc_project_path.strip():
            candidates.append(Path(self.mptc_project_path.strip()))
        candidates.extend([
            PROJECT_ROOT.parent / "mptc-project",
            Path("C:/xampp/htdocs/mptc-project"),
            Path("D:/xampp/htdocs/mptc-project"),
            Path.home() / "Documents" / "mptc-project",
            Path("/var/www/html/mptc-project"),
        ])
        for cand in candidates:
            if cand.is_dir() and ((cand / "data").is_dir() or (cand / "includes").is_dir()):
                return cand.resolve()
        return None

    @property
    def resolved_apache_log_dir(self) -> Optional[Path]:
        candidates = []
        if self.apache_log_dir.strip():
            candidates.append(Path(self.apache_log_dir.strip()))
        candidates.extend([
            Path("C:/xampp/apache/logs"),
            Path("D:/xampp/apache/logs"),
            Path("/Applications/XAMPP/xamppfiles/logs"),
            Path("/var/log/apache2"),
            Path("/var/log/httpd"),
        ])
        for cand in candidates:
            if cand.is_dir():
                return cand.resolve()
        return None

    @property
    def cors_origin_list(self) -> List[str]:
        origins = [o.strip() for o in self.cors_origins.split(",") if o.strip()]
        return origins or ["*"]


@lru_cache
def get_settings() -> Settings:
    return Settings()
