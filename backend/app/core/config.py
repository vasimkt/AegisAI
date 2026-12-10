import re
from functools import lru_cache
from pathlib import Path
from typing import Dict, List, Optional
from pydantic_settings import BaseSettings, SettingsConfigDict


PROJECT_ROOT = Path(__file__).resolve().parents[3]
PHP_DEFINE_RE = re.compile(
    r"""define\s*\(\s*['"](?P<key>DB_HOST|DB_PORT|DB_NAME|DB_USER|DB_PASS)['"]\s*,\s*['"](?P<val>[^'"]*)['"]\s*\)""",
    re.I,
)


def parse_mptc_php_config(mptc_path: Optional[Path]) -> Dict[str, str]:
    """Read-only extraction of MySQL settings from MPTC admin/includes/config.php if present."""
    if not mptc_path:
        return {}
    cfg_file = mptc_path / "admin" / "includes" / "config.php"
    if not cfg_file.is_file():
        return {}
    try:
        raw = cfg_file.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return {}

    parsed: Dict[str, str] = {}
    for m in PHP_DEFINE_RE.finditer(raw):
        parsed[m.group("key").upper()] = m.group("val")
    return parsed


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

    # Read-only external integration with MPTC college website + Apache/MySQL
    mptc_monitor_enabled: bool = True
    mptc_poll_interval_seconds: int = 12
    mptc_project_path: str = ""
    mptc_base_url: str = ""
    mptc_mysql_host: str = ""
    mptc_mysql_port: int = 0
    mptc_mysql_user: str = ""
    mptc_mysql_password: Optional[str] = None
    mptc_mysql_database: str = ""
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
    def resolved_mptc_path(self) -> Optional[Path]:
        candidates: List[Path] = []
        if self.mptc_project_path.strip():
            candidates.append(Path(self.mptc_project_path.strip()))
        candidates.extend([
            PROJECT_ROOT.parent / "mptc-main-project",
            PROJECT_ROOT.parent / "mptc-project",
            Path("/var/www/html/mptcadmn/mptc-main-project"),
            Path("/var/www/html/mptc-main-project"),
            Path("/var/www/html/mptc-project"),
            Path("C:/xampp/htdocs/mptc-main-project"),
            Path("C:/xampp/htdocs/mptc-project"),
            Path("D:/xampp/htdocs/mptc-main-project"),
            Path("D:/xampp/htdocs/mptc-project"),
            Path.home() / "Documents" / "mptc-main-project",
            Path.home() / "Documents" / "mptc-project",
        ])
        for cand in candidates:
            try:
                if cand.is_dir() and ((cand / "data").is_dir() or (cand / "includes").is_dir()):
                    return cand.resolve()
            except OSError:
                continue
        return None

    @property
    def effective_mptc_mysql_config(self) -> Dict[str, str | int]:
        php_cfg = parse_mptc_php_config(self.resolved_mptc_path)
        db_name = (
            self.mptc_mysql_database.strip()
            or php_cfg.get("DB_NAME", "")
            or "mptc_vadakara"
        )
        host = self.mptc_mysql_host.strip() or php_cfg.get("DB_HOST", "") or self.mysql_host
        port = self.mptc_mysql_port or (int(php_cfg["DB_PORT"]) if php_cfg.get("DB_PORT", "").isdigit() else self.mysql_port)
        user = self.mptc_mysql_user.strip() or php_cfg.get("DB_USER", "") or self.mysql_user
        if self.mptc_mysql_password is not None:
            password = self.mptc_mysql_password
        elif "DB_PASS" in php_cfg:
            password = php_cfg["DB_PASS"]
        else:
            password = self.mysql_password

        return {
            "host": host,
            "port": port,
            "user": user,
            "password": password,
            "database": db_name,
            "from_php_config": bool(php_cfg),
        }

    @property
    def candidate_mptc_urls(self) -> List[str]:
        urls = []
        if self.mptc_base_url.strip():
            urls.append(self.mptc_base_url.strip().rstrip("/"))
        urls.extend([
            "http://127.0.0.1/mptcadmn/mptc-main-project",
            "http://127.0.0.1/mptc-main-project",
            "http://127.0.0.1/mptc-project",
            "http://127.0.0.1",
        ])
        seen = []
        for u in urls:
            if u not in seen:
                seen.append(u)
        return seen

    @property
    def resolved_apache_log_dir(self) -> Optional[Path]:
        candidates = []
        if self.apache_log_dir.strip():
            candidates.append(Path(self.apache_log_dir.strip()))
        candidates.extend([
            Path("/var/log/apache2"),
            Path("/var/log/httpd"),
            Path("C:/xampp/apache/logs"),
            Path("D:/xampp/apache/logs"),
            Path("/Applications/XAMPP/xamppfiles/logs"),
        ])
        for cand in candidates:
            try:
                if cand.is_dir():
                    return cand.resolve()
            except OSError:
                continue
        return None

    @property
    def cors_origin_list(self) -> List[str]:
        origins = [o.strip() for o in self.cors_origins.split(",") if o.strip()]
        return origins or ["*"]


@lru_cache
def get_settings() -> Settings:
    return Settings()
