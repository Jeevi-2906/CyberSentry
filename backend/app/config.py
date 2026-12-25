from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy.engine import URL

ROOT_DIR = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    app_name: str = "ScamTrace AI"
    app_env: str = "development"
    secret_key: str = "scamtrace-tnpolice-hackathon-2026-change-in-prod"
    access_token_expire_minutes: int = 480

    mysql_host: str = "127.0.0.1"
    mysql_port: int = 3306
    mysql_user: str = "root"
    mysql_password: str = ""
    mysql_database: str = "scamtrace_ai"
    database_url: str = ""

    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"
    scan_timeout_seconds: int = 10
    max_html_bytes: int = 2097152
    enable_external_live_scan: bool = True

    sample_websites_dir: Path = ROOT_DIR / "sample_websites"
    screenshots_dir: Path = ROOT_DIR / "screenshots"
    reports_dir: Path = ROOT_DIR / "reports"

    model_config = SettingsConfigDict(
        env_file=str(ROOT_DIR / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    @property
    def resolved_database_url(self) -> str | URL:
        if self.database_url and not self.database_url.startswith("mysql"):
            return self.database_url
        if self.mysql_password and self.mysql_password != "your_mysql_password":
            return URL.create(
                drivername="mysql+pymysql",
                username=self.mysql_user,
                password=self.mysql_password,
                host=self.mysql_host,
                port=self.mysql_port,
                database=self.mysql_database,
            )
        if self.database_url:
            return self.database_url
        return URL.create(
            drivername="mysql+pymysql",
            username=self.mysql_user,
            password=self.mysql_password or None,
            host=self.mysql_host,
            port=self.mysql_port,
            database=self.mysql_database,
        )

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]


settings = Settings()
settings.screenshots_dir.mkdir(parents=True, exist_ok=True)
settings.reports_dir.mkdir(parents=True, exist_ok=True)
