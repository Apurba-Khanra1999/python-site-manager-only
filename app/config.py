from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    APP_NAME: str = "Ncriptech Monitoring Engine"
    APP_ENV: str = "local"
    HOST: str = "127.0.0.1"
    PORT: int = 8001

    MONITORING_ENGINE_SECRET: str = "change-this-to-a-strong-random-secret"
    LARAVEL_CALLBACK_URL: str = "http://127.0.0.1:8000/api/v1/internal/monitoring/results"

    REDIS_URL: str = "redis://127.0.0.1:6379/0"
    REDIS_QUEUE_KEY: str = "ncriptech:monitoring:jobs"

    MAX_CONCURRENT_CHECKS: int = 50
    DEFAULT_TIMEOUT_SECONDS: int = 15
    MAX_REDIRECTS: int = 5
    USER_AGENT: str = "NcriptechSiteMonitor/1.0 (+https://ncriptech.com)"

    ALLOW_PRIVATE_NETWORKS: bool = False
    PAGESPEED_API_KEY: str = ""


settings = Settings()
