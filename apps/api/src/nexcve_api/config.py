from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_name: str = "NexCVE API"
    environment: str = "development"
    log_level: str = "INFO"
    database_url: str = "postgresql+psycopg://nexcve:change-me-local-only@localhost:5432/nexcve"

    model_config = SettingsConfigDict(
        env_prefix="NEXCVE_",
        env_file=".env",
        extra="ignore",
    )


@lru_cache
def get_settings() -> Settings:
    return Settings()
