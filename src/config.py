from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    api_key: str = "changeme"
    redis_url: str = "redis://localhost:6379"
    cache_ttl_seconds: int = 3600
    blocklist_reload_interval_seconds: int = 300
    blocklist_urls: list[str] = [
        "https://raw.githubusercontent.com/disposable-email-domains/disposable-email-domains/master/disposable_email_blocklist.conf",
        "https://raw.githubusercontent.com/ivolo/disposable-email-domains/master/index.json",
    ]

    model_config = {"env_file": ".env"}


settings = Settings()
