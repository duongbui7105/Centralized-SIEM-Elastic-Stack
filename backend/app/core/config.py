from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    ES_URL: str = "http://192.168.56.10:9200"
    ES_USER: str = ""
    ES_PASSWORD: str = ""
    ES_RAW_INDEX: str = "filebeat-*"
    ES_EVENTS_INDEX: str = "siem-events-*"
    ES_EVENTS_PREFIX: str = "siem-events"
    ES_ALERTS_INDEX: str = "siem-alerts-*"
    ES_ALERTS_INDEX_NAME: str = "siem-alerts"
    ES_RULES_INDEX: str = "siem-rules"
    ES_STATE_INDEX: str = "siem-state"
    WORKER_INTERVAL_SECONDS: int = 5
    WORKER_BATCH_SIZE: int = 500
    CORS_ORIGINS: str = "http://localhost:5173,http://127.0.0.1:5173"
    JWT_SECRET_KEY: str = "siem-project3-dev-jwt-secret-change-in-env"
    JWT_EXPIRE_MINUTES: int = 480
    SOC_ADMIN_USERNAME: str = "soc_admin"
    SOC_ADMIN_PASSWORD: str = "SiEm@2026!"
    SOC_ANALYST_USERNAME: str = "analyst"
    SOC_ANALYST_PASSWORD: str = "Analyst@2026!"

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")


settings = Settings()
