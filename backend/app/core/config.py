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

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")


settings = Settings()
