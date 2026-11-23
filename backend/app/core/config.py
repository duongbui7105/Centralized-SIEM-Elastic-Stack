from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    ES_URL: str = "http://192.168.56.10:9200"
    ES_USER: str = ""
    ES_PASSWORD: str = ""
    ES_RAW_INDEX: str = "filebeat-*"
    ES_EVENTS_INDEX: str = "siem-events-*"
    ES_ALERTS_INDEX: str = "siem-alerts-*"
    ES_RULES_INDEX: str = "siem-rules"
    CORS_ORIGINS: str = "http://localhost:5173,http://127.0.0.1:5173"

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")


settings = Settings()
