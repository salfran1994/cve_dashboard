import os

class Settings:
    DEBUG = os.getenv("DEBUG", "false").lower() == "true"
    PORT = int(os.getenv("PORT", "5000"))
    MODEL_PATH = os.getenv("MODEL_PATH", "model.joblib")
    NVD_API_KEY = os.getenv("NVD_API_KEY", "")
    CACHE_MIN = int(os.getenv("CACHE_MIN", "10"))       # HTTP cache for NVD
    MAX_DAYS = int(os.getenv("MAX_DAYS", "120"))
    MAX_ROWS = int(os.getenv("MAX_ROWS", "20000"))      # safety cap

settings = Settings()
