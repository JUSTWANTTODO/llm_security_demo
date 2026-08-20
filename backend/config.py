import os
import os
from dotenv import load_dotenv

load_dotenv()


class Config:
    """Application configuration."""

    def __init__(self):
        self.LLM_API_KEY = os.getenv("LLM_API_KEY")
        self.LLM_MODEL = os.getenv("LLM_MODEL")
        self.LLM_BASE_URL = os.getenv("LLM_BASE_URL")

    def __repr__(self):
        return (
            f"<Config "
            f"LLM_API_KEY:{'*' if self.LLM_API_KEY else None} "
            f"LLM_MODEL:{self.LLM_MODEL} "
            f"LLM_BASE_URL:{self.LLM_BASE_URL}>"
        )


config = Config()