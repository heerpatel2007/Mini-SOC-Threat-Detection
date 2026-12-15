"""Central configuration loader for Mini-SOC Threat Detection Platform."""

from __future__ import annotations

import os
import secrets
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict

BASE_DIR = Path(__file__).resolve().parent.parent


def _load_dotenv(env_path: Path) -> None:
    """Load simple KEY=VALUE pairs from .env without overriding existing env vars."""
    if not env_path.is_file():
        return
    try:
        for raw in env_path.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, val = line.split("=", 1)
            key = key.strip()
            val = val.strip().strip('"').strip("'")
            if key and key not in os.environ:
                os.environ[key] = val
    except OSError:
        pass


_load_dotenv(BASE_DIR / ".env")


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, str(default)).strip() or default)
    except ValueError:
        return default


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


def _resolve_session_secret() -> str:
    env_sec = os.environ.get("SOC_SESSION_SECRET", "").strip()
    if env_sec:
        return env_sec
    secret_file = BASE_DIR / "data" / ".session_secret"
    try:
        secret_file.parent.mkdir(parents=True, exist_ok=True)
        if secret_file.is_file():
            existing = secret_file.read_text(encoding="utf-8").strip()
            if existing:
                return existing
        generated = secrets.token_hex(32)
        secret_file.write_text(generated, encoding="utf-8")
        return generated
    except OSError:
        return secrets.token_hex(32)


@dataclass
class Settings:
    """Application settings sourced from environment variables with safe defaults."""

    base_dir: Path = BASE_DIR
    host: str = field(default_factory=lambda: os.environ.get("SOC_HOST", "127.0.0.1"))
    port: int = field(default_factory=lambda: _env_int("SOC_PORT", 8000))
    db_path: Path = field(
        default_factory=lambda: (
            BASE_DIR / os.environ.get("SOC_DB_PATH", "data/mini_soc.db")
        ).resolve()
    )
    session_secret: str = field(default_factory=_resolve_session_secret)
    max_upload_bytes: int = field(default_factory=lambda: _env_int("SOC_MAX_UPLOAD_BYTES", 15 * 1024 * 1024))

    # SOC L1 & L2 Default Accounts
    l1_username: str = field(default_factory=lambda: os.environ.get("SOC_L1_USERNAME", "soc_l1"))
    l1_password: str = field(default_factory=lambda: os.environ.get("SOC_L1_PASSWORD", "SocL1@Monitor2026"))
    l1_display_name: str = field(default_factory=lambda: os.environ.get("SOC_L1_DISPLAY_NAME", "Alex Rivera (SOC L1)"))
    l2_username: str = field(default_factory=lambda: os.environ.get("SOC_L2_USERNAME", "soc_l2"))
    l2_password: str = field(default_factory=lambda: os.environ.get("SOC_L2_PASSWORD", "SocL2@Responder2026"))
    l2_display_name: str = field(default_factory=lambda: os.environ.get("SOC_L2_DISPLAY_NAME", "Morgan Chen (SOC L2)"))

    # Detection thresholds
    brute_force_threshold: int = field(default_factory=lambda: _env_int("BRUTE_FORCE_THRESHOLD", 5))
    brute_force_window_sec: int = field(default_factory=lambda: _env_int("BRUTE_FORCE_WINDOW_SEC", 300))
    spray_threshold: int = field(default_factory=lambda: _env_int("SPRAY_THRESHOLD", 4))
    spray_window_sec: int = field(default_factory=lambda: _env_int("SPRAY_WINDOW_SEC", 600))
    distributed_brute_threshold: int = field(default_factory=lambda: _env_int("DISTRIBUTED_BRUTE_THRESHOLD", 4))
    distributed_brute_window_sec: int = field(default_factory=lambda: _env_int("DISTRIBUTED_BRUTE_WINDOW_SEC", 600))
    port_scan_threshold: int = field(default_factory=lambda: _env_int("PORT_SCAN_THRESHOLD", 10))
    port_scan_window_sec: int = field(default_factory=lambda: _env_int("PORT_SCAN_WINDOW_SEC", 120))
    lateral_movement_host_threshold: int = field(default_factory=lambda: _env_int("LATERAL_MOVEMENT_HOST_THRESHOLD", 3))
    lateral_movement_window_sec: int = field(default_factory=lambda: _env_int("LATERAL_MOVEMENT_WINDOW_SEC", 900))

    # Optional Splunk
    splunk_hec_url: str = field(default_factory=lambda: os.environ.get("SPLUNK_HEC_URL", "").strip())
    splunk_hec_token: str = field(default_factory=lambda: os.environ.get("SPLUNK_HEC_TOKEN", "").strip())
    splunk_ca_bundle: str = field(default_factory=lambda: os.environ.get("SPLUNK_CA_BUNDLE", "").strip())
    splunk_verify_tls: bool = field(default_factory=lambda: _env_bool("SPLUNK_VERIFY_TLS", True))

    # Optional Threat Intel
    virustotal_api_key: str = field(default_factory=lambda: os.environ.get("VIRUSTOTAL_API_KEY", "").strip())
    virustotal_rate_limit_per_min: int = field(default_factory=lambda: _env_int("VIRUSTOTAL_RATE_LIMIT_PER_MIN", 4))
    ip_geo_provider: str = field(default_factory=lambda: os.environ.get("IP_GEO_PROVIDER", "ip-api").strip())
    ipinfo_token: str = field(default_factory=lambda: os.environ.get("IPINFO_TOKEN", "").strip())

    # Optional Notifications
    telegram_bot_token: str = field(default_factory=lambda: os.environ.get("TELEGRAM_BOT_TOKEN", "").strip())
    telegram_chat_id: str = field(default_factory=lambda: os.environ.get("TELEGRAM_CHAT_ID", "").strip())
    smtp_host: str = field(default_factory=lambda: os.environ.get("SMTP_HOST", "").strip())
    smtp_port: int = field(default_factory=lambda: _env_int("SMTP_PORT", 587))
    smtp_user: str = field(default_factory=lambda: os.environ.get("SMTP_USER", "").strip())
    smtp_password: str = field(default_factory=lambda: os.environ.get("SMTP_PASSWORD", "").strip())
    smtp_from: str = field(default_factory=lambda: os.environ.get("SMTP_FROM", "").strip())
    smtp_to: str = field(default_factory=lambda: os.environ.get("SMTP_TO", "").strip())
    smtp_use_tls: bool = field(default_factory=lambda: _env_bool("SMTP_USE_TLS", True))
    notification_cooldown_sec: int = field(default_factory=lambda: _env_int("NOTIFICATION_COOLDOWN_SEC", 300))

    # Optional AI Explainer
    llm_api_url: str = field(default_factory=lambda: os.environ.get("LLM_API_URL", "").strip())
    llm_api_key: str = field(default_factory=lambda: os.environ.get("LLM_API_KEY", "").strip())
    llm_model: str = field(default_factory=lambda: os.environ.get("LLM_MODEL", "gpt-4o-mini").strip())

    def integration_status(self) -> Dict[str, bool]:
        """Return safe boolean status of optional integrations (never exposes secrets)."""
        return {
            "splunk": bool(self.splunk_hec_url and self.splunk_hec_token),
            "virustotal": bool(self.virustotal_api_key),
            "telegram": bool(self.telegram_bot_token and self.telegram_chat_id),
            "email": bool(self.smtp_host and self.smtp_to),
            "ai_explainer": bool(self.llm_api_url and self.llm_api_key),
        }


settings = Settings()
