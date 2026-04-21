"""
Configuration Management for Secured Remote Desktop Controller
===============================================================

Loads settings from:
1. config.yaml  — Default/shared settings
2. Environment variables — Secrets and machine-specific overrides

Environment variables take priority over config.yaml values.
Secrets (passwords, keys) are NEVER stored in config.yaml.
"""

import os

import yaml
from dotenv import load_dotenv


class Config:
    """
    Centralized configuration with environment variable overrides.

    Secrets (RDC_PASSWORD, RDC_PASSWORD_HASH) are loaded exclusively
    from environment variables — never from the YAML config file.
    """

    def __init__(self, config_path: str = "config.yaml"):
        load_dotenv()  # Load .env file if present

        # Load YAML config
        self._config = {}
        if os.path.exists(config_path):
            with open(config_path, "r", encoding="utf-8") as f:
                self._config = yaml.safe_load(f) or {}

        # ---- Network Settings ----
        self.host = self._get("network.host", "0.0.0.0")
        self.port = int(self._get("network.port", 5555))
        self.server_ip = os.getenv(
            "SERVER_IP", self._get("network.server_ip", "127.0.0.1")
        )

        # ---- TLS Settings ----
        self.tls_cert = self._get("security.tls_cert", "certs/server.crt")
        self.tls_key = self._get("security.tls_key", "certs/server.key")
        self.tls_ca = self._get("security.tls_ca", "certs/ca.crt")

        # ---- Authentication Settings ----
        self.max_auth_attempts = int(self._get("auth.max_attempts", 5))
        self.lockout_duration = int(self._get("auth.lockout_duration", 300))
        self.session_timeout = int(self._get("auth.session_timeout", 3600))
        self.allowed_ips = self._get("auth.allowed_ips", [])

        # ---- Secrets (from environment ONLY) ----
        self.password = os.getenv("RDC_PASSWORD")
        self.password_hash = os.getenv("RDC_PASSWORD_HASH")

        # ---- Streaming Settings ----
        self.fps = int(self._get("streaming.fps", 30))
        self.compression_level = int(
            self._get("streaming.compression_level", 1)
        )
        self.quality = int(self._get("streaming.quality", 80))

    def _get(self, dotted_key: str, default=None):
        """
        Retrieve a nested value from the YAML config using dot notation.

        Example: _get("network.port", 5555)
        """
        keys = dotted_key.split(".")
        value = self._config
        for k in keys:
            if isinstance(value, dict):
                value = value.get(k)
            else:
                return default
            if value is None:
                return default
        return value
