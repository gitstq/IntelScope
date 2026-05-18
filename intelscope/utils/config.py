"""Configuration management for IntelScope.

Handles loading, merging, and accessing configuration settings
from default values and optional user config files.
"""

import json
import os
from typing import Any, Dict, Optional


# Default configuration values
DEFAULT_CONFIG = {
    "general": {
        "verbose": False,
        "no_color": False,
        "output_dir": "./output",
        "log_level": "INFO",
    },
    "http": {
        "timeout": 15,
        "retries": 2,
        "user_agent": (
            "IntelScope/1.0 (OSINT Intelligence Aggregation Engine; "
            "+https://github.com/intelscope)"
        ),
    },
    "collectors": {
        "enabled": [
            "dns", "ip", "domain", "url", "hash", "email", "social"
        ],
        "concurrent": False,
        "timeout": 30,
    },
    "analyzers": {
        "enabled": [
            "correlation", "timeline", "risk", "summary"
        ],
    },
    "exporters": {
        "default_format": "json",
        "html_inline_css": True,
    },
    "api": {
        "virustotal_api_key": "",
        "ip_api_url": "http://ip-api.com/json/",
        "shodan_api_key": "",
    },
    "risk": {
        "threshold_critical": 80,
        "threshold_high": 60,
        "threshold_medium": 40,
        "threshold_low": 20,
    },
}

# Config file paths to search
CONFIG_SEARCH_PATHS = [
    os.path.expanduser("~/.intelscope/config.json"),
    os.path.expanduser("~/.intelscope.json"),
    ".intelscope.json",
]


class Config:
    """Configuration manager with layered defaults and user overrides.

    Configuration is loaded in order:
    1. Built-in defaults
    2. User config file (if found)
    3. Programmatic overrides via set()
    """

    def __init__(self, config_path: Optional[str] = None):
        """Initialize configuration.

        Args:
            config_path: Optional path to a specific config file.
        """
        self._data: Dict[str, Any] = json.loads(json.dumps(DEFAULT_CONFIG))
        self._config_path: Optional[str] = None

        # Load user config
        if config_path:
            self._load_config(config_path)
        else:
            self._auto_load_config()

    def _load_config(self, filepath: str) -> bool:
        """Load configuration from a JSON file.

        Args:
            filepath: Path to the config file.

        Returns:
            True if config was loaded successfully.
        """
        try:
            with open(filepath, "r", encoding="utf-8") as f:
                user_config = json.load(f)
            self._deep_merge(self._data, user_config)
            self._config_path = filepath
            return True
        except (FileNotFoundError, json.JSONDecodeError, OSError):
            return False

    def _auto_load_config(self) -> None:
        """Search for and load config from standard paths."""
        for path in CONFIG_SEARCH_PATHS:
            if self._load_config(path):
                break

    @staticmethod
    def _deep_merge(base: Dict[str, Any], override: Dict[str, Any]) -> Dict[str, Any]:
        """Deep merge two dictionaries.

        Args:
            base: Base dictionary (modified in place).
            override: Override dictionary.

        Returns:
            The merged dictionary (same reference as base).
        """
        for key, value in override.items():
            if (key in base and isinstance(base[key], dict)
                    and isinstance(value, dict)):
                Config._deep_merge(base[key], value)
            else:
                base[key] = value
        return base

    def get(self, key_path: str, default: Any = None) -> Any:
        """Get a configuration value using dot notation.

        Args:
            key_path: Dot-separated path, e.g. 'http.timeout'.
            default: Default value if key is not found.

        Returns:
            The configuration value or default.
        """
        keys = key_path.split(".")
        value: Any = self._data
        for key in keys:
            if isinstance(value, dict) and key in value:
                value = value[key]
            else:
                return default
        return value

    def set(self, key_path: str, value: Any) -> None:
        """Set a configuration value using dot notation.

        Args:
            key_path: Dot-separated path, e.g. 'http.timeout'.
            value: Value to set.
        """
        keys = key_path.split(".")
        target: Any = self._data
        for key in keys[:-1]:
            if key not in target or not isinstance(target[key], dict):
                target[key] = {}
            target = target[key]
        target[keys[-1]] = value

    def get_section(self, section: str) -> Dict[str, Any]:
        """Get an entire configuration section.

        Args:
            section: Top-level section name.

        Returns:
            Dictionary of section values, or empty dict.
        """
        return self._data.get(section, {}).copy()

    def save(self, filepath: Optional[str] = None) -> bool:
        """Save current configuration to a JSON file.

        Args:
            filepath: Path to save to. Defaults to loaded config path.

        Returns:
            True if saved successfully.
        """
        save_path = filepath or self._config_path
        if not save_path:
            return False
        try:
            os.makedirs(os.path.dirname(save_path), exist_ok=True)
            with open(save_path, "w", encoding="utf-8") as f:
                json.dump(self._data, f, indent=2, ensure_ascii=False)
            return True
        except OSError:
            return False

    @property
    def data(self) -> Dict[str, Any]:
        """Get a copy of the full configuration data."""
        return json.loads(json.dumps(self._data))

    def __repr__(self) -> str:
        return f"Config(path={self._config_path})"
