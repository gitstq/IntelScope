"""Terminal color constants and helper functions.

Provides ANSI color codes for terminal output with automatic
detection of color support.
"""

import os
import sys
from typing import Optional


class Colors:
    """ANSI color code constants for terminal output."""

    # Reset
    RESET = "\033[0m"

    # Regular colors
    BLACK = "\033[30m"
    RED = "\033[31m"
    GREEN = "\033[32m"
    YELLOW = "\033[33m"
    BLUE = "\033[34m"
    MAGENTA = "\033[35m"
    CYAN = "\033[36m"
    WHITE = "\033[37m"

    # Bright colors
    BRIGHT_BLACK = "\033[90m"
    BRIGHT_RED = "\033[91m"
    BRIGHT_GREEN = "\033[92m"
    BRIGHT_YELLOW = "\033[93m"
    BRIGHT_BLUE = "\033[94m"
    BRIGHT_MAGENTA = "\033[95m"
    BRIGHT_CYAN = "\033[96m"
    BRIGHT_WHITE = "\033[97m"

    # Background colors
    BG_BLACK = "\033[40m"
    BG_RED = "\033[41m"
    BG_GREEN = "\033[42m"
    BG_YELLOW = "\033[43m"
    BG_BLUE = "\033[44m"
    BG_MAGENTA = "\033[45m"
    BG_CYAN = "\033[46m"
    BG_WHITE = "\033[47m"

    # Styles
    BOLD = "\033[1m"
    DIM = "\033[2m"
    UNDERLINE = "\033[4m"
    BLINK = "\033[5m"
    REVERSE = "\033[7m"
    HIDDEN = "\033[8m"

    # Combined styles
    BOLD_RED = "\033[1;31m"
    BOLD_GREEN = "\033[1;32m"
    BOLD_YELLOW = "\033[1;33m"
    BOLD_BLUE = "\033[1;34m"
    BOLD_MAGENTA = "\033[1;35m"
    BOLD_CYAN = "\033[1;36m"
    BOLD_WHITE = "\033[1;37m"

    # Risk level colors
    RISK_CRITICAL = "\033[1;91m"
    RISK_HIGH = "\033[1;31m"
    RISK_MEDIUM = "\033[1;33m"
    RISK_LOW = "\033[1;32m"
    RISK_INFO = "\033[1;36m"


# Global flag to disable color output
_color_enabled: Optional[bool] = None


def is_color_supported() -> bool:
    """Check if the terminal supports color output.

    Returns:
        True if color output is supported and enabled.
    """
    global _color_enabled
    if _color_enabled is not None:
        return _color_enabled

    # Check NO_COLOR environment variable (https://no-color.org/)
    if os.environ.get("NO_COLOR"):
        _color_enabled = False
        return False

    # Check if output is a TTY
    if hasattr(sys.stdout, "isatty") and sys.stdout.isatty():
        _color_enabled = True
    else:
        _color_enabled = False

    return _color_enabled


def disable_color() -> None:
    """Globally disable color output."""
    global _color_enabled
    _color_enabled = False


def enable_color() -> None:
    """Globally enable color output."""
    global _color_enabled
    _color_enabled = True


def colorize(text: str, color: str, reset: bool = True) -> str:
    """Apply color to text.

    Args:
        text: The text to colorize.
        color: ANSI color code string.
        reset: Whether to append the reset code.

    Returns:
        Colorized string if color is supported, otherwise plain text.
    """
    if not is_color_supported():
        return text
    if reset:
        return f"{color}{text}{Colors.RESET}"
    return f"{color}{text}"


def style(text: str, bold: bool = False, dim: bool = False,
          underline: bool = False) -> str:
    """Apply text styles.

    Args:
        text: The text to style.
        bold: Apply bold style.
        dim: Apply dim style.
        underline: Apply underline style.

    Returns:
        Styled string if color is supported, otherwise plain text.
    """
    if not is_color_supported():
        return text
    result = text
    if bold:
        result = f"{Colors.BOLD}{result}"
    if dim:
        result = f"{Colors.DIM}{result}"
    if underline:
        result = f"{Colors.UNDERLINE}{result}"
    return f"{result}{Colors.RESET}"


# Convenience functions
def info(text: str) -> str:
    """Style text as informational (blue)."""
    return colorize(text, Colors.BRIGHT_BLUE)


def success(text: str) -> str:
    """Style text as success (green)."""
    return colorize(text, Colors.BRIGHT_GREEN)


def warning(text: str) -> str:
    """Style text as warning (yellow)."""
    return colorize(text, Colors.BRIGHT_YELLOW)


def error(text: str) -> str:
    """Style text as error (red)."""
    return colorize(text, Colors.BRIGHT_RED)


def critical(text: str) -> str:
    """Style text as critical (bright red, bold)."""
    return colorize(text, Colors.RISK_CRITICAL)


def header(text: str) -> str:
    """Style text as a header (bold cyan)."""
    return colorize(text, Colors.BOLD_CYAN)


def dim(text: str) -> str:
    """Style text as dimmed."""
    return colorize(text, Colors.DIM)


def bold(text: str) -> str:
    """Style text as bold."""
    return colorize(text, Colors.BOLD)


def risk_color(score: int) -> str:
    """Get the appropriate color for a risk score.

    Args:
        score: Risk score from 0 to 100.

    Returns:
        ANSI color code for the risk level.
    """
    if score >= 80:
        return Colors.RISK_CRITICAL
    elif score >= 60:
        return Colors.RISK_HIGH
    elif score >= 40:
        return Colors.RISK_MEDIUM
    elif score >= 20:
        return Colors.RISK_LOW
    else:
        return Colors.RISK_INFO
