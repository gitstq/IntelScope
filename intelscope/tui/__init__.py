"""Terminal User Interface module.

Provides TUI components and dashboard rendering for displaying
intelligence reports directly in the terminal using pure ANSI codes.
"""

from .dashboard import IntelDashboard
from .widgets import (
    Panel,
    ProgressBar,
    Spinner,
    Table,
    print_header,
    print_separator,
    print_status,
)

__all__ = [
    "IntelDashboard",
    "Panel",
    "ProgressBar",
    "Spinner",
    "Table",
    "print_header",
    "print_separator",
    "print_status",
]
