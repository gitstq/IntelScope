"""TUI widget components for terminal rendering.

Provides reusable terminal UI components using pure ANSI escape codes
without any external dependencies (no curses, no rich, no blessed).
"""

import shutil
import sys
import threading
import time
from typing import Any, Dict, List, Optional, Sequence

from ..utils.colors import Colors, colorize, style, risk_color


class Table:
    """Render a data table in the terminal.

    Supports column alignment, color coding, and auto-sizing
    based on terminal width.

    Attributes:
        headers: List of column header strings.
        rows: List of row data (each row is a list of strings).
        column_alignments: Alignment per column ('left', 'right', 'center').
        column_colors: Optional color per column (ANSI color code).
        title: Optional table title.
    """

    def __init__(
        self,
        headers: Optional[List[str]] = None,
        rows: Optional[List[List[str]]] = None,
        column_alignments: Optional[List[str]] = None,
        column_colors: Optional[List[Optional[str]]] = None,
        title: Optional[str] = None,
    ) -> None:
        """Initialize the table.

        Args:
            headers: Column header strings.
            rows: Table row data.
            column_alignments: Alignment per column ('left', 'right', 'center').
            column_colors: ANSI color code per column, or None for no color.
            title: Optional title displayed above the table.
        """
        self.headers = headers or []
        self.rows = rows or []
        self.column_alignments = column_alignments or []
        self.column_colors = column_colors or []
        self.title = title

    def add_row(self, row: List[str]) -> None:
        """Add a row to the table.

        Args:
            row: List of cell values as strings.
        """
        self.rows.append(row)

    def set_headers(self, headers: List[str]) -> None:
        """Set the column headers.

        Args:
            headers: List of header strings.
        """
        self.headers = headers

    def render(self) -> str:
        """Render the table as a formatted string.

        Returns:
            ANSI-formatted table string.
        """
        if not self.headers and not self.rows:
            return ""

        # Determine column widths
        col_count = len(self.headers) if self.headers else (
            max(len(r) for r in self.rows) if self.rows else 0
        )
        col_widths = [0] * col_count

        # Calculate widths from headers
        for i, h in enumerate(self.headers):
            if i < col_count:
                col_widths[i] = max(col_widths[i], len(h))

        # Calculate widths from rows
        for row in self.rows:
            for i, cell in enumerate(row):
                if i < col_count:
                    col_widths[i] = max(col_widths[i], len(cell))

        # Clamp to terminal width
        term_width = shutil.get_terminal_size(fallback=(120, 24)).columns
        max_table_width = term_width - 4  # margin
        total_width = sum(col_widths) + (col_count - 1) * 3  # separators
        if total_width > max_table_width and col_count > 0:
            excess = total_width - max_table_width
            # Reduce widest columns proportionally
            avg_reduce = excess // col_count
            for i in range(col_count):
                col_widths[i] = max(col_widths[i] - avg_reduce, 4)

        lines: List[str] = []

        # Title
        if self.title:
            lines.append(colorize(self.title, Colors.BOLD_CYAN))
            lines.append("")

        # Header row
        if self.headers:
            header_cells = []
            for i, h in enumerate(self.headers):
                w = col_widths[i] if i < len(col_widths) else len(h)
                header_cells.append(self._align(h, w, "left"))
            header_line = " | ".join(header_cells)
            lines.append(style(header_line, bold=True))
            lines.append("-" * len(header_line))

        # Data rows
        for row in self.rows:
            cells = []
            for i, cell in enumerate(row):
                w = col_widths[i] if i < len(col_widths) else len(cell)
                align = (
                    self.column_alignments[i]
                    if i < len(self.column_alignments)
                    else "left"
                )
                aligned = self._align(cell, w, align)
                # Apply column color if specified
                if i < len(self.column_colors) and self.column_colors[i]:
                    aligned = colorize(aligned, self.column_colors[i])
                cells.append(aligned)
            lines.append(" | ".join(cells))

        return "\n".join(lines)

    def print(self) -> None:
        """Render and print the table to stdout."""
        output = self.render()
        if output:
            print(output)

    @staticmethod
    def _align(text: str, width: int, alignment: str) -> str:
        """Align text within a given width.

        Args:
            text: The text to align.
            width: The target width.
            alignment: One of 'left', 'right', 'center'.

        Returns:
            Padded string.
        """
        if len(text) >= width:
            return text[:width]
        if alignment == "right":
            return text.rjust(width)
        elif alignment == "center":
            return text.center(width)
        return text.ljust(width)


class ProgressBar:
    """Render a progress bar in the terminal.

    Attributes:
        total: Maximum value for the progress bar.
        width: Character width of the progress bar.
        fill_char: Character used for the filled portion.
        empty_char: Character used for the empty portion.
    """

    def __init__(
        self,
        total: int = 100,
        width: int = 40,
        fill_char: str = "#",
        empty_char: str = "-",
    ) -> None:
        """Initialize the progress bar.

        Args:
            total: Maximum value (100 = full).
            width: Display width in characters.
            fill_char: Character for filled portion.
            empty_char: Character for empty portion.
        """
        self.total = total
        self.width = width
        self.fill_char = fill_char
        self.empty_char = empty_char

    def render(self, current: int, label: str = "") -> str:
        """Render the progress bar at a given value.

        Args:
            current: Current progress value.
            label: Optional label displayed alongside the bar.

        Returns:
            ANSI-formatted progress bar string.
        """
        ratio = min(max(current / self.total, 0.0), 1.0) if self.total > 0 else 0.0
        filled = int(self.width * ratio)
        empty = self.width - filled

        color = risk_color(int(ratio * 100))
        bar = colorize(
            self.fill_char * filled + self.empty_char * empty,
            color,
        )

        percentage = f"{ratio * 100:.0f}%"
        label_part = f" {label}" if label else ""

        return f"[{bar}] {percentage}{label_part}"

    def print(self, current: int, label: str = "") -> None:
        """Render and print the progress bar to stdout.

        Args:
            current: Current progress value.
            label: Optional label text.
        """
        print(self.render(current, label))


class Spinner:
    """Animated spinner for loading indicators.

    Uses a background thread to animate the spinner without
    blocking the main thread.

    Attributes:
        frames: List of animation frame characters.
        interval: Delay between frames in seconds.
    """

    _FRAMES = ["|", "/", "-", "\\"]

    def __init__(
        self,
        message: str = "Loading",
        frames: Optional[List[str]] = None,
        interval: float = 0.1,
    ) -> None:
        """Initialize the spinner.

        Args:
            message: Message displayed next to the spinner.
            frames: Custom animation frames.
            interval: Time between frames in seconds.
        """
        self.message = message
        self.frames = frames or self._FRAMES
        self.interval = interval
        self._running = False
        self._thread: Optional[threading.Thread] = None
        self._index = 0

    def start(self) -> None:
        """Start the spinner animation in a background thread."""
        if self._running:
            return
        self._running = True
        self._thread = threading.Thread(target=self._animate, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        """Stop the spinner animation and clear the line."""
        if not self._running:
            return
        self._running = False
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=1.0)
        # Clear the spinner line
        sys.stdout.write("\r\033[K")
        sys.stdout.flush()

    def _animate(self) -> None:
        """Animation loop executed in the background thread."""
        while self._running:
            frame = self.frames[self._index % len(self.frames)]
            sys.stdout.write(f"\r{colorize(frame, Colors.BOLD_CYAN)} {self.message}")
            sys.stdout.flush()
            self._index += 1
            time.sleep(self.interval)

    def __enter__(self) -> "Spinner":
        """Context manager entry - start the spinner."""
        self.start()
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        """Context manager exit - stop the spinner."""
        self.stop()


class Panel:
    """Render a bordered panel/card in the terminal.

    Attributes:
        title: Panel title.
        width: Panel width in characters.
        border_color: ANSI color code for the border.
    """

    def __init__(
        self,
        title: str = "",
        width: Optional[int] = None,
        border_color: str = Colors.BRIGHT_CYAN,
    ) -> None:
        """Initialize the panel.

        Args:
            title: Panel title displayed in the top border.
            width: Panel width, or None for auto-detect from terminal.
            border_color: ANSI color code for border characters.
        """
        self.title = title
        self.width = width or shutil.get_terminal_size(fallback=(80, 24)).columns
        self.border_color = border_color

    def render(self, content: str) -> str:
        """Render the panel with the given content.

        Args:
            content: The text content to display inside the panel.

        Returns:
            ANSI-formatted panel string.
        """
        inner_width = self.width - 4  # 2 border + 2 padding
        lines: List[str] = []

        # Top border with title
        if self.title:
            title_display = f" {self.title} "
            remaining = self.width - 4 - len(title_display)
            if remaining < 0:
                title_display = title_display[:self.width - 7] + " "
                remaining = 0
            left = remaining // 2
            right = remaining - left
            top = (
                colorize(f"{'+' + '-' * left}", self.border_color)
                + colorize(title_display, Colors.BOLD_WHITE)
                + colorize(f"{'-' * right}+", self.border_color)
            )
        else:
            top = colorize(f"+{'-' * (self.width - 2)}+", self.border_color)

        lines.append(top)

        # Content lines
        content_lines = content.split("\n")
        for line in content_lines:
            # Wrap long lines
            wrapped = self._wrap_line(line, inner_width)
            for wline in wrapped:
                padded = wline.ljust(inner_width)
                lines.append(
                    colorize("|", self.border_color)
                    + f" {padded} "
                    + colorize("|", self.border_color)
                )

        # Bottom border
        bottom = colorize(f"+{'-' * (self.width - 2)}+", self.border_color)
        lines.append(bottom)

        return "\n".join(lines)

    def print(self, content: str) -> None:
        """Render and print the panel to stdout.

        Args:
            content: The text content to display.
        """
        print(self.render(content))

    @staticmethod
    def _wrap_line(line: str, max_width: int) -> List[str]:
        """Wrap a single line to fit within max_width.

        Args:
            line: The line of text to wrap.
            max_width: Maximum character width per line.

        Returns:
            List of wrapped line segments.
        """
        if len(line) <= max_width:
            return [line]
        lines: List[str] = []
        while line:
            if len(line) <= max_width:
                lines.append(line)
                break
            # Find a good break point
            break_at = max_width
            lines.append(line[:break_at])
            line = line[break_at:]
        return lines


def print_header(text: str, width: Optional[int] = None) -> None:
    """Print a styled header with separator lines.

    Args:
        text: The header text.
        width: Header width, or None for auto-detect.
    """
    w = width or shutil.get_terminal_size(fallback=(80, 24)).columns
    separator = colorize("=" * w, Colors.BRIGHT_CYAN)
    print(separator)
    print(colorize(f"  {text}", Colors.BOLD_CYAN))
    print(separator)


def print_separator(char: str = "-", width: Optional[int] = None) -> None:
    """Print a horizontal separator line.

    Args:
        char: Character to use for the separator.
        width: Line width, or None for auto-detect.
    """
    w = width or shutil.get_terminal_size(fallback=(80, 24)).columns
    print(colorize(char * w, Colors.DIM))


def print_status(
    status: str,
    message: str,
    status_color: str = Colors.BRIGHT_GREEN,
) -> None:
    """Print a status line with a colored status indicator.

    Args:
        status: Status label (e.g. 'OK', 'FAIL', 'WARN').
        message: Status message text.
        status_color: ANSI color code for the status label.
    """
    padded_status = f"[{status}]".ljust(10)
    print(colorize(padded_status, status_color) + message)
