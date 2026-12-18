"""Console reporter used by patcher, signer and CLI.

All human-oriented logging goes to stderr (or a caller-provided stream) so
that ``--json`` modes keep stdout machine-readable.  Every emitted line is
also collected for inclusion in JSON reports.
"""

from __future__ import annotations

import sys
from typing import TextIO


class Reporter:
    def __init__(self, *, verbose: int = 0, quiet: bool = False, stream: TextIO | None = None) -> None:
        self.verbose = verbose
        self.quiet = quiet
        self.stream: TextIO = stream if stream is not None else sys.stderr
        self.lines: list[str] = []

    def _write(self, text: str) -> None:
        print(text, file=self.stream, flush=True)

    def info(self, message: str) -> None:
        self.lines.append(message)
        if not self.quiet:
            self._write(message)

    def detail(self, message: str) -> None:
        for line in message.splitlines() or [""]:
            self.lines.append(line)
        if self.verbose >= 1 and not self.quiet:
            for line in message.splitlines() or [""]:
                self._write("  " + line)

    def debug(self, message: str) -> None:
        self.lines.append(message)
        if self.verbose >= 2 and not self.quiet:
            self._write("[debug] " + message)

    def step(self, message: str) -> None:
        """Progress message for a major phase."""
        self.info(message)

    def warn(self, message: str) -> None:
        self.lines.append("warning: " + message)
        self._write("warning: " + message)

    def error(self, message: str) -> None:
        self.lines.append("error: " + message)
        self._write("error: " + message)

    def result(self, message: str) -> None:
        """Final outcome line; printed even in quiet mode."""
        self.lines.append(message)
        self._write(message)
