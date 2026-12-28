"""Start the Rust programs this package carries. Each command replaces itself with its program."""
import os
import sys
from pathlib import Path

BIN = Path(__file__).resolve().parent / "bin"


def _run(program: str) -> None:
    os.execv(BIN / program, [str(BIN / program), *sys.argv[1:]])


def inspect() -> None:
    _run("inspect")
