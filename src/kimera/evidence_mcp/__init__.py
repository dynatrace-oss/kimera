import argparse
import sys
from pathlib import Path


def main() -> None:
    """Serve the launch-selected snapshot on standard input and output."""
    try:
        from .protocol import DEFAULT_CAP, MAX_FRAME, Reader
    except ModuleNotFoundError as exc:
        if exc.name != "mcp_types":
            raise
        raise SystemExit("Install kimera[mcp-server] to use the evidence reader.") from None
    parser = argparse.ArgumentParser(description="Read one authorized assessment snapshot.")
    parser.add_argument("--snapshot", type=Path, required=True)
    parser.add_argument(
        "--max-bytes", type=int, default=DEFAULT_CAP, help="Maximum bytes per response line"
    )
    args = parser.parse_args()
    try:
        reader = Reader.open(args.snapshot, args.max_bytes)
    except (OSError, ValueError, TypeError, KeyError, RecursionError, OverflowError):
        raise SystemExit("Invalid snapshot or response byte budget.") from None
    source, sink = sys.stdin.buffer, sys.stdout.buffer
    try:
        while frame := source.readline(MAX_FRAME + 1):
            if len(frame) > MAX_FRAME:
                while frame and not frame.endswith(b"\n"):
                    frame = source.readline(MAX_FRAME + 1)
                response = reader.error(None, -32600, "Request frame too large")
            else:
                response = reader.reply(frame)
            if response:
                sink.write(response)
                sink.flush()
    except BrokenPipeError:
        raise SystemExit(0) from None
