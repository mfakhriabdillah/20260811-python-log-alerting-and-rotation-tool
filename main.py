```python
#!/usr/bin/env python3
"""
Python Log Alerting and Rotation Tool (PLART)

A CLI utility for cloud/DevOps engineers to monitor log files for alerting
conditions and rotate logs based on size or age thresholds.

Usage:
    python plart.py rotate --log-dir /var/log/myapp --max-size 100M --keep 5
    python plart.py watch --log-file /var/log/myapp/app.log --pattern "ERROR|FATAL" --alert-email ops@example.com
    python plart.py status --log-dir /var/log/myapp
"""

import argparse
import glob
import logging
import os
import re
import shutil
import sys
import time
import zipfile
from datetime import datetime, timedelta
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from pathlib import Path
from smtplib import SMTPException, SMTPServerDisconnected
from typing import Callable, Dict, List, Optional, Tuple

try:
    import smtplib
except ImportError:
    smtplib = None

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

SUPPORTED_SIZES = {"B": 1, "KB": 1024, "MB": 1024 ** 2, "GB": 1024 ** 3}
DEFAULT_ROTATION_BACKUP_DIR = ".rotated"
DEFAULT_KEEP_COUNT = 5
DEFAULT_MAX_AGE_DAYS = 30
DEFAULT_CHECK_INTERVAL = 30  # seconds for watch mode
DEFAULT_LOG_FORMAT = "%(asctime)s [%(levelname)s] %(name)s: %(message)s"
DEFAULT_DATE_FMT = "%Y%m%d_%H%M%S"

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def parse_size(size_str: str) -> int:
    """Parse a human-readable size string (e.g. '100MB', '1.5GB') into bytes.

    Args:
        size_str: Size string with optional unit suffix (B, KB, MB, GB).

    Returns:
        Size in bytes.

    Raises:
        ValueError: If the string cannot be parsed.
    """
    size_str = size_str.strip().upper()
    match = re.match(r"^(\d+(?:\.\d+)?)\s*(GB|MB|KB|B)?$", size_str)
    if not match:
        raise ValueError(
            f"Invalid size format: '{size_str}'. Expected e.g. '100MB', '1.5GB', '500KB'."
        )
    value = float(match.group(1))
    unit = match.group(2) or "B"
    return int(value * SUPPORTED_SIZES[unit])


def format_size(size_bytes: int) -> str:
    """Return a human-readable representation of a byte count."""
    if size_bytes < 1024:
        return f"{size_bytes} B"
    for unit in ("KB", "MB", "GB", "TB"):
        size_bytes /= 1024.0
        if size_bytes < 1024:
            return f"{size_bytes:.2f} {unit}"
    return f"{size_bytes:.2f} PB"


def setup_logging(
    log_level: str = "INFO",
    log_file: Optional[str] = None,
    verbose: bool = False,
) -> logging.Logger:
    """Configure and return the application logger.

    Args:
        log_level: Logging level string (DEBUG, INFO, WARNING, ERROR, CRITICAL).
        log_file: Optional path to write logs to a file as well.
        verbose: If True, also emit DEBUG-level output to stderr.

    Returns:
        Configured logger instance.
    """
    level = getattr(logging, log_level.upper(), logging.INFO)
    if verbose:
        level = logging.DEBUG

    logger = logging.getLogger("plart")
    logger.setLevel(level)

    # Avoid adding duplicate handlers on repeated calls
    if logger.handlers:
        logger.handlers.clear()

    fmt = logging.Formatter(DEFAULT_LOG_FORMAT, datefmt="%Y-%m-%d %H:%M:%S")

    console = logging.StreamHandler(sys.stderr)
    console.setLevel(level)
    console.setFormatter(fmt)
    logger.addHandler(console)

    if log_file:
        try:
            file_handler = logging.FileHandler(log_file)
            file_handler.setLevel(level)
            file_handler.setFormatter(fmt)
            logger.addHandler(file_handler)
        except OSError as exc:
            logger.warning("Could not open log file %s: %s", log_file, exc)

    return logger


# ---------------------------------------------------------------------------
# Alert Engine
# ---------------------------------------------------------------------------


class AlertCondition:
    """Represents a single alerting condition with a regex pattern and action."""

    def __init__(
        self,
        pattern: str,
        action: str = "log",
        threshold: int = 1,
        window_seconds: int = 60,
        alert_email: Optional[str] = None,
        alert_webhook: Optional[str] = None,
        subject_prefix: str = "[PLART]",
    ):
        """
        Args:
            pattern: Regex pattern to match against log lines.
            action: One of 'log', 'email', 'webhook', 'log_and_email'.
            threshold: Number of matches within the window before firing.
            window_seconds: Sliding time window in seconds.
            alert_email: Recipient email address.
            alert_webhook: URL for POST-based alerting.
            subject_prefix: Prefix for email subject lines.
        """
        self.pattern = re.compile(pattern)
        self.action = action
        self.threshold = max(1, threshold)
        self.window_seconds = max(1, window_seconds)
        self.alert_email = alert_email
        self.alert_webhook = alert_webhook
        self.subject_prefix = subject_prefix
        self._hits: List[float] = []

    def check(self, line: str) -> bool:
        """Return True if the line matches and the threshold is met."""
        if not self.pattern.search(line):
            return False
        now = time.time()
        self._hits.append(now)
        cutoff = now - self.window_seconds
        self._hits = [t for t in self._hits if t >= cutoff]
        return len(self._hits) >= self.threshold

    def fire(self, line: str, logger: logging.Logger) -> None:
        """Execute the configured alert action(s)."""
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        message = f"{self.subject_prefix} Alert at {timestamp}: {line.strip()}"

        if self.action in ("log", "log_and_email", "log_and_webhook"):
            logger.error(message)

        if self.action in ("email", "log_and_email"):
            self._send_email(message, logger)

        if self.action in ("webhook", "log_and_webhook"):
            self._send_webhook(message, logger)

    def _send_email(self, message: str, logger: logging.Logger) -> None:
        """Send an alert email (requires smtplib, available in stdlib)."""
        if not self.alert_email or not smtplib:
            logger.warning("Email alert requested but no recipient configured.")
            return
        try:
            msg = MIMEMultipart()
            msg["Subject"] = f"{self.subject_prefix} Log Alert"
            msg["From"] = "plart@localhost"
            msg["To"] = self.alert_email
            msg.attach(MIMEText(message, "plain"))
            with smtplib.SMTP("localhost") as server:
                server.sendmail("plart@localhost", [self.alert_email], msg.as_string())
            logger.info("Alert email sent to %s", self.alert_email)
        except (SMTPServerDisconnected, ConnectionRefusedError, OSError) as exc:
            logger.error("Failed to send alert email: %s", exc)

    def _send_webhook(self, message: str, logger: logging.Logger) -> None:
        """Send a POST to a webhook URL (best-effort)."""
        if not self.alert_webhook:
            logger.warning("Webhook alert requested but no URL configured.")
            return
        try:
            import urllib.request

            payload = (
                '{"text": "'
                + message.replace('"', '\\"')
                + '", "timestamp": "'
                + datetime.now().isoformat()
                + '"}'
            ).encode("utf-8")
            req = urllib.request.Request(
                self.alert_webhook,
                data=payload,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=10) as resp:
                logger.info("Webhook alert posted (status %s)", resp.status)
        except Exception as exc:  # pragma: no cover - network errors
            logger.error("Failed to post webhook alert: %s", exc)


class AlertEngine:
    """Monitors a log file for patterns and fires configured alerts."""

    def __init__(
        self,
        conditions: List[AlertCondition],
        logger: logging.Logger,
    ):
        self.conditions = conditions
        self.logger = logger
        self._stats: Dict[str, int] = {c.pattern.pattern: 0 for c in conditions}

    def scan(self, line: str) -> None:
        """Check a single log line against all conditions."""
        for condition in self.conditions:
            if condition.check(line):
                self._stats[condition.pattern.pattern] += 1
                condition.fire(line, self.logger)

    def scan_file(
        self,
        log_path: str,
        tail_mode: bool = False,
        interval: int = DEFAULT_CHECK_INTERVAL,
        max_lines: int = 0,
    ) -> Dict[str, int]:
        """Scan a log file for matching patterns.

        Args:
            log_path: Path to the log file.
            tail_mode: If True, continuously follow the file (like ``tail -f``).
            interval: Seconds between polls in tail mode.
            max_lines: Stop after this many new lines (0 = unlimited).

        Returns:
            Dictionary mapping pattern strings to match counts.
        """
        path = Path(log_path)
        if not path.exists():
            raise FileNotFoundError(f"Log file not found: {log_path}")
        if not path.is_file():
            raise ValueError(f"Not a regular file: {log_path}")

        self.logger.info("Monitoring %s", log_path)
        if tail_mode:
            self.logger.info("Tail mode enabled (interval=%ds)", interval)

        pos = 0
        line_count = 0
        try:
            while True:
                with open(path, "r", errors="replace") as fh:
                    fh.seek(pos)
                    for raw_line in fh:
                        line = raw_line.rstrip("\n\r")
                        if line:
                            self.scan(line)
                        line_count += 1
                        if 0 < max_lines <= line_count:
                            self.logger.info("Reached max_lines=%d, stopping.", max_lines)
                            return self._stats
                    pos = fh.tell()

                if not tail_mode:
                    break
                time.sleep(interval)
        except KeyboardInterrupt:
            self.logger.info("Monitoring interrupted by user.")
        finally:
            self.logger.info("Scan complete. Matches: %s", self._stats)
        return self._stats


# ---------------------------------------------------------------------------
# Rotation Engine
# ---------------------------------------------------------------------------


class RotationConfig:
    """Holds rotation parameters."""

    def __init__(
        self,
        log_dir: str,
        max_size: Optional[int] = None,
        max_age_days: Optional[int] = None,
        keep_count: int = DEFAULT_KEEP_COUNT,
        compress: bool = True,
        backup_dir: str = DEFAULT_ROTATION_BACKUP_DIR,
        pattern_filter: Optional[str] = None,
    ):
        self.log_dir = log_dir
        self.max_size = max_size
        self.max_age_days = max_age_days
        self.keep_count = keep_count
        self.compress = compress
        self.backup_dir = backup_dir
        self.pattern_filter = re.compile(pattern_filter) if pattern_filter else None

    def validate(self, logger: logging.Logger) -> bool:
        """Return True if the configuration is valid."""
        if not os.path.isdir(self.log_dir):
            logger.error("Log directory does not exist: %s", self.log_dir)
            return False
        if self.max_size is None and self.max_age_days is None:
            logger.error(
                "At least one of --max-size or --max-age must be specified."
            )
            return False
        return True


def _rotation_key(filepath: str) -> Tuple[int, str]:
    """Sort key: (modification time descending, path)."""
    return (-int(Path(filepath).stat().st_mtime), filepath)


def rotate_log(
    log_path: str,
    backup_dir: str,
    compress: bool,
    logger: logging.Logger,
) -> Optional[str]:
    """Rotate a single log file: move to backup dir, optionally compress.

    Args:
        log_path: Path to the log file to rotate.
        backup_dir: Directory where rotated copies are stored.
        compress: If True, zip the rotated file.
        logger: Logger instance.

    Returns:
        Path to the rotated (and possibly compressed) file, or None on failure.
    """
    try:
        backup_dir_path = Path(backup_dir)
        backup_dir_path.mkdir(parents=True, exist_ok=True)

        timestamp = datetime.now().strftime(DEFAULT_DATE_FMT)
        base_name = Path(log_path).name
        rotated_name = f"{base_name}.{timestamp}"
        rotated_path = backup_dir_path / rotated_name

        shutil.copy2(log_path, rotated_path)
        logger.debug("Copied %s -> %s", log_path, rotated_path)

        # Truncate the original log file (preserves inode for processes with open handles)
        with open(log_path, "w") as fh:
            fh.truncate(0)
        logger.info("Truncated %s", log_path)

        if compress:
            zip_path = backup_dir_path / f"{rotated_name}.zip"
            with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
                zf.write(rotated_path, rotated_name)
            logger.debug("Compressed %s -> %s", rotated_path, zip_path)
            rotated_path.unlink()
            return str(zip_path)

        return str(rotated_path)
    except OSError as exc:
        logger.error("Failed to rotate %s: %s", log_path, exc)
        return None


def cleanup_old_rotations(
    backup_dir: str,
    keep_count: int,
    max_age_days: Optional[int],
    logger: logging.Logger,
) -> List[str]:
    """Remove old rotated logs exceeding ``keep_count`` or ``max_age_days``.

    Args:
        backup_dir: Directory containing rotated logs.
        keep_count: Maximum number of rotated files to retain per original log.
        max_age_days: Delete rotated files older than this many days.
        logger: Logger instance.

    Returns:
        List of paths to deleted files.
    """
    deleted: List[str] = []
    backup_path = Path(backup_dir)
    if not backup_path.exists():
        return deleted

    now = time.time()
    age_cutoff = now - (max_age_days * 86400) if max_age_days else 0

    # Group rotated files by their original log name (strip timestamp suffix)
    groups: Dict[str, List[Path]] = {}
    for entry in backup_path.iterdir():
        if not entry.is_file():
            continue
        name = entry.name
        # Try to strip .zip extension first
        stem = name[:-4] if name.endswith(".zip") else name
        # Strip timestamp suffix like .20240101_120000
        stem_match = re.match(r"^(.+)\.\d{8}_\d{6}$", stem)
        original = stem_match.group(1) if stem_match else stem
        groups.setdefault(original, []).append(entry)

    for original, files in groups.items():
        files.sort(key=lambda p: p.stat().st_mtime, reverse=True)

        # Enforce keep_count
        if len(files) > keep_count:
            for old_file in files[keep_count:]:
                try:
                    old_file.unlink()
                    deleted.append(str(old_file))
                    logger.info("Deleted old rotation: %s", old_file)
                except OSError as exc:
                    logger.warning("Could not delete %s: %s", old_file, exc)

        # Enforce max_age_days
        if max_age_days:
            for f in files:
                if f.stat().st_mtime < age_cutoff:
                    try:
                        f.unlink()
                        deleted.append(str(f))
                        logger.info("Deleted aged rotation: %s", f)
                    except OSError as exc:
                        logger.warning("Could not delete %s: %s", f, exc)

    return deleted


def run_rotation(config: RotationConfig, logger: logging.Logger) -> Dict[str, int]:
    """Execute log rotation for all matching log files in ``config.log_dir``.

    Args:
        config: Rotation configuration.
        logger: Logger instance.

    Returns:
        Dictionary with keys 'rotated', 'deleted', 'errors' and integer counts.
    """
    result = {"rotated": 0, "deleted": 0, "errors": 0}
    log_dir = Path(config.log_dir)

    # Discover log files: *.log, *.txt, or any file not already a rotation backup
    candidates: List[Path] = []
    for pattern in ("*.log", "*.txt", "*.out"):
        candidates.extend(log_dir.glob(pattern))
    # Also pick up files directly named 'log' or 'access' etc.
    for child in log_dir.iterdir():
        if child.is_file() and child.name.lower() in ("log", "access", "error", "app"):
            candidates.append(child)
    candidates = list({str(c): c for c in candidates}.values())

    filtered = []
    for candidate in candidates:
        if config.pattern_filter and not config.pattern_filter.search(candidate.name):
            continue
        filtered.append(candidate)

    logger.info("Found %d candidate log file(s) in %s", len(filtered), log_dir)

    for log_path in filtered:
        file_size = log_path.stat().st_size
        file_age_days = (time.time() - log_path.stat().st_mtime) / 86400

        should_rotate = False
        reason = []

        if config.max_size and file_size >= config.max_size:
            should_rotate = True
            reason.append(f"size {format_size(file_size)} >= {format_size(config.max_size)}")

        if config.max_age_days and file_age_days >= config.max_age_days:
            should_rotate = True
            reason.append(f"age {file_age_days:.1f}d >= {config.max_age_days}d")

        if not should_rotate:
            logger.debug("Skipping %s (no rotation criteria met)", log_path)
            continue

        logger.info(
            "Rotating %s (%s)", log_path, ", ".join(reason)
        )
        backup_dir = str(log_path.parent / config.backup_dir)
        rotated = rotate_log(str(log_path), backup_dir, config.compress, logger)
        if rotated:
            result["rotated"] += 1
        else:
            result["errors"] += 1

    # Cleanup
    backup_dir = str(Path(config.log_dir) / config.backup_dir)
    deleted = cleanup_old_rotations(backup_dir, config.keep_count, config.max_age_days, logger)
    result["deleted"] = len(deleted)

    logger.info(
        "Rotation complete: rotated=%d, deleted=%d, errors=%d",
        result["rotated"],
        result["deleted"],
        result["errors"],
    )
    return result


# ---------------------------------------------------------------------------
# Status / Report
# ---------------------------------------------------------------------------


def generate_status(
    log_dir: str,
    logger: logging.Logger,
) -> str:
    """Generate a human-readable status report for log files in *log_dir*.

    Args:
        log_dir: Directory to scan.
        logger: Logger instance.

    Returns:
        Formatted status string.
    """
    dir_path = Path(log_dir)
    if not dir_path.is_dir():
        return f"Error: directory not found: {log_dir}"

    lines: List[str] = []
    lines.append(f"Log Directory: {log_dir}")
    lines.append(f"Report Time:   {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    lines.append("-" * 60)
    lines.append(f"{'File':<40} {'Size':>10} {'Age':>10} {'Modified'}")
    lines.append("-" * 60)

    total_size = 0
    file_count = 0
    for entry in sorted(dir_path.iterdir()):
        if not entry.is_file():
            continue
        stat = entry.stat()
        size = stat.st_size
        age_sec = time.time() - stat.st_mtime
        age_str = (
            f"{age_sec / 86400:.1f}d"
            if age_sec >= 86400
            else f"{age_sec / 3600:.1f}h"
            if age_sec >= 3600
            else f"{age_sec / 60:.0f}m"
        )
        modified = datetime.fromtimestamp(stat.st_mtime).strftime("%Y-%m-%d %H:%M")
        name = entry.name[:38]
        lines.append(f"{name:<40} {format_size(size):>10} {age_str:>10} {modified}")
        total_size += size
        file_count += 1

    lines.append("-" * 60)
    lines.append(f"Total: {file_count} file(s), {format_size(total_size)}")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    """Build and return the argument parser."""
    parser = argparse.ArgumentParser(
        prog="plart",
        description="Python Log Alerting and Rotation Tool (PLART) — "
                    "monitor, alert, and rotate application logs.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s rotate --log-dir /var/log/myapp --max-size 100MB --keep 5
  %(prog)s rotate --log-dir /var/log/myapp --max-age 7 --compress
  %(prog)s watch --log-file /var/log/myapp/app.log --pattern "ERROR|FATAL" \\
      --action email --alert-email ops@example.com
  %(prog)s watch --log-file /var/log/myapp/app.log --pattern "OutOfMemory" \\
      --action webhook --webhook-url https://hooks.slack.com/...
  %(prog)s status --log-dir /var/log/myapp
        """,
    )

    parser.add_argument(
        "--verbose", "-v",
        action="store_true",
        help="Enable DEBUG-level output to stderr.",
    )
    parser.add_argument(
        "--log-file",
        help="Write application logs to this file in addition to stderr.",
    )
    parser.add_argument(
        "--log-level",
        choices=["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"],
        default="INFO",
        help="Logging level (default: INFO).",
    )

    sub = parser.add_subparsers(dest="command", title="commands", metavar="<command>")

    # --- rotate ---
    rot = sub.add_parser(
        "rotate",
        help="Rotate log files based on size and/or age criteria.",
        description="Move old/large log files to a backup directory, optionally compress them, and clean up excess rotations.",
    )
    rot.add_argument(
        "--log-dir", "-d",
        required=True,
        help="Directory containing log files to rotate.",
    )
    rot.add_argument(
        "--max-size", "-s",
        help="Rotate logs exceeding this size (e.g. 100MB, 1.5GB).",
    )
    rot.add_argument(
        "--max-age", "-a",
        type=int,
        help="Rotate logs older than this many days.",
    )
    rot.add_argument(
        "--keep", "-k",
        type=int,
        default=DEFAULT_KEEP_COUNT,
        help=f"Number of rotated copies to retain per log (default: {DEFAULT_KEEP_COUNT}).",
    )
    rot.add_argument(
        "--no-compress",
        action="store_true",
        help="Skip ZIP compression of rotated logs.",
    )
    rot.add_argument(
        "--backup-dir", "-b",
        default=DEFAULT_ROTATION_BACKUP_DIR,
        help=f"Subdirectory for rotated logs (default: {DEFAULT_ROTATION_BACKUP_DIR}).",
    )
    rot.add_argument(
        "--pattern",
        help="Only rotate files whose name matches this regex.",
    )

    # --- watch ---
    watch = sub.add_parser(
        "watch",
        help="Monitor a log file for alerting patterns.",
        description="Tail a log file and fire alerts when configured patterns are matched.",
    )
    watch.add_argument(
        "--log-file", "-f",
        required=True,
        help="Path to the log file to monitor.",
    )
    watch.add_argument(
        "--pattern", "-p",
        required=True,
        help="Regex pattern(s) to alert on (e.g. 'ERROR|FATAL|Exception').",
    )
    watch.add_argument(
        "--action", "-n",
        choices=["log", "email", "webhook", "log_and_email", "log_and_webhook"],
        default="log",
        help="Alert action on match (default: log).",
    )
    watch.add_argument(
        "--threshold", "-t",
        type=int,
        default=1,
        help="Number of pattern matches within the window before alerting (default: 1).",
    )
    watch.add_argument(
        "--window", "-w",
        type=int,
        default=60,
        help="Sliding time window in seconds for threshold counting (default: 60).",
    )
    watch.add_argument(
        "--alert-email", "-e",
        help="Recipient email address for email alerts.",
    )
    watch.add_argument(
        "--webhook-url",
        help="URL to POST alert payloads to.",
    )
    watch.add_argument(
        "--subject-prefix",
        default="[PLART]",
        help="Prefix for alert subject lines (default: [PLART]).",
    )
    watch.add_argument(
        "--once",
        action="store_true",
        help="Scan the file once and exit (default: tail continuously).",
    )
    watch.add_argument(
        "--max-lines",
        type=int,
        default=0,
        help="Stop after processing this many lines (0 = unlimited).",
    )

    # --- status ---
    stat = sub.add_parser(
        "status",
        help="Display a summary of log files in a directory.",
        description="List log files with size, age, and last-modified timestamps.",
    )
    stat.add_argument(
        "--log-dir", "-d",
        required=True,
        help="Directory to inspect.",
    )

    return parser


def cmd_rotate(args: argparse.Namespace, logger: logging.Logger) -> int:
    """Execute the rotate command."""
    max_size = parse_size(args.max_size) if args.max_size else None
    config = RotationConfig(
        log_dir=args.log_dir,
        max_size=max_size,
        max_age_days=args.max_age,
        keep_count=args.keep,
        compress=not args.no_compress,
        backup_dir=args.backup_dir,
        pattern_filter=args.pattern,
    )
    if not config.validate(logger):
        return 2

    try:
        result = run_rotation(config, logger)
    except Exception as exc:
        logger.error("Rotation failed: %s", exc)
        return 2

    if result["errors"]:
        return 1
    return 0


def cmd_watch(args: argparse.Namespace, logger: logging.Logger) -> int:
    """Execute the watch command."""
    try:
        condition = AlertCondition(
            pattern=args.pattern,
            action=args.action,
            threshold=args.threshold,
            window_seconds=args.window,
            alert_email=args.alert_email,
            alert_webhook=args.webhook_url,
            subject_prefix=args.subject_prefix,
        )
    except re.error as exc:
        logger.error("Invalid regex pattern '%s': %s", args.pattern, exc)
        return 2

    engine = AlertEngine([condition], logger)
    try:
        stats = engine.scan_file(
            log_path=args.log_file,
            tail_mode=not args.once,
            interval=DEFAULT_CHECK_INTERVAL,
            max_lines=args.max_lines,
        )
    except (FileNotFoundError, ValueError) as exc:
        logger.error("%s", exc)
        return 2
    except KeyboardInterrupt:
        logger.info("Watch stopped.")
        return 0

    total_matches = sum(stats.values())
    logger.info("Watch complete. Total pattern matches: %d", total_matches)
    return 0 if total_matches == 0 else 1


def cmd_status(args: argparse.Namespace, logger: logging.Logger) -> int:
    """Execute the status command."""
    report = generate_status(args.log_dir, logger)
    print(report)
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    """Entry point for the PLART CLI.

    Args:
        argv: Optional list of CLI arguments (defaults to ``sys.argv[1:]``).

    Returns:
        Exit code (0 = success, non-zero = failure).
    """
    parser = build_parser()
    args = parser.parse_args(argv)

    if not args.command:
        parser.print_help()
        return 0

    logger = setup_logging(
        log_level=getattr(args, "log_level", "INFO"),
        log_file=getattr(args, "log_file", None),
        verbose=getattr(args, "verbose", False),
    )

    logger.debug("PLART starting — command=%s args=%s", args.command, args)

    dispatch = {
        "rotate": cmd_rotate,
        "watch": cmd_watch,
        "status": cmd_status,
    }

    handler = dispatch.get(args.command)
    if handler is None:
        logger.error("Unknown command: %s", args.command)
        parser.print_help()
        return 2

    try:
        return handler(args, logger)
    except KeyboardInterrupt:
        logger.info("Interrupted.")
        return 130
    except Exception as exc:
        logger.error("Unhandled error: %s", exc, exc_info=True)
        return 2


if __name__ == "__main__":
    sys.exit(main())
```