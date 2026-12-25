"""CLI runner wiring tailer, parser, sliding window, firewall, and persistent ban state."""

import argparse
import logging
import signal
import threading
from pathlib import Path

from firewall import Firewall
from state import BlockStateStore, BlockerService
from tailer import tail_file
from window import SlidingWindow

logger = logging.getLogger(__name__)


def run_blocker(
    log_path: str | Path,
    state_path: str | Path | None = None,
    *,
    threshold: int = 5,
    window_seconds: float = 60.0,
    timeout_seconds: int = 600,
    table: str = "inet filter",
    ipv4_set: str = "blocked_ipv4",
    ipv6_set: str = "blocked_ipv6",
    allowlist: set[str] | None = None,
    protect_host_and_gateway: bool = True,
    dry_run: bool = True,
    poll_interval: float = 0.1,
    from_end: bool = True,
    stop_event: threading.Event | None = None,
) -> BlockerService:
    """Tail log_path and enforce sliding-window bans until stop_event is set."""
    window = SlidingWindow(threshold=threshold, window_seconds=window_seconds)
    firewall = Firewall(
        table=table,
        ipv4_set=ipv4_set,
        ipv6_set=ipv6_set,
        timeout_seconds=timeout_seconds,
        allowlist=allowlist,
        protect_host_and_gateway=protect_host_and_gateway,
        dry_run=dry_run,
    )
    store = BlockStateStore(state_path) if state_path is not None else None
    service = BlockerService(window=window, firewall=firewall, state_store=store)
    for line in tail_file(
        log_path,
        poll_interval=poll_interval,
        from_end=from_end,
        stop_event=stop_event,
    ):
        blocked_ip = service.process_line(line)
        if blocked_ip is not None:
            logger.info("Blocked %s for %ds", blocked_ip, timeout_seconds)
    return service


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="log-auto-blocker",
        description="Auth-log sliding-window intrusion blocker backed by nftables sets.",
    )
    parser.add_argument(
        "--log",
        default="/var/log/auth.log",
        help="Path to auth log file to tail (default: /var/log/auth.log)",
    )
    parser.add_argument(
        "--state",
        default="blocks.json",
        help="Path to persistent active-ban JSON state file (default: blocks.json)",
    )
    parser.add_argument(
        "--threshold",
        type=int,
        default=5,
        help="Failed attempts within window required to trigger a ban (default: 5)",
    )
    parser.add_argument(
        "--window",
        type=float,
        default=60.0,
        help="Sliding window length in seconds (default: 60.0)",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=600,
        help="Ban duration in seconds (default: 600)",
    )
    parser.add_argument(
        "--table",
        default="inet filter",
        help="nftables table as '<family> <name>' (default: 'inet filter')",
    )
    parser.add_argument(
        "--ipv4-set",
        default="blocked_ipv4",
        help="nftables IPv4 set name (default: blocked_ipv4)",
    )
    parser.add_argument(
        "--ipv6-set",
        default="blocked_ipv6",
        help="nftables IPv6 set name (default: blocked_ipv6)",
    )
    parser.add_argument(
        "--allow",
        action="append",
        default=None,
        help="IP or CIDR to allowlist (repeatable)",
    )
    parser.add_argument(
        "--poll-interval",
        type=float,
        default=0.1,
        help="Log tailer polling interval in seconds (default: 0.1)",
    )
    parser.add_argument(
        "--from-start",
        action="store_true",
        help="Read existing log content from the beginning instead of tailing from EOF",
    )
    parser.add_argument(
        "--enforce",
        action="store_true",
        help="Execute nft commands instead of running in dry-run mode",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    stop_event = threading.Event()

    def _handle_signal(_signum: int, _frame: object) -> None:
        stop_event.set()

    prev_int = signal.signal(signal.SIGINT, _handle_signal)
    prev_term = signal.signal(signal.SIGTERM, _handle_signal)
    try:
        allow_set = set(args.allow) if args.allow is not None else None
        run_blocker(
            log_path=args.log,
            state_path=args.state,
            threshold=args.threshold,
            window_seconds=args.window,
            timeout_seconds=args.timeout,
            table=args.table,
            ipv4_set=args.ipv4_set,
            ipv6_set=args.ipv6_set,
            allowlist=allow_set,
            dry_run=not args.enforce,
            poll_interval=args.poll_interval,
            from_end=not args.from_start,
            stop_event=stop_event,
        )
    except KeyboardInterrupt:
        pass
    finally:
        signal.signal(signal.SIGINT, prev_int)
        signal.signal(signal.SIGTERM, prev_term)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
