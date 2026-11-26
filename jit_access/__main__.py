"""python -m jit_access serve   |   python -m jit_access expire"""

from __future__ import annotations

import argparse
import logging
import sys

from .config import ConfigError, load_settings
from .okta import OktaClient
from .service import AccessService
from .slack import SlackClient
from .store import Store


def build_service() -> AccessService:
    settings = load_settings()
    return AccessService(
        settings=settings,
        store=Store(settings.database_path),
        okta=OktaClient(settings.okta_org_url, settings.okta_api_token, settings.manager_attribute),
        slack=SlackClient(settings.slack_bot_token),
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="jit-access")
    sub = parser.add_subparsers(dest="command", required=True)
    serve = sub.add_parser("serve", help="run the web service (expires grants every minute)")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8000)
    sub.add_parser("expire", help="remove expired grants once (for cron)")
    purge = sub.add_parser("purge", help="delete closed requests older than N days (data retention)")
    purge.add_argument("--older-than-days", type=int, required=True)
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)  # its INFO lines contain user emails in URLs

    try:
        service = build_service()
    except ConfigError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 2

    if args.command == "expire":
        expired = service.expire_due()
        print(f"Removed {len(expired)} expired grant(s)")
        return 0
    if args.command == "purge":
        if args.older_than_days < 30:
            print("Keep at least 30 days of history for access reviews.", file=sys.stderr)
            return 2
        print(f"Deleted {service.purge(args.older_than_days)} closed request(s)")
        return 0

    import uvicorn

    from .app import create_app

    uvicorn.run(create_app(service, service.settings.slack_signing_secret), host=args.host, port=args.port)
    return 0


if __name__ == "__main__":
    sys.exit(main())
