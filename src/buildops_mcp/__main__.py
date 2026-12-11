from __future__ import annotations

import argparse
import sys

from .config import Settings
from .consent import ConsentRegistry


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser("buildops-mcp")
    sub = ap.add_subparsers(dest="cmd")
    sub.add_parser("serve", help="run the MCP server (default)")
    c = sub.add_parser("consent", help="manage approved OAuth clients per user")
    c.add_argument("action", choices=["approve", "revoke", "list"])
    c.add_argument("--user", required=True, help="token `sub` claim")
    c.add_argument("--client-id")
    args = ap.parse_args(argv)

    s = Settings()
    if args.cmd == "consent":
        reg = ConsentRegistry(s.state_db)
        if args.action == "list":
            print("\n".join(reg.list_for(args.user)))
        elif not args.client_id:
            ap.error("--client-id required")
        elif args.action == "approve":
            reg.approve(args.user, args.client_id)
        else:
            reg.revoke(args.user, args.client_id)
        return

    from .server import build_server  # defer heavy imports

    server = build_server(s)
    if s.transport == "stdio":
        server.run("stdio")
        return
    import uvicorn

    uvicorn.run(server.streamable_http_app(), host=s.host, port=s.port,
                ssl_certfile=s.tls_certfile, ssl_keyfile=s.tls_keyfile,
                log_level="info", proxy_headers=True, forwarded_allow_ips="127.0.0.1")


if __name__ == "__main__":
    sys.exit(main())
