"""Admin commands for registering clients and users.

  python -m app.cli add-client --id spa --name "Demo SPA" --redirect http://localhost:5173/callback --scopes "openid profile email"
  python -m app.cli add-client --id provisioner --name "Okta SCIM" --scopes "scim:read scim:write" --confidential
  python -m app.cli add-user --username alice --email alice@example.com
"""
import argparse
import getpass

from .config import settings
from .db import Store
from .security import hash_password, new_token, sha256_hex


def main():
    parser = argparse.ArgumentParser(prog="authgate")
    sub = parser.add_subparsers(dest="cmd", required=True)

    c = sub.add_parser("add-client")
    c.add_argument("--id", required=True)
    c.add_argument("--name", required=True)
    c.add_argument("--redirect", action="append", default=[])
    c.add_argument("--scopes", required=True)
    c.add_argument("--confidential", action="store_true", help="issue a client secret")

    u = sub.add_parser("add-user")
    u.add_argument("--username", required=True)
    u.add_argument("--email")

    args = parser.parse_args()
    store = Store(settings.db_path)
    if args.cmd == "add-client":
        secret = new_token() if args.confidential else None
        store.create_client(args.id, args.name, args.redirect, args.scopes,
                            secret_hash=sha256_hex(secret) if secret else None)
        print(f"client {args.id} created")
        if secret:
            print(f"client_secret (shown once, store it safely): {secret}")
    else:
        password = getpass.getpass("Password: ")
        store.create_user(args.username, password_hash=hash_password(password), email=args.email)
        print(f"user {args.username} created")


if __name__ == "__main__":
    main()
