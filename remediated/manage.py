"""Provision a local demonstration account without embedded credentials."""
import argparse
from getpass import getpass
from pathlib import Path

from .security import add_user, init_database


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", required=True, type=Path)
    parser.add_argument("--username", required=True)
    parser.add_argument("--admin", action="store_true")
    args = parser.parse_args()
    password = getpass("New demo account password (12-256 characters): ")
    if password != getpass("Confirm password: "):
        parser.error("Passwords do not match")
    init_database(args.database)
    add_user(args.database, args.username, password, args.admin)
    print("Account provisioned. Database contains a salted password hash.")


if __name__ == "__main__":
    main()
