"""Verify selected PyGoat behavior locally using in-process Flask test clients."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import sqlite3
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def load(relative):
    path = ROOT / relative
    spec = importlib.util.spec_from_file_location("review_target", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.app.config.update(TESTING=True)
    return module


def sql_checks():
    module = load("target/upstream/dockerized_labs/sql_injection_lab/app.py")
    previous = Path.cwd()
    with tempfile.TemporaryDirectory() as directory:
        try:
            os.chdir(directory)
            with sqlite3.connect("database.db") as database:
                database.execute("CREATE TABLE users (username TEXT PRIMARY KEY, password TEXT NOT NULL)")
                database.execute("INSERT INTO users VALUES (?, ?)", ("admin", "lab-only-password"))
            client = module.app.test_client()
            invalid = client.post("/lab", data={"username": "admin", "password": "wrong"})
            injected = client.post("/lab", data={"username": "admin' -- ", "password": "wrong"})
            malformed = client.post("/lab", data={"username": "'", "password": "wrong"})
            valid = client.post("/lab", data={"username": "admin", "password": "lab-only-password"})
            result = {"wrong_password_rejected": b"Logged in as:" not in invalid.data,
                      "injection_bypasses_password": b"Logged in as:" in injected.data and b"admin" in injected.data,
                      "query_disclosed": b"SELECT * FROM users" in invalid.data,
                      "sqlite_error_disclosed": b"syntax error" in malformed.data or b"unrecognized token" in malformed.data,
                      "valid_login_works": b"Logged in as:" in valid.data}
            assert all(result.values()), result
            return result
        finally:
            os.chdir(previous)


def access_checks():
    module = load("target/upstream/dockerized_labs/broken_access_lab/main.py")
    client = module.app.test_client()
    regular = client.post("/lab/login", data={"username": "jack", "password": "jacktheripper"})
    invalid = client.post("/lab/login", data={"username": "jack", "password": "wrong"})
    client.set_cookie("admin", "1")
    forged = client.get("/lab/login")
    result = {"ordinary_login_not_admin": b"ADMIN_KEY_123" not in regular.data,
              "wrong_password_rejected": b"Invalid credentials" in invalid.data,
              "unsigned_cookie_grants_admin": b"ADMIN_KEY_123" in forged.data}
    assert all(result.values()), result
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("lab", choices=("sql", "access"))
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    result = {"lab": args.lab, "checks": sql_checks() if args.lab == "sql" else access_checks(),
              "method": "in-process Flask test client; synthetic records; no listening server"}
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps(result, indent=2))
