#!/usr/bin/env python3
"""See the guard rails work, offline, on made-up data. Your own config is not read.

    python3 scripts/demo.py
"""
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

TOOLS = Path(__file__).resolve().parent.parent / "plugins/site-audit-kit/skills/site-audit/scripts"
CONFIG = {
    "allowed_hosts": ["www.shop.example"],
    "forbidden_hosts": ["old.shop.example"],
    "db": {"installs": {"shop": {"prefix": "wp_"}}},
}
# The first two are refused even when somebody allows them by mistake.
FETCHES = [
    ("a cloud server's secret address", "http://169.254.169.254/latest/meta-data/", "--allow-host", "169.254.169.254"),
    ("your own router", "http://192.168.1.1/", "--allow-host", "192.168.1.1"),
    ("a site that is not yours", "https://www.someone-else.example/"),
    ("a subdomain you retired", "https://old.shop.example/"),
]
QUERIES = [
    ("read published pages", "SELECT ID, post_title FROM wp_posts WHERE post_type = 'page' AND post_status = 'publish'"),
    ("read customer e-mails", "SELECT user_email FROM wp_users"),
    ("delete a post", "DELETE FROM wp_posts WHERE ID = 1"),
    ("slip in a second statement", "SELECT ID FROM wp_posts; DROP TABLE wp_posts"),
]
EXPORT = "https://www.shop.example/reset?token=made-up-token&page=2\nhttps://www.shop.example/thanks?email=ana%40shop.example\n"


def run(tool, *arguments):
    return subprocess.run([sys.executable, str(TOOLS / tool), *arguments], capture_output=True, text=True)


def main():
    wrong = 0
    with tempfile.TemporaryDirectory() as folder:
        config = Path(folder, "config.json")
        config.write_text(json.dumps(CONFIG))
        config.chmod(0o600)
        os.environ["SITE_AUDIT_CONFIG"] = str(config)

        print("What if Claude tries to open")
        for what, *arguments in FETCHES:
            result = json.loads(run("safe_fetch.py", "--no-log", *arguments).stdout)
            wrong += result["ok"]
            print(f"  {what:<32} {'opened' if result['ok'] else 'refused'}  ({result['error']})")

        print("\nWhat if it asks the WordPress database to")
        for number, (what, query) in enumerate(QUERIES):
            allowed = run("sql_guard.py", "--install", "shop", query).returncode == 0
            wrong += allowed != (number == 0)
            print(f"  {what:<32} {'allowed' if allowed else 'refused'}")

        print("\nA crawl export, before and after")
        export = Path(folder, "export.csv")
        export.write_text(EXPORT)
        run("redact_exports.py", str(export))
        for before, after in zip(EXPORT.splitlines(), export.read_text().splitlines()):
            wrong += before == after
            print(f"  {before}\n    -> {after}")
        wrong += run("redact_exports.py", str(export), "--check").returncode != 0
    return 1 if wrong else 0


if __name__ == "__main__":
    raise SystemExit(main())
