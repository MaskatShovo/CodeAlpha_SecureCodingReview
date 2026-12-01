"""Run repeatable baseline demonstrations, static analysis and remediation checks."""
from datetime import datetime, timezone
from importlib.metadata import version
import json
from pathlib import Path
import platform
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = ROOT / "evidence"


def run(name, arguments, allowed=(0,)):
    result = subprocess.run([sys.executable, *arguments], cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace")
    (EVIDENCE / f"{name}.txt").write_text(result.stdout + result.stderr, encoding="utf-8")
    if result.returncode not in allowed:
        raise RuntimeError(f"{name} failed with exit {result.returncode}; see evidence/{name}.txt")
    return {"command": ["python", *arguments], "exit_code": result.returncode}


def main():
    EVIDENCE.mkdir(exist_ok=True)
    record = {"run_utc": datetime.now(timezone.utc).isoformat(), "python": platform.python_version(),
              "packages": {p: version(p) for p in ("Flask", "Werkzeug", "Jinja2", "bandit", "pip-audit")}, "runs": {}}
    commands = {
        "baseline-sql": (["scripts/check_baseline.py", "sql", "--output", "evidence/baseline-sql.json"], (0,)),
        "baseline-access": (["scripts/check_baseline.py", "access", "--output", "evidence/baseline-access.json"], (0,)),
        "regression-tests": (["-m", "unittest", "discover", "-s", "tests", "-v"], (0,)),
        "bandit-baseline": (["-m", "bandit", "-r", "target/upstream", "-f", "json", "-o", "evidence/bandit-baseline.json"], (0, 1)),
        "bandit-remediated": (["-m", "bandit", "-r", "remediated", "-f", "json", "-o", "evidence/bandit-remediated.json"], (0,)),
    }
    for name, (args, allowed) in commands.items():
        print(f"Running {name}", flush=True)
        record["runs"][name] = run(name, args, allowed)
    for lab in ("sql_injection_lab", "broken_access_lab"):
        name = "dependencies-" + lab
        print(f"Running {name} (direct upstream pins only)", flush=True)
        record["runs"][name] = run(name, ["-m", "pip_audit", "-r", f"target/upstream/dockerized_labs/{lab}/requirements.txt", "--no-deps", "--disable-pip", "--progress-spinner", "off", "-f", "json", "-o", f"evidence/{name}.json"], (0, 1))
    print("Running dependencies-remediated (resolved runtime dependency tree)", flush=True)
    record["runs"]["dependencies-remediated"] = run("dependencies-remediated", ["-m", "pip_audit", "-r", "requirements.txt", "--progress-spinner", "off", "-f", "json", "-o", "evidence/dependencies-remediated.json"], (0,))
    # Verify that analyzer exit codes reflect findings, rather than service/tool failures.
    for name in record["runs"]:
        if name.startswith(("bandit-", "dependencies-")):
            data = json.loads((EVIDENCE / f"{name}.json").read_text(encoding="utf-8"))
            if name.startswith("bandit-") and data.get("errors"):
                raise RuntimeError(f"Bandit parse errors in {name}")
            if name.startswith("dependencies-") and ("dependencies" not in data or any(d.get("skip_reason") for d in data["dependencies"])):
                raise RuntimeError(f"Incomplete dependency audit in {name}")
    (EVIDENCE / "environment.json").write_text(json.dumps(record, indent=2), encoding="utf-8")
    print("Evidence collection complete", flush=True)


if __name__ == "__main__":
    main()
