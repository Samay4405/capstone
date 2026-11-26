"""Direct launcher for the Active Verification Phishing Defense project."""

import argparse
import os
import shutil
import subprocess
import sys
import threading
import webbrowser
from pathlib import Path


ROOT_DIR = Path(__file__).resolve().parent
SRC_DIR = ROOT_DIR / "src"


def setup_environment() -> None:
    """Configure Python path, working directory, and default .env file."""
    os.chdir(ROOT_DIR)

    for path_entry in (str(ROOT_DIR), str(SRC_DIR)):
        if path_entry not in sys.path:
            sys.path.insert(0, path_entry)

    os.environ["PYTHONPATH"] = f"{SRC_DIR}{os.pathsep}{ROOT_DIR}"

    env_file = ROOT_DIR / ".env"
    env_example = ROOT_DIR / ".env.example"
    if not env_file.exists() and env_example.exists():
        shutil.copyfile(env_example, env_file)
        print(f"[setup] Created {env_file.name} from {env_example.name}")


def run_step(label: str, cmd: list[str]) -> int:
    """Run a project subprocess step with configured environment."""
    print(f"\n=== {label} ===")
    result = subprocess.run(cmd, cwd=ROOT_DIR, env=os.environ.copy())
    if result.returncode != 0:
        print(f"[error] {label} failed with exit code {result.returncode}")
    return result.returncode


def start_server(host: str, port: int, reload: bool, open_browser: bool) -> None:
    """Start the FastAPI dashboard and REST API server via uvicorn."""
    import uvicorn

    browser_host = "localhost" if host in ("0.0.0.0", "::") else host
    url = f"http://{browser_host}:{port}/"

    print("\n=== Starting Active Verification Dashboard & API ===")
    print(f"Dashboard : {url}")
    print(f"API Docs  : {url}docs")
    print("Press Ctrl+C to stop.\n")

    if open_browser:
        timer = threading.Timer(1.5, lambda: webbrowser.open(url))
        timer.daemon = True
        timer.start()

    uvicorn.run(
        "active_verification.api.server:app",
        host=host,
        port=port,
        reload=reload,
    )


def main() -> int:
    setup_environment()

    parser = argparse.ArgumentParser(
        description="Run the Active Verification Phishing Defense project."
    )
    parser.add_argument(
        "--all",
        action="store_true",
        help="Run tests, sample verification, benchmark, and then start the web server.",
    )
    parser.add_argument(
        "--test",
        action="store_true",
        help="Run the pytest test suite.",
    )
    parser.add_argument(
        "--samples",
        action="store_true",
        help="Run batch verification on sample_emails/.",
    )
    parser.add_argument(
        "--eval",
        action="store_true",
        help="Run the reproducible benchmark harness (python -m eval --samples 120).",
    )
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Server bind host (default: 127.0.0.1).",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8000,
        help="Server port (default: 8000).",
    )
    parser.add_argument(
        "--reload",
        action="store_true",
        help="Enable auto-reload for development.",
    )
    parser.add_argument(
        "--no-browser",
        action="store_true",
        help="Do not automatically open the dashboard in a web browser.",
    )
    args = parser.parse_args()

    run_specific_only = (args.test or args.samples or args.eval) and not args.all

    if args.all or args.test:
        rc = run_step("Running Test Suite (pytest)", [sys.executable, "-m", "pytest", "tests/", "-v"])
        if rc != 0:
            return rc

    if args.all or args.samples:
        rc = run_step("Running Sample Email Verification", [sys.executable, "scripts/test_samples.py"])
        if rc != 0:
            return rc

    if args.all or args.eval:
        rc = run_step("Running Benchmark Harness", [sys.executable, "-m", "eval", "--samples", "120"])
        if rc != 0:
            return rc

    if not run_specific_only:
        start_server(
            host=args.host,
            port=args.port,
            reload=args.reload,
            open_browser=not args.no_browser,
        )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

