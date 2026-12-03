"""Run the ASHielder API and workstation together on loopback."""

import asyncio
import os
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile

import httpx
import uvicorn


BACKEND = Path(__file__).resolve().parent
FRONTEND = BACKEND.parent / "Ashielder-Forensic-Workstation"
HOST = "127.0.0.1"
API_PORT = 8000
WEB_PORT = 3000
API_URL = f"http://{HOST}:{API_PORT}"
WEB_URL = f"http://{HOST}:{WEB_PORT}"


def configure_local_app():
    from app.core.config import settings

    data = BACKEND / "data"
    database = data / "ashielder.sqlite3"
    if not database.exists() and "DATABASE_URL" not in os.environ:
        # Reuse the former launcher's matching database and credentials.
        for name in ("ashielder-gmail-pilot", "ashielder-accounts", "ashielder-mvp"):
            legacy_database = Path(tempfile.gettempdir()) / f"{name}.sqlite3"
            legacy_accounts = Path("data") / f"{name}-accounts.json"
            if legacy_database.is_file() or legacy_accounts.is_file():
                database = legacy_database
                if "AUTH_ACCOUNTS_FILE" not in settings.model_fields_set:
                    settings.AUTH_ACCOUNTS_FILE = str(legacy_accounts)
                break
    data.mkdir(mode=0o700, exist_ok=True)
    if "DATABASE_URL" not in os.environ:
        settings.DATABASE_URL = f"sqlite:///{database.as_posix()}"

    settings.DEMO_MODE = False
    settings.GMAIL_ENABLED = bool(settings.GMAIL_CLIENT_ID)
    settings.REASONING_ENABLED = bool(settings.GROQ_API_KEY)
    if "GROQ_REASONING_MODEL" not in settings.model_fields_set:
        settings.GROQ_REASONING_MODEL = "openai/gpt-oss-120b"
    settings.REASONING_AUTO_TRIGGER_ENABLED = False
    settings.GEOLOCATION_EXTERNAL_ENABLED = False
    settings.CORS_ALLOWED_ORIGINS = f"{WEB_URL},http://localhost:{WEB_PORT}"
    return settings


async def run(node: str, vite: Path) -> int:
    settings = configure_local_app()
    from app.main import app

    server = uvicorn.Server(uvicorn.Config(app, host=HOST, port=API_PORT, timeout_graceful_shutdown=5))
    backend = asyncio.create_task(server.serve())
    frontend = None
    try:
        while not server.started and not backend.done():
            await asyncio.sleep(0.1)
        if backend.done():
            raise RuntimeError("The API stopped during startup. Check the server log above.")

        async with httpx.AsyncClient(trust_env=False, timeout=3) as http:
            (await http.get(API_URL + "/health")).raise_for_status()
            readiness = (await http.get(API_URL + "/readyz")).raise_for_status().json()

            gmail_ready = app.state.gmail is not None
            frontend = subprocess.Popen(
                [node, str(vite), "--host", HOST, "--port", str(WEB_PORT), "--strictPort", "--clearScreen", "false"],
                cwd=FRONTEND,
                env=os.environ | {
                    "VITE_API_BASE_URL": API_URL,
                    "VITE_DEMO_MODE": "false",
                    "VITE_GMAIL_PILOT": str(gmail_ready).lower(),
                },
            )
            for _ in range(50):
                if frontend.poll() is not None or backend.done():
                    raise RuntimeError("A service stopped during startup. Check the log above.")
                try:
                    if (await http.get(WEB_URL + "/")).is_success:
                        break
                except httpx.TransportError:
                    pass
                await asyncio.sleep(0.2)
            else:
                raise RuntimeError("The workstation did not start. Check the Vite log above.")

        print(f"\nASHielder is ready at {WEB_URL}/", flush=True)
        print(f"Direct sign-in: {WEB_URL}/login", flush=True)
        models = readiness["models"]
        print(
            f"ML coverage: message classifier {'ready' if models['M2IntentClassifier'] else 'unavailable'}, "
            f"URL classifier {'ready' if models['M4LightUrlNetInference'] else 'unavailable'}",
            flush=True,
        )
        print(f"Gmail: {'ready to connect' if gmail_ready else 'needs configuration'}", flush=True)
        print(f"Groq: {'configured' if settings.REASONING_ENABLED else 'needs configuration'}", flush=True)
        print("Press Ctrl+C to stop both services.", flush=True)
        while not backend.done() and frontend.poll() is None:
            await asyncio.sleep(0.2)
        if not server.should_exit:
            raise RuntimeError("A service stopped. Check the log above.")
        return 0
    finally:
        server.should_exit = True
        if frontend is not None and frontend.poll() is None:
            frontend.terminate()
            try:
                frontend.wait(timeout=3)
            except subprocess.TimeoutExpired:
                frontend.kill()
                frontend.wait()
        await backend


def main() -> int:
    os.chdir(BACKEND)
    node = shutil.which("node")
    vite = FRONTEND / "node_modules" / "vite" / "bin" / "vite.js"
    try:
        if not node or not vite.is_file():
            raise RuntimeError("Node.js or the workstation dependencies are missing. Run npm install in Ashielder-Forensic-Workstation.")
        for port in (API_PORT, WEB_PORT):
            with socket.socket() as probe:
                try:
                    probe.bind((HOST, port))
                except OSError:
                    raise RuntimeError(f"Port {port} is unavailable. If an older ASHielder session is open, stop it and try again.") from None
        return asyncio.run(run(node, vite))
    except KeyboardInterrupt:
        return 0
    except (RuntimeError, httpx.HTTPError) as error:
        print(f"ASHielder: {error}", flush=True)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
