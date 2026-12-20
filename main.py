#!/usr/bin/env python3
import subprocess
import sys
import os
import signal
import time

def main():
    root_dir = os.path.dirname(os.path.abspath(__file__))
    backend_dir = os.path.join(root_dir, "backend")
    frontend_dir = os.path.join(root_dir, "frontend")

    print("\n🚀 Starting AI-Powered Website Security Dashboard...\n")

    # Determine which Python to use: prefer the backend venv, but only if it
    # actually has the backend dependencies installed (a venv created without
    # pip, or never `pip install`ed into, would crash the backend on startup).
    def has_backend_deps(python):
        try:
            return subprocess.run(
                [python, "-c", "import fastapi, uvicorn, slowapi"],
                cwd=backend_dir,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            ).returncode == 0
        except OSError:
            return False

    candidates = [
        os.path.join(backend_dir, "venv", "bin", "python"),
        os.path.join(backend_dir, ".venv", "bin", "python"),
        sys.executable,
    ]
    venv_python = next(
        (p for p in candidates if os.path.exists(p) and has_backend_deps(p)), None
    )
    if venv_python is None:
        print("❌ Backend dependencies are not installed for any Python found.")
        print("   Run:  cd backend && pip install -r requirements.txt")
        print("   (If backend/venv has no pip, delete it and recreate it after")
        print("    installing python3-venv:  sudo apt install python3-venv)")
        sys.exit(1)
    print(f"🐍 Using Python: {venv_python}")

    # Each server runs in its own process group so that shutdown can stop the
    # whole tree (npm -> vite -> node, uvicorn reloader -> worker), not just
    # the top process.
    # 1. Start FastAPI Backend
    print("⚙️  [1/2] Starting FastAPI backend (Port 8000)...")
    backend_process = subprocess.Popen(
        [venv_python, "main.py"],
        cwd=backend_dir,
        start_new_session=True,
    )

    # 2. Start Vite Frontend
    print("🎨 [2/2] Starting React frontend (Port 5173)...")
    frontend_process = subprocess.Popen(
        ["npm", "run", "dev"],
        cwd=frontend_dir,
        start_new_session=True,
    )
    processes = (("Backend", backend_process), ("Frontend", frontend_process))

    print("\n✅ All systems go!")
    print("👉 Open your browser to: http://localhost:5173")
    print("🛑 Press Ctrl+C to shut down both servers safely.\n")

    # Signal handlers only raise KeyboardInterrupt. The shutdown itself runs
    # in normal code: calling Popen.wait() inside a signal handler can
    # deadlock on subprocess's internal lock, which made Ctrl+C hang.
    def on_signal(signum, frame):
        raise KeyboardInterrupt

    signal.signal(signal.SIGINT, on_signal)
    signal.signal(signal.SIGTERM, on_signal)

    exit_code = 0
    try:
        # Keep the main process alive while the servers run. If either one
        # dies, stop the other instead of leaving a half-working dashboard.
        while True:
            for name, proc in processes:
                code = proc.poll()
                if code is not None:
                    print(f"\n❌ {name} exited unexpectedly (code {code}).")
                    exit_code = 1
                    raise KeyboardInterrupt
            time.sleep(0.5)
    except KeyboardInterrupt:
        pass

    # Ignore further Ctrl+C presses while shutting down.
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    print("\n\n🛑 Shutting down servers gracefully...")
    stop_all([proc for _, proc in processes])
    print("Goodbye! 👋")
    sys.exit(exit_code)


def stop_all(procs, timeout=5):
    """Stop each process group: SIGTERM first, SIGKILL if still running."""
    def signal_group(proc, sig):
        try:
            os.killpg(proc.pid, sig)
        except (ProcessLookupError, PermissionError):
            pass

    for proc in procs:
        signal_group(proc, signal.SIGTERM)
    deadline = time.monotonic() + timeout
    for proc in procs:
        try:
            proc.wait(timeout=max(0, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            pass
    # Kill anything left in the groups (e.g. vite's node process after npm
    # exits, or a uvicorn worker after its reloader exits).
    for proc in procs:
        signal_group(proc, signal.SIGKILL)
        proc.wait()


if __name__ == "__main__":
    main()
