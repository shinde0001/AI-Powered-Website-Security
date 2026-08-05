#!/usr/bin/env python3
import subprocess
import sys
import os
import signal

def main():
    root_dir = os.path.dirname(os.path.abspath(__file__))
    backend_dir = os.path.join(root_dir, "backend")
    frontend_dir = os.path.join(root_dir, "frontend")

    print("\n🚀 Starting AI-Powered Website Security Dashboard...\n")

    # Determine which Python to use (prefer backend venv if it exists)
    venv_python = os.path.join(backend_dir, "venv", "bin", "python")
    if not os.path.exists(venv_python):
        venv_python = sys.executable

    # 1. Start FastAPI Backend
    print("⚙️  [1/2] Starting FastAPI backend (Port 8000)...")
    backend_process = subprocess.Popen(
        [venv_python, "main.py"],
        cwd=backend_dir,
    )

    # 2. Start Vite Frontend
    print("🎨 [2/2] Starting React frontend (Port 5173)...")
    frontend_process = subprocess.Popen(
        ["npm", "run", "dev"],
        cwd=frontend_dir,
    )

    print("\n✅ All systems go!")
    print("👉 Open your browser to: http://localhost:5173")
    print("🛑 Press Ctrl+C to shut down both servers safely.\n")

    # Handle graceful shutdown when the user presses Ctrl+C
    def cleanup(signum, frame):
        print("\n\n🛑 Shutting down servers gracefully...")
        backend_process.terminate()
        frontend_process.terminate()
        backend_process.wait()
        frontend_process.wait()
        print("Goodbye! 👋")
        sys.exit(0)

    signal.signal(signal.SIGINT, cleanup)
    signal.signal(signal.SIGTERM, cleanup)

    try:
        # Keep the main process alive while the sub-processes run
        backend_process.wait()
        frontend_process.wait()
    except KeyboardInterrupt:
        cleanup(None, None)

if __name__ == "__main__":
    main()
