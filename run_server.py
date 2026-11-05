import sys
import os
from pathlib import Path
import uvicorn

# Ensure the project directory is on sys.path
PROJECT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(PROJECT_DIR))

from backend.config import settings

def main():
    print("=" * 70)
    print("🚀 REDACTO AI - PRIVACY PROTECTION & WEBSITE DETECTION SUITE")
    print("=" * 70)
    print(f"📡 Running Server on http://{settings.HOST}:{settings.PORT}")
    print(f"🌐 Website Risk Detector:        http://{settings.HOST}:{settings.PORT}/detector.html")
    print(f"📄 Document Privacy Scanner:     http://{settings.HOST}:{settings.PORT}/privacy_scanner.html")
    print(f"🔐 Login / Guest Portal:         http://{settings.HOST}:{settings.PORT}/login.html")
    print(f"📖 Interactive Swagger API Docs: http://{settings.HOST}:{settings.PORT}/docs")
    print("=" * 70)

    uvicorn.run(
        "backend.main:app",
        host=settings.HOST,
        port=settings.PORT,
        reload=False
    )

if __name__ == "__main__":
    main()

