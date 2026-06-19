"""Entry point — run with: uvicorn main:app --host 0.0.0.0 --port 8888"""
from app import app  # noqa: F401 — re-export for uvicorn

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="0.0.0.0", port=8888, reload=False)
