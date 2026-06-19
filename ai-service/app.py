"""AI SOC Lab — FastAPI service (P2–P5 + P6 console UI).

Endpoints:
  GET  /                     → HTMX console UI
  GET  /api/alerts           → raw alert feed (UI polling)
  GET  /api/stats            → SIEM statistics
  POST /api/triage           → P2 AI triage loop
  GET  /api/hunt?q=…         → P3 threat hunt Q&A
  POST /api/detect           → P4 detection engineering
  POST /api/respond          → P5 incident response
"""
import os
from fastapi import FastAPI, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.templating import Jinja2Templates

app = FastAPI(title="AI SOC Lab", version="1.0")
templates = Jinja2Templates(directory=os.path.join(os.path.dirname(__file__), "ui", "templates"))

_CACHE: dict = {}   # last results for UI polling


# ---------- UI ----------

@app.get("/", response_class=HTMLResponse)
async def index(request: Request):
    return templates.TemplateResponse(request=request, name="index.html")


# ---------- SIEM data ----------

@app.get("/api/alerts")
async def alerts_feed(minutes: int = 30, min_level: int = 5):
    from tools import siem
    try:
        return siem.search_alerts(time_range_minutes=minutes, min_level=min_level, limit=50)
    except Exception as e:
        return JSONResponse({"error": str(e)}, status_code=500)


@app.get("/api/stats")
async def stats(minutes: int = 60):
    from tools import siem
    try:
        return siem.get_stats(time_range_minutes=minutes)
    except Exception as e:
        return JSONResponse({"error": str(e)}, status_code=500)


# ---------- P2 Triage ----------

@app.post("/api/triage")
@app.get("/api/triage")
async def triage(minutes: int = 60):
    from agent import triage as triage_mod
    try:
        result = triage_mod.run_triage(time_range_minutes=minutes)
        _CACHE["triage"] = result
        return result
    except Exception as e:
        return JSONResponse({"error": str(e)}, status_code=500)


# ---------- P3 Hunt ----------

@app.get("/api/hunt")
async def hunt(q: str, minutes: int = 120):
    from agent import hunt as hunt_mod
    if not q.strip():
        return JSONResponse({"error": "q parameter required"}, status_code=400)
    try:
        answer = hunt_mod.answer(question=q, time_range_minutes=minutes)
        result = {"question": q, "answer": answer}
        _CACHE["hunt"] = result
        return result
    except Exception as e:
        return JSONResponse({"error": str(e)}, status_code=500)


# ---------- P4 Detect ----------

@app.post("/api/detect")
async def detect(request: Request):
    body = await request.json()
    threat = body.get("threat", "").strip()
    if not threat:
        return JSONResponse({"error": "'threat' field required"}, status_code=400)
    from agent import detect as detect_mod
    try:
        result = detect_mod.engineer_detection(threat_description=threat)
        _CACHE["detect"] = result
        return result
    except Exception as e:
        return JSONResponse({"error": str(e)}, status_code=500)


# ---------- P5 Respond ----------

@app.post("/api/respond")
@app.get("/api/respond")
async def respond(minutes: int = 60):
    from agent import respond as respond_mod
    try:
        result = respond_mod.run_response(time_range_minutes=minutes)
        _CACHE["respond"] = result
        return result
    except Exception as e:
        return JSONResponse({"error": str(e)}, status_code=500)


# ---------- cache ----------

@app.get("/api/cache")
async def cache():
    return _CACHE
