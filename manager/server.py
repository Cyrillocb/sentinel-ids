"""
manager/server.py
MANAGER de SENTINEL-IDS : reçoit les alertes des capteurs (NIDS/HIDS), les
corrèle, les persiste (SQLite) et les diffuse EN TEMPS RÉEL au dashboard via
WebSocket. Sert aussi le dashboard et l'API REST.

Sécurité :
  - écran de connexion (username / mot de passe) -> POST /api/login renvoie un
    jeton signé (HMAC-SHA256, avec expiration) ;
  - les endpoints de lecture (/api/alerts, /api/stats) et le WebSocket exigent
    ce jeton ;
  - l'ingestion des capteurs (/api/ingest) peut exiger une clé partagée
    (manager.sensor_key) ;
  - identifiants et clés sont dans config.yaml (mot de passe stocké haché).

Lancer :  python -m manager.server
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import os
import time
from contextlib import asynccontextmanager

from fastapi import (FastAPI, WebSocket, WebSocketDisconnect, Header,
                     HTTPException, Depends)
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse

from core.config_loader import load_config
from core.database import Database
from core.models import Alert
from manager.correlator import Correlator

config = load_config()
DB = Database(config["manager"]["db_path"])
CORR = Correlator()

# --------------------------------------------------------------------------- #
#  Authentification
# --------------------------------------------------------------------------- #
_AUTH = config["manager"].get("auth", {}) or {}
AUTH_ENABLED = _AUTH.get("enabled", True)
_SECRET = str(_AUTH.get("secret", "change-me")).encode()
_TTL = int(_AUTH.get("token_ttl_min", 120)) * 60
SENSOR_KEY = config["manager"].get("sensor_key")


def _verify_password(password: str, stored: str) -> bool:
    """Vérifie un mot de passe contre une empreinte 'pbkdf2_sha256$salt$hash'."""
    try:
        algo, salt_b64, hash_b64 = stored.split("$")
        salt = base64.b64decode(salt_b64)
        calc = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 100_000)
        return hmac.compare_digest(base64.b64encode(calc).decode(), hash_b64)
    except Exception:
        return False


def _make_token(username: str) -> str:
    """Jeton compact signé : base64(payload).base64(hmac)."""
    payload = {"u": username, "exp": int(time.time()) + _TTL}
    body = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip("=")
    sig = hmac.new(_SECRET, body.encode(), hashlib.sha256).digest()
    sig_b64 = base64.urlsafe_b64encode(sig).decode().rstrip("=")
    return f"{body}.{sig_b64}"


def _check_token(token: str):
    """Renvoie le nom d'utilisateur si le jeton est valide et non expiré."""
    try:
        body, sig = token.split(".")
        expected = hmac.new(_SECRET, body.encode(), hashlib.sha256).digest()
        expected_b64 = base64.urlsafe_b64encode(expected).decode().rstrip("=")
        if not hmac.compare_digest(sig, expected_b64):
            return None
        pad = "=" * (-len(body) % 4)
        payload = json.loads(base64.urlsafe_b64decode(body + pad))
        if payload["exp"] < time.time():
            return None
        return payload["u"]
    except Exception:
        return None


def require_auth(authorization: str = Header(None)) -> str:
    """Dépendance FastAPI : exige un en-tête 'Authorization: Bearer <jeton>'."""
    if not AUTH_ENABLED:
        return "anon"
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Authentification requise")
    user = _check_token(authorization[7:])
    if not user:
        raise HTTPException(status_code=401, detail="Jeton invalide ou expiré")
    return user


# --------------------------------------------------------------------------- #
#  Diffusion WebSocket
# --------------------------------------------------------------------------- #
class Hub:
    """Diffuseur WebSocket vers tous les dashboards connectés."""
    def __init__(self):
        self.clients: set = set()
        self.loop = None

    def add(self, ws: WebSocket):
        self.clients.add(ws)

    def unregister(self, ws: WebSocket):
        self.clients.discard(ws)

    async def _broadcast(self, message: dict):
        dead = []
        for ws in list(self.clients):
            try:
                await ws.send_text(json.dumps(message, ensure_ascii=False))
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.unregister(ws)

    def broadcast_threadsafe(self, message: dict):
        if self.loop:
            asyncio.run_coroutine_threadsafe(self._broadcast(message), self.loop)


HUB = Hub()


@asynccontextmanager
async def lifespan(app: FastAPI):
    HUB.loop = asyncio.get_running_loop()
    mode = "activee" if AUTH_ENABLED else "DESACTIVEE"
    print("[manager] pret sur", config["manager"]["port"], "| authentification", mode)
    yield


app = FastAPI(title="Hybrid IDS Manager", version="1.1", lifespan=lifespan)
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"],
                   allow_headers=["*"])


# --------------------------------------------------------------------------- #
#  Endpoints
# --------------------------------------------------------------------------- #
@app.post("/api/login")
async def login(payload: dict):
    """Verifie les identifiants et renvoie un jeton d'acces."""
    if not AUTH_ENABLED:
        return {"token": _make_token("anon"), "username": "anon"}
    username = str(payload.get("username", ""))
    password = str(payload.get("password", ""))
    if username == _AUTH.get("username") and \
            _verify_password(password, _AUTH.get("password_hash", "")):
        return {"token": _make_token(username), "username": username}
    raise HTTPException(status_code=401, detail="Identifiants invalides")


@app.post("/api/ingest")
async def ingest(payload: dict, x_sensor_key: str = Header(None)):
    """Point d'entree des capteurs : recoit une alerte JSON."""
    if SENSOR_KEY and x_sensor_key != SENSOR_KEY:
        raise HTTPException(status_code=401, detail="Cle capteur invalide")
    alert = Alert.from_dict(payload)
    for a in CORR.process(alert):
        DB.insert_alert(a)
        await HUB._broadcast({"type": "alert", "data": a.to_dict()})
    return {"status": "ok"}


@app.get("/api/alerts")
def get_alerts(limit: int = 200, user: str = Depends(require_auth)):
    return DB.recent_alerts(limit)


@app.get("/api/stats")
def get_stats(user: str = Depends(require_auth)):
    return DB.stats()


@app.get("/api/health")
def health():
    return {"status": "up", "clients": len(HUB.clients), "auth": AUTH_ENABLED}


@app.websocket("/ws")
async def ws_endpoint(ws: WebSocket):
    await ws.accept()
    # Authentification : le client doit envoyer {"type":"auth","token":"..."}
    if AUTH_ENABLED:
        try:
            first = await asyncio.wait_for(ws.receive_text(), timeout=10)
            msg = json.loads(first)
            if msg.get("type") != "auth" or not _check_token(msg.get("token", "")):
                await ws.send_text(json.dumps({"type": "error", "error": "unauthorized"}))
                await ws.close()
                return
        except Exception:
            await ws.close()
            return

    HUB.add(ws)
    await ws.send_text(json.dumps({"type": "snapshot",
                                   "alerts": DB.recent_alerts(100),
                                   "stats": DB.stats()}, ensure_ascii=False))
    try:
        while True:
            await ws.receive_text()
    except WebSocketDisconnect:
        HUB.unregister(ws)


# --------------------------------------------------------------------------- #
#  Dashboard : build React (dashboard/dist) sinon version autonome
# --------------------------------------------------------------------------- #
_DASH = os.path.join(os.path.dirname(__file__), "..", "dashboard")
_DIST = os.path.join(_DASH, "dist")
_STANDALONE = os.path.join(_DASH, "standalone.html")

if os.path.isdir(_DIST):
    app.mount("/", StaticFiles(directory=_DIST, html=True), name="dashboard")
elif os.path.isfile(_STANDALONE):
    @app.get("/")
    def _dashboard():
        return FileResponse(_STANDALONE)


if __name__ == "__main__":
    import uvicorn
    _tls = config["manager"].get("tls", {}) or {}
    _ssl_kwargs = {}
    if _tls.get("enabled"):
        _ssl_kwargs = {
            "ssl_certfile": _tls["certfile"],
            "ssl_keyfile": _tls["keyfile"],
        }
    uvicorn.run(app, host=config["manager"]["host"], port=config["manager"]["port"],
                **_ssl_kwargs)
