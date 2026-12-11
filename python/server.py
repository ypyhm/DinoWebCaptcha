from base64 import b64decode, b64encode
from contextlib import closing
from hashlib import sha256
from http import HTTPStatus
from ipaddress import ip_address
import json
import os
from pathlib import Path
import re
from secrets import compare_digest, token_bytes, token_hex
import sqlite3
import struct
import math
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import urlopen
from time import time
from wsgiref.simple_server import make_server

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from hmac import digest as hmac_digest

from boards import matches

ROOT = Path(__file__).resolve().parents[1]
CONFIG = json.loads((ROOT / "shared/protocol.json").read_text("utf-8"))
TOKEN_PATTERN = re.compile(r"[a-f0-9]{64}")
SECRET = os.environ.get("DINO_SECRET", "")
if len(SECRET.encode()) < 32:
    raise RuntimeError("DINO_SECRET must contain at least 32 bytes")
DB = Path(os.environ.get("DINO_DB", "var/python.sqlite")).resolve()
DB.parent.mkdir(parents=True, exist_ok=True, mode=0o700)


def connection():
    db = sqlite3.connect(DB, isolation_level=None, timeout=5)
    db.row_factory = sqlite3.Row
    return db


with closing(connection()) as setup:
    setup.execute("PRAGMA journal_mode=WAL")
    setup.executescript((ROOT / "shared/schema.sql").read_text("utf-8"))


class ApiError(Exception):
    def __init__(self, status, message, headers=()):
        super().__init__(message)
        self.status = status
        self.headers = headers


def digest(text):
    return sha256(text.encode()).hexdigest()


def identifier(value):
    if not isinstance(value, str) or not TOKEN_PATTERN.fullmatch(value):
        raise ApiError(400, "invalid_id")
    return value


def aad(stage, direction, challenge_id, nonce=""):
    return f"dino-v9|{stage}|{direction}|{challenge_id}|{nonce}".encode()


def message_layer(key, challenge_id, index, context, iv, data, decrypt):
    first = int(challenge_id[:2], 16) & 7
    other = int(challenge_id[2:4], 16) % 7
    profile = first if index == 0 else other + (other >= first)
    config = int(challenge_id[4 + 2 * index:6 + 2 * index], 16) % 6
    associated = context + f"|{index}|{profile}|{config}".encode()
    digest_name = ("sha256", "sha384", "sha512")[config % 3]
    key = hmac_digest(key, f"suite|{profile}|".encode() + associated, digest_name)
    if config >= 3:
        key = hmac_digest(key, b"expand|" + associated, digest_name)
    material = hmac_digest(key, associated, "sha512" if profile & 2 else "sha256")
    cipher = AESGCM(material[:32 if profile & 1 else 16])
    if decrypt:
        if profile & 4:
            half = (len(data) + 1) // 2
            clear_order = bytearray(len(data))
            clear_order[::2], clear_order[1::2] = data[:half], data[half:]
            data = bytes(clear_order)
        return cipher.decrypt(iv, data, associated)
    sealed = cipher.encrypt(iv, data, associated)
    return sealed[::2] + sealed[1::2] if profile & 4 else sealed


def open_envelope(stage, challenge_id, key, envelope):
    try:
        iv, data = (b64decode(envelope[field], validate=True) for field in ("iv", "data"))
        if len(iv) != 12 or not 16 < len(data) <= 3072:
            raise ValueError
        context = aad(stage, "request", challenge_id)
        if challenge_id:
            packed = message_layer(key, challenge_id, 1, context, iv, data, True)
            raw = message_layer(key, challenge_id, 0, context, packed[:12], packed[12:], True)
        else:
            raw = AESGCM(key).decrypt(iv, data, context)
        values = json.loads(raw)
        if not isinstance(values, dict):
            raise ValueError
        return values
    except (InvalidTag, TypeError, KeyError, ValueError):
        raise ApiError(400, "invalid_envelope") from None


def protect(db, stage, data, now, auth):
    if stage == "init":
        challenge_id = data.get("generation")
        if not isinstance(challenge_id, str) or not re.fullmatch(r"[0-9a-f]{16}", challenge_id):
            raise ApiError(409, "generation_expired")
        row = db.execute("SELECT private_key FROM js_transport_keys_v8 WHERE generation=?", (challenge_id,)).fetchone()
        if not row:
            raise ApiError(409, "generation_expired")
        try:
            encoded = data["client"]
            if not isinstance(encoded, str) or len(encoded) > 256:
                raise ValueError
            public = serialization.load_der_public_key(b64decode(encoded, validate=True))
            if not isinstance(public, ec.EllipticCurvePublicKey) or not isinstance(public.curve, ec.SECP256R1):
                raise ValueError
            private = serialization.load_pem_private_key(row["private_key"].encode(), password=None)
            key = private.exchange(ec.ECDH(), public)
        except (KeyError, TypeError, ValueError):
            raise ApiError(400, "invalid_envelope") from None
    elif stage == "token":
        challenge_id = ""
        auth_hash = digest(auth)
        if not re.fullmatch(r"Bearer dino_app_[a-f0-9]{64}", auth) or not db.execute(
                "SELECT 1 FROM captcha_app_credentials WHERE auth_hash=?", (auth_hash,)).fetchone():
            raise ApiError(401, "unauthorized")
        key = sha256(("dino-token-v1|" + auth[7:]).encode()).digest()
    else:
        challenge_id = identifier(data.get("id"))
        row = db.execute("SELECT key FROM challenges WHERE id=? AND expires>? AND substr(id,1,16) IN (SELECT generation FROM widget_protocol_v9)", (challenge_id, now)).fetchone()
        if not row:
            raise ApiError(409, "challenge_unavailable")
        key = row["key"]
    clear = open_envelope(stage, challenge_id, key, data)
    if stage == "init":
        clear["generation"] = challenge_id
    elif stage == "token":
        clear["authenticatedApp"] = auth_hash

    def wrap(result):
        nonce = token_bytes(12)
        context = aad(stage, "response", challenge_id, data["iv"])
        if challenge_id:
            inner = token_bytes(12)
            packed = inner + message_layer(key, challenge_id, 0, context, inner, encode(result), False)
            cipher = message_layer(key, challenge_id, 1, context, nonce, packed, False)
        else:
            cipher = AESGCM(key).encrypt(nonce, encode(result), context)
        return {"v": CONFIG["version"], "iv": b64encode(nonce).decode(), "data": b64encode(cipher).decode()}

    return challenge_id, clear, wrap, key


def initialize(db, data, now, risk, transport_key):
    scope_input = {field: data[field] for field in ("site_key", "purpose", "mode", "origin", "allowed_modes", "flow", "flow_exp", "flow_proof") if field in data}
    status, scope = pow_request("site", context=json.dumps(scope_input),
                                source=digest(SECRET + "|reputation|source|" + risk[0]))
    if status != 200:
        raise ApiError(status, scope.get("error", "unavailable"))
    mode = scope["mode"]
    generation = data.get("generation")
    if not isinstance(generation, str) or not re.fullmatch(r"[a-f0-9]{16}", generation):
        raise ApiError(409, "generation_expired")
    row = db.execute("SELECT retired FROM js_generations WHERE id=? AND id IN (SELECT generation FROM widget_protocol_v9) AND coalesce(retired,created+(SELECT lifetime FROM runtime_policy))>?", (generation, now)).fetchone()
    if row is None:
        raise ApiError(409, "generation_expired")
    if row["retired"] is not None:
        address, maximum, weight = risk
        consume_limit(db, "ip|" + address, now, maximum, weight)
    challenge_id, key = generation + token_hex(24), token_bytes(32)
    db.execute("INSERT INTO challenges(id,mode,key,expires) VALUES(?,?,?,?)",
               (challenge_id, mode, key, now + 180))
    try:
        limit = db.execute("SELECT fp_limit FROM runtime_policy").fetchone()[0]
        db.execute("INSERT INTO challenge_scope_v9 VALUES(?,?,?,?,?,?,?)",
                   (challenge_id, scope["site_key"], scope["purpose"], scope["origin"], scope["audience"], scope["flow"], now+180))
        gate = issue_gate(db, data, transport_key, generation, challenge_id, risk[0], now, limit, scope["pressure"])
        return {"id": challenge_id, "key": b64encode(key).decode("ascii"), "mode": mode, **gate}
    except Exception:
        db.execute("DELETE FROM challenges WHERE id=?", (challenge_id,))
        db.execute("DELETE FROM challenge_scope_v9 WHERE id=?", (challenge_id,))
        raise


def record_reputation(db, gate, amount, now):
    db.execute("INSERT INTO reputation(subject,score,expires) VALUES(?1,max(0,?3),?4+1200),(?2,max(0,?3),?4+1200) ON CONFLICT(subject) DO UPDATE SET score=max(0,min(16,CASE WHEN reputation.expires>?4 THEN reputation.score+?3 ELSE ?3 END)),expires=CASE WHEN ?3>0 THEN excluded.expires ELSE reputation.expires END",
               (gate["source"], gate["device"], amount, now))


def require_gate(db, data, challenge_id, now):
    gate = db.execute("SELECT mark,salt,difficulty,source,device FROM hashwx_gates WHERE id=? AND expires>?", (challenge_id, now)).fetchone()
    if not gate:
        raise ApiError(409, "challenge_unavailable")
    mark = data.get("mark")
    if not isinstance(mark, str) or not re.fullmatch(r"[0-9a-f]{32}", mark) or not compare_digest(mark, gate["mark"]):
        record_reputation(db, gate, 2, now)
        raise ApiError(400, "invalid_session_proof")
    return gate


def puzzle(db, data, now, challenge_id, risk):
    row = db.execute("SELECT mode,key FROM challenges WHERE id=? AND expires>? AND answer IS NULL", (challenge_id, now)).fetchone()
    if not row or row["mode"] not in CONFIG["modes"]:
        raise ApiError(409, "challenge_unavailable")
    gate = require_gate(db, data, challenge_id, now)
    nonce = data.get("nonce")
    valid = isinstance(nonce, str) and re.fullmatch(r"0|[1-9][0-9]{0,9}", nonce) and int(nonce) <= 0xffffffff
    if valid:
        status, body = pow_request("verify", salt=gate["salt"], nonce=nonce, work=10000 << (gate["difficulty"] - 10))
        if status != 200 or type(body.get("valid")) is not bool:
            raise ApiError(503, "unavailable")
        valid = body["valid"]
    if not valid:
        record_reputation(db, gate, 3, now)
        raise ApiError(400, "invalid_proof")
    status, prepared = pow_request("board", mode=row["mode"], challenge=challenge_id, scale="2" if data.get("pixel_ratio") == 2 else "1")
    if status != 200:
        raise ApiError(503,"unavailable")
    board, answer = prepared["board"], prepared["answer"]
    changed = db.execute("UPDATE challenges SET answer=? WHERE id=? AND expires>? AND answer IS NULL",
                         (json.dumps(answer), challenge_id, now))
    if not changed.rowcount:
        raise ApiError(409, "challenge_unavailable")
    return {"mode": row["mode"], **board}


def issue_gate(db, data, key, generation, challenge_id, address, now, limit, pressure):
    names = [*CONFIG["environment_probes"], *CONFIG["fingerprint_fields"]]
    items = data.get("items")
    if not isinstance(items, dict) or set(items) != set(names):
        raise ApiError(400, "invalid_client_data")
    env = {}
    try:
        for name in names:
            value = items[name]
            if not isinstance(value, str) or len(value) > 512:
                raise ValueError()
            packet = b64decode(value, validate=True)
            context = f"dino-v9|environment|{generation}|{name}".encode()
            env[name] = json.loads(message_layer(key, generation, 0, context, packet[:12], packet[12:], True))
    except (TypeError, ValueError, InvalidTag):
        raise ApiError(400, "invalid_client_data") from None
    parts = [env[name] for name in CONFIG["fingerprint_fields"]]

    def scalar(value):
        return value is None or type(value) in (str, bool) or (type(value) in (int, float) and abs(value) <= 1.7976931348623157e308 and math.isfinite(value))

    if (any(type(env.get(name)) is not bool for name in CONFIG["environment_probes"])
            or not all(scalar(value) or (isinstance(value, list) and len(value) <= 8 and all(map(scalar, value))) for value in parts)):
        raise ApiError(400, "invalid_client_data")
    if env["webdriver"] or not env["canvas"]:
        raise ApiError(403, "browser_environment_rejected")
    fingerprint = digest(fingerprint_wire(parts))
    if not env["wasm"] and not db.execute("SELECT sha256_compat FROM pow_compatibility WHERE id=1").fetchone()[0]:
        raise ApiError(403, "browser_update_required")
    weight = 1 + (not env["storage"] and not env["worker"])
    source = digest(SECRET + "|reputation|source|" + address)
    device = digest(SECRET + "|reputation|device|" + fingerprint)
    if db.execute("SELECT mark,salt,difficulty,source,device FROM hashwx_gates WHERE id=? AND expires>?", (challenge_id, now)).fetchone():
        raise ApiError(409, "challenge_unavailable")
    consume_limit(db, "fp|" + fingerprint, now, limit, weight)
    total, = db.execute("SELECT coalesce(sum(score),0) AS total FROM reputation WHERE subject IN (?,?) AND expires>?", (source, device, now)).fetchone()
    difficulty = min(14, max(10 if env["wasm"] else 12, 10 + total // 4 + pressure))
    mark, salt = token_hex(16), ("" if env["wasm"] else "s") + token_hex(32)
    changed = db.execute("INSERT INTO hashwx_gates SELECT ?,?,?,?,?,?,expires FROM challenges WHERE id=? AND expires>? AND answer IS NULL ON CONFLICT(id) DO NOTHING",
                         (challenge_id, mark, salt, difficulty, source, device, challenge_id, now))
    if not changed.rowcount:
        raise ApiError(409, "challenge_unavailable")
    return {"mark": mark, "salt": salt, "work": 10000 << (difficulty - 10)}


BEHAVIOR_RISK = (ROOT / "shared/behavior-risk.sql").read_text("utf-8")
BEHAVIOR_BURST = (ROOT / "shared/behavior-burst.sql").read_text("utf-8")
BEHAVIOR_RECORD = (ROOT / "shared/behavior-record.sql").read_text("utf-8")


BEHAVIOR_CLAIM = (ROOT / "shared/behavior-claim.sql").read_text("utf-8")
BEHAVIOR_LEARN = (ROOT / "shared/behavior-learn.sql").read_text("utf-8")
BEHAVIOR_MOTION_LEARN = (ROOT / "shared/behavior-motion-learn.sql").read_text("utf-8")


def weigh_behavior(db, signals, challenge_id, mode, now, address, gate):
    source = digest(SECRET + "|reputation|source|" + address)
    result = db.execute(BEHAVIOR_RISK, (challenge_id, json.dumps(signals), source, now, mode)).fetchone()
    if result["fast"]:
        db.execute(BEHAVIOR_BURST, (gate["device"], (now // 20 + 1) * 20))
    if result["assessed"]:
        db.execute(BEHAVIOR_RECORD, (now // 86400, int(result["score"] > 0), result["retry"]))
    if result["penalty"]:
        record_reputation(db, gate, result["penalty"], now)
    if result["train"] and db.execute(BEHAVIOR_CLAIM, (challenge_id, mode, signals["input"], now)).rowcount:
        db.execute(BEHAVIOR_LEARN, (challenge_id, mode, signals["input"], signals["elapsed"], signals["first_ms"], now))
        if result["motion_sample"] != "{}":
            db.execute(BEHAVIOR_MOTION_LEARN, (challenge_id, mode, result["motion_sample"], now))
    return bool(result["retry"])


def verify(db, data, now, challenge_id, risk):
    gate = require_gate(db, data, challenge_id, now)
    row = db.execute("DELETE FROM challenges WHERE id=? AND expires>? AND answer IS NOT NULL RETURNING mode,answer",
                     (challenge_id, now)).fetchone()
    if not row:
        raise ApiError(409, "challenge_unavailable")
    if row["mode"] not in CONFIG["modes"] or not matches(row["mode"], json.loads(row["answer"]), data.get("answer")):
        record_reputation(db, gate, 1, now)
        raise ApiError(400, "incorrect_answer")
    token = token_hex(32)
    db.execute("BEGIN IMMEDIATE")
    with db:
        retry = weigh_behavior(db, data.get("behavior"), challenge_id, row["mode"], now, risk[0], gate)
        if not retry:
            if not db.execute("INSERT INTO scoped_tokens_v9 SELECT ?,site_key,purpose,origin,audience,?,flow,? FROM challenge_scope_v9 WHERE id=? AND expires>? AND EXISTS (SELECT 1 FROM challenge_timing WHERE challenge_timing.id=challenge_scope_v9.id AND CAST((julianday()-2440587.5)*86400000 AS INTEGER)-shown_ms>=180)",
                              (digest(token), row["mode"], now+120, challenge_id, now)).rowcount:
                raise ApiError(409, "challenge_unavailable")
            db.execute("UPDATE js_generations SET successes=successes+1 WHERE id=?", (challenge_id[:16],))
    if retry:
        raise ApiError(403, "behavior_retry")
    return {"token": token}


def redeem(db, data, now, _challenge_id):
    token = data.get("token")
    if not isinstance(token, str) or not TOKEN_PATTERN.fullmatch(token):
        raise ApiError(400, "invalid_token")
    names = ("mode", "origin", "audience", "purpose", "site_key", "flow")
    if any(name in data and (not isinstance(data[name], str) or not data[name]) for name in names):
        raise ApiError(400, "invalid_claims")
    scope = db.execute("DELETE FROM scoped_tokens_v9 WHERE hash=? AND expires>? AND mode=coalesce(nullif(?,''),mode) AND origin=coalesce(nullif(?,''),origin) AND audience=coalesce(nullif(?,''),audience) AND purpose=coalesce(nullif(?,''),purpose) AND site_key=coalesce(nullif(?,''),site_key) AND flow=? AND (SELECT auth_hash FROM captcha_app_credentials WHERE site_key=scoped_tokens_v9.site_key)=? RETURNING mode,origin,audience,purpose,site_key,flow", (digest(token), now, *(data.get(name, "") for name in names), data["authenticatedApp"])).fetchone()
    if scope is None:
        raise ApiError(400,"invalid_token")
    return {"valid": True, **dict(scope)}


ENDPOINTS = {"/api/init": initialize, "/api/puzzle": puzzle, "/api/verify": verify, "/api/token": redeem}


def consume_limit(db, value, now, maximum, weight=1):
    if not weight:
        return
    minute = now // 60
    expiry = (minute + 1) * 60
    bucket = digest(f"{SECRET}|{value}|{minute}")
    hits = db.execute("INSERT INTO limits VALUES(?,?,?) ON CONFLICT(bucket) DO UPDATE SET hits=hits+excluded.hits RETURNING hits",
                      (bucket, expiry, weight)).fetchone()["hits"]
    if hits > maximum:
        raise ApiError(429, "rate_limited", (("Retry-After", str(expiry - now)),))

def client_risk(db, environ, now, lookup):
    address = canonical_ip(environ.get("REMOTE_ADDR", ""))
    trusted = bool(address) and address == canonical_ip(os.environ.get("DINO_TRUSTED_PROXY", ""))
    country = environ.get("HTTP_X_DINO_COUNTRY", "") if trusted else ""
    if country == "XX" or not re.fullmatch("[A-Z]{2}", country):
        country = ""
    if trusted:
        address = canonical_ip(environ.get("HTTP_X_REAL_IP", "")) or address
    cfg = db.execute("SELECT * FROM runtime_policy").fetchone()
    if not country and cfg["ipnet"]:
        key = digest(SECRET + "|geo|" + address)
        row = db.execute("SELECT country FROM ip_regions WHERE hash=? AND expires>?", (key, now)).fetchone()
        if row is not None:
            country = row["country"]
        elif lookup:
            db.execute("INSERT INTO ip_regions(hash,pending_ip,expires) SELECT ?,?,? WHERE "
                       "(SELECT count(*) FROM ip_regions WHERE pending_ip IS NOT NULL AND expires>?)<100 "
                       "ON CONFLICT(hash) DO UPDATE SET pending_ip=excluded.pending_ip,country=NULL,"
                       "expires=excluded.expires WHERE ip_regions.expires<=?", (key, address, now + 300, now, now))
    return address, cfg["outside_limit"] if country and country != "CN" else cfg["ip_limit"], cfg["retired_weight"]


def canonical_ip(value):
    try:
        address = ip_address(value)
        if '%' in value:
            return ""
        if address.version == 6 and address.ipv4_mapped:
            return str(address.ipv4_mapped)
        return address.exploded
    except ValueError:
        return ""


def fingerprint_wire(value):
    if value is None:
        return "n"
    if isinstance(value, list):
        return "[" + ",".join(map(fingerprint_wire, value)) + "]"
    if isinstance(value, str):
        return "s" + b64encode(value.encode()).decode()
    if isinstance(value, bool):
        return "t" if value else "f"
    return "d" + struct.pack(">d", value or 0.0).hex()


def resource_address(environ):
    address = canonical_ip(environ.get("REMOTE_ADDR", ""))
    if bool(address) and address == canonical_ip(os.environ.get("DINO_TRUSTED_PROXY", "")):
        return canonical_ip(environ.get("HTTP_X_REAL_IP", "")) or address
    return address


def pow_request(path, raw=False, **values):
    port = int(os.environ.get("DINO_POW_PORT", "8787"))
    try:
        try:
            response = urlopen(f"http://127.0.0.1:{port}/{path}?{urlencode(values)}", timeout=50 if path == "loader" else 5)
        except HTTPError as error:
            response = error
        with response:
            body = response.read(400000)
            return response.status, body if raw else json.loads(body)
    except (OSError, ValueError):
        raise ApiError(503, "unavailable") from None


def process(environ):
    path = environ["PATH_INFO"]
    method = environ["REQUEST_METHOD"]
    types = {"/": "text/html", "/demo.html": "text/html", "/demo.css": "text/css",
             "/demo.js": "application/javascript", "/LICENSE": "text/plain"}
    if path in types and method == "GET":
        status, body = pow_request("public-demo", raw=True, page=path)
        return body, status, (types[path] if status == 200 else "text/plain") + "; charset=utf-8", ()
    if path == "/hashwx.wasm" and method == "GET":
        try:
            return (ROOT / "vendor/hashwx/hashwx.wasm").read_bytes(), 200, "application/wasm", ()
        except OSError:
            raise ApiError(503, "unavailable") from None
    part = re.fullmatch(r"/widget-chunks/([a-f0-9]{16})/bundle", path)
    if part and method == "GET":
        status, body = pow_request("bundle", generation=part[1], salt=environ.get("HTTP_X_DINO_SALT", ""),
                                   nonce=environ.get("HTTP_X_DINO_NONCE", ""), algorithm=environ.get("HTTP_X_DINO_POW", ""),
                                   ip=resource_address(environ), format=environ.get("HTTP_X_DINO_FORMAT", ""))
        return encode(body), status, "application/json; charset=utf-8", ()
    if path == "/load.js" and method == "GET":
        status, body = pow_request("loader", raw=True, ip=resource_address(environ))
        return body, status, "application/javascript; charset=utf-8" if status == 200 else "application/json", ()
    if path not in ENDPOINTS:
        raise ApiError(404, "not_found")
    if method != "POST":
        raise ApiError(405, "method_not_allowed", (("Allow", "POST"),))
    try:
        length = int(environ.get("CONTENT_LENGTH") or 0)
        if length < 0:
            raise ValueError
        if length > 16384:
            raise ApiError(413, "body_too_large")
        data = json.loads(environ["wsgi.input"].read(length))
    except (ValueError, UnicodeError):
        raise ApiError(400, "invalid_json") from None
    if not isinstance(data, dict) or type(data.get("v")) is not int or data["v"] != CONFIG["version"]:
        raise ApiError(400, "invalid_request")
    now = int(time())
    with closing(connection()) as db:
        if path != "/api/token":
            risk = client_risk(db, environ, now, path == "/api/init")
            consume_limit(db, "ip|" + risk[0], now, risk[1])
            stage_limit = (risk[1] + 1) // 2 if path == "/api/init" else 24
            consume_limit(db, path[5:] + "|" + risk[0], now, min(risk[1], stage_limit))
        for table in ("challenges","tokens","limits","hashwx_gates","reputation","challenge_scope_v9","scoped_tokens_v9","challenge_timing","behavior_bursts","behavior_training_claims"):
            db.execute("DELETE FROM " + table + " WHERE expires<=?", (now,))
        db.execute("DELETE FROM behavior_motion_models WHERE expires<=coalesce((SELECT frozen_at FROM behavior_model_settings WHERE id=1),?)", (now,))
        challenge_id, clear, wrap, transport_key = protect(db, path[5:], data, now, environ.get("HTTP_AUTHORIZATION", ""))
        try:
            if path != "/api/token":
                db.execute("DELETE FROM request_load WHERE second<=?", (now-6,))
                db.execute("INSERT INTO request_load VALUES(?,1) ON CONFLICT(second) DO UPDATE SET requests=requests+1", (now,))
            if path in ("/api/puzzle", "/api/verify"):
                mark = clear.get("mark")
                gate = db.execute("SELECT source FROM hashwx_gates WHERE id=? AND mark=? AND expires>?",
                                  (challenge_id, mark if isinstance(mark, str) else "", now)).fetchone()
                source = digest(SECRET + "|reputation|source|" + risk[0])
                consume_limit(db, "session|" + challenge_id, now, 12, 3 if gate and gate["source"] != source else 1)
            if path == "/api/init":
                clear["origin"] = environ.get("HTTP_ORIGIN") or environ["wsgi.url_scheme"] + "://" + environ.get("HTTP_HOST", "")
                result = initialize(db, clear, now, risk, transport_key)
            elif path == "/api/puzzle":
                result = puzzle(db, clear, now, challenge_id, risk)
            elif path == "/api/verify":
                result = verify(db, clear, now, challenge_id, risk)
            else:
                result = ENDPOINTS[path](db, clear, now, challenge_id)
        except ApiError as error:
            return encode(wrap({"error": str(error)})), error.status, "application/json; charset=utf-8", error.headers
        return encode(wrap(result)), 200, "application/json; charset=utf-8", ()


def encode(data):
    return json.dumps(data, ensure_ascii=False).encode("utf-8")


def application(environ, start_response):
    try:
        body, status, content_type, headers = process(environ)
    except ApiError as error:
        body, status, content_type, headers = encode({"error": str(error)}), error.status, "application/json; charset=utf-8", error.headers
    except sqlite3.Error:
        body, status, content_type, headers = encode({"error": "unavailable"}), 503, "application/json; charset=utf-8", ()
    start_response(f"{status} {HTTPStatus(status).phrase}", [("Content-Type", content_type), ("Content-Length", str(len(body))),
                   ("Cache-Control", "no-store"), ("X-Content-Type-Options", "nosniff"), *headers])
    return [body]


if __name__ == "__main__":
    with make_server(os.environ.get("HOST", "127.0.0.1"), int(os.environ.get("PORT", "8082")), application) as server:
        server.serve_forever()
