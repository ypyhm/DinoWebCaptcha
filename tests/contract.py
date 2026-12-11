"""Exercise each server using a private SQLite fixture and its real HTTP API."""
import argparse
from base64 import b64decode, b64encode
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from hashlib import sha256
from hmac import digest as hmac_digest
import json
import os
from pathlib import Path
import re
import secrets
import socket
import sqlite3
import struct
import subprocess
import tempfile
import time
import zlib
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

ROOT = Path(__file__).resolve().parents[1]
SECRET = secrets.token_hex(32)
CONFIG = json.loads((ROOT / "shared/protocol.json").read_text())
MODES = CONFIG["modes"]
PROBES = CONFIG["environment_probes"]
APP_KEYS = {mode: "dino_app_" + secrets.token_hex(32) for mode in [*MODES, "default"]}


def client_data():
    return {name: name != "webdriver" for name in PROBES} | {
        "fp_platform": "fixture", "fp_browser": "fixture 1", "fp_system": None,
        "fp_cores": 4, "fp_memory": 8, "fp_resolution": [1280, 800, 24], "fp_locale": "zh-CN",
    }


def sha256_nonce(gate):
    target = (1 << 32) // gate["work"]
    return next(str(i) for i in range(2_000_000) if int.from_bytes(
        sha256(f"dino-pow|{gate['salt']}|{i}".encode()).digest()[:4], "big") < target)


def aad(stage, direction, key_id, nonce=""):
    return f"dino-v9|{stage}|{direction}|{key_id}|{nonce}".encode()


def request(url, data=None, authorization=None, extra=None):
    headers = {"Content-Type": "application/json", **(extra or {})}
    if authorization is not None:
        headers["Authorization"] = authorization
    try:
        result = urlopen(Request(url, None if data is None else json.dumps(data).encode(), headers), timeout=50)
    except HTTPError as error:
        result = error
    with result:
        raw = result.read()
        return result.status, json.loads(raw) if "application/json" in result.headers.get("Content-Type", "") else raw


def layer(key, ident, index, context, iv, data, decrypt):
    first = int(ident[:2], 16) & 7
    other = int(ident[2:4], 16) % 7
    variant = first if index == 0 else other + (other >= first)
    config = int(ident[4 + 2 * index:6 + 2 * index], 16) % 6
    associated = context + f"|{index}|{variant}|{config}".encode()
    digest_name = ("sha256", "sha384", "sha512")[config % 3]
    key = hmac_digest(key, f"suite|{variant}|".encode() + associated, digest_name)
    if config >= 3:
        key = hmac_digest(key, b"expand|" + associated, digest_name)
    key = hmac_digest(key, associated, "sha512" if variant & 2 else "sha256")[:32 if variant & 1 else 16]
    if decrypt and variant & 4:
        half = (len(data) + 1) // 2
        ordered = bytearray(len(data))
        ordered[::2], ordered[1::2] = data[:half], data[half:]
        data = bytes(ordered)
    cipher = AESGCM(key)
    if decrypt:
        return cipher.decrypt(iv, data, associated)
    sealed = cipher.encrypt(iv, data, associated)
    return sealed[::2] + sealed[1::2] if variant & 4 else sealed


def exchange(base, stage, data, session, expected=200, extra=None, client=None, app_secret=APP_KEYS["default"]):
    ident, key = session
    iv = secrets.token_bytes(12)
    wire_iv = b64encode(iv).decode()
    context = aad(stage, "request", ident)
    payload = json.dumps(data).encode()
    if ident:
        inner = secrets.token_bytes(12)
        payload = inner + layer(key, ident, 0, context, inner, payload, False)
        sealed = layer(key, ident, 1, context, iv, payload, False)
    else:
        sealed = AESGCM(key).encrypt(iv, payload, context)
    body = {"v": 9, "id": ident, "iv": wire_iv, "data": b64encode(sealed).decode()}
    if client:
        body.update(generation=ident, client=client)
    auth = "Bearer " + app_secret if stage == "token" else None
    status, result = request(base + "/api/" + stage, body, auth, extra)
    assert status == expected, (stage, status, result)
    if "iv" not in result:
        assert expected != 200
        return result
    context = aad(stage, "response", ident, wire_iv)
    outer_iv, wire = b64decode(result["iv"]), b64decode(result["data"])
    if ident:
        packed = layer(key, ident, 1, context, outer_iv, wire, True)
        clear = layer(key, ident, 0, context, packed[:12], packed[12:], True)
    else:
        clear = AESGCM(key).decrypt(outer_iv, wire, context)
    return json.loads(clear)


def verify_contract(base, db):
    status, home = request(base + "/")
    assert status == 200 and "dinocaptcha已成功部署！".encode() in home and b'demo.html' not in home
    assert request(base + "/LICENSE")[1].startswith(b"DinoWebCaptcha Noncommercial Software License")
    assert request(base + "/demo.html")[0] == 404
    with closing(sqlite3.connect(db)) as db_handle, db_handle:
        db_handle.execute("UPDATE demo_settings SET enabled=1")
    assert b'id="mode-sel"' in request(base + "/demo.html")[1]
    with closing(sqlite3.connect(db)) as db_handle, db_handle:
        db_handle.execute("UPDATE demo_settings SET enabled=0")
    assert request(base + "/config.php")[0] == 404
    assert request(base + "/widget.js")[0] == 404
    assert request(base + "/shared/schema.sql")[0] == 404
    status, wasm = request(base + "/hashwx.wasm")
    assert status == 200 and sha256(wasm).hexdigest() == "b1a0dbb3ef444d3c7069e0a5e0a0273ffa4cf8fef62cbbe43761c02f7cd6aff5"
    def widget():
        for _ in range(150):
            status, js = request(base + "/load.js")
            if status == 200:
                break
            assert (status, js) == (503, {"error": "widget_preparing"})
            time.sleep(.2)
        assert status == 200 and 1000 < len(js) and b"widget.src.js" in js, (status, type(js))
        manifest = json.loads(re.search(rb'\{"key":"[a-f0-9]{32}","blocks":\[.*?\],"generation":"[a-f0-9]{16}","format":"f[a-f0-9]{24}"\}', js).group(0))
        gen = manifest["generation"]
        wire_format = manifest["format"]
        format_header = {"X-Dino-Format": wire_format}
        assert 3 <= len(manifest["blocks"]) <= 5
        assert all(set(block) == {"id", "hash"} for block in manifest["blocks"])
        assert js.startswith(b"/*! DinoWebCaptcha | Copyright")
        total = len(js)
        url = f"{base}/widget-chunks/{gen}/bundle"
        status, gate = request(url, extra=format_header)
        assert status == 428 and wire_format not in gate
        assert request(url, extra={**format_header, "X-Dino-Salt": "0" * 64, "X-Dino-Nonce": "0"})[0] == 403
        nonce = subprocess.check_output([os.environ.get("DINO_NODE") or "node", str(ROOT / "tests/hashwx-fixture.cjs"),
                                         gate["salt"], str(gate["work"]), "1"], cwd=ROOT, timeout=30, text=True).strip()
        headers = {**format_header, "X-Dino-Salt": gate["salt"], "X-Dino-Nonce": nonce}
        assert request(url, extra={**headers, "X-Dino-Format": "f" + "0" * 24}) == (426, {"error": "resource_format_mismatch"})
        status, bundle = request(url, extra=headers)
        assert status == 200
        assert request(url, extra=headers)[0] == 403
        assert list(bundle) == [wire_format]
        assert len(bundle[wire_format]) == len(manifest["blocks"])
        for block in manifest["blocks"]:
            part = bundle[wire_format][block["id"]]
            assert re.fullmatch(r'/\*! DinoWebCaptcha [^\n]*\*/\n"use strict";\n"[A-Za-z0-9+/]+={0,2}";\n', part)
            total += len(part.encode())
        assert total <= 200000, total
        assert request(f"{base}/widget-chunks/{gen}/{manifest['blocks'][0]['id']}.js")[0] == 404
        return gen, url, wire_format

    generation, old_chunks, old_format = widget()
    old_headers = {"X-Dino-Format": old_format}
    assert widget()[0] == generation
    status, fallback_gate = request(old_chunks, extra={**old_headers, "X-Dino-Pow": "sha256"})
    assert status == 428 and fallback_gate["salt"].startswith("s")
    headers = {**old_headers, "X-Dino-Salt": fallback_gate["salt"], "X-Dino-Nonce": sha256_nonce(fallback_gate)}
    assert request(old_chunks, extra=headers)[0] == 200
    assert request(old_chunks, extra=headers)[0] == 403
    status, pending = request(old_chunks, extra={**old_headers, "X-Dino-Pow": "sha256"})
    assert status == 428
    with closing(sqlite3.connect(db)) as storage, storage:
        storage.execute("UPDATE pow_compatibility SET sha256_compat=0")
    assert request(old_chunks, extra={**old_headers, "X-Dino-Pow": "sha256"}) == (403, {"error": "browser_update_required"})
    pending_headers = {**old_headers, "X-Dino-Salt": pending["salt"], "X-Dino-Nonce": sha256_nonce(pending)}
    assert request(old_chunks, extra=pending_headers) == (403, {"error": "browser_update_required"})
    assert request(old_chunks, extra=old_headers)[0] == 428
    with closing(sqlite3.connect(db)) as storage, storage:
        storage.execute("UPDATE pow_compatibility SET sha256_compat=1")

    def pixel(x, y):
        return (x % 150 + 40, y + 30, 45)

    def png_rows(encoded):
        png = b64decode(encoded)
        chunks = []
        offset = 8
        while offset + 12 <= len(png):
            size = int.from_bytes(png[offset:offset + 4], "big")
            if png[offset + 4:offset + 8] == b"IDAT":
                chunks.append(png[offset + 8:offset + 8 + size])
            offset += size + 12
        return zlib.decompress(b"".join(chunks))

    def top_left(encoded):
        return tuple(png_rows(encoded)[1:4])

    with closing(sqlite3.connect(db)) as storage, storage:
        storage.execute("UPDATE behavior_policy SET mode=0")
        source = bytes(channel for y in range(150) for x in range(300) for channel in pixel(x, y))
        storage.execute("INSERT INTO backgrounds(rgb,created) VALUES(?,?)", (source, int(time.time())))

    def init_for(fixture_mode, gen=None, expected=200, extra=None, values=None, swap=False, **site_context):
        ident = gen or generation
        with closing(sqlite3.connect(db)) as storage:
            pem, = storage.execute("SELECT private_key FROM js_transport_keys_v8 WHERE generation=?", (ident,)).fetchone()
        public = serialization.load_pem_private_key(pem.encode(), password=None).public_key()
        browser = ec.generate_private_key(ec.SECP256R1())
        key = browser.exchange(ec.ECDH(), public)
        spki = browser.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        items = {}
        for name, value in (client_data() if values is None else values).items():
            iv = secrets.token_bytes(12)
            context = f"dino-v9|environment|{ident}|{name}".encode()
            items[name] = b64encode(iv + layer(key, ident, 0, context, iv, json.dumps(value).encode(), False)).decode()
        if swap:
            first, second = PROBES[:2]
            items[first], items[second] = items[second], items[first]
        site = fixture_mode if fixture_mode in MODES else "default"
        return exchange(base, "init", {"site_key": site, "items": items, **site_context}, (ident, key), expected, extra, b64encode(spki).decode())

    def work(gate, valid=True):
        nonce = subprocess.check_output([os.environ.get("DINO_NODE") or "node",
                                         str(ROOT / "tests/hashwx-fixture.cjs"), gate["salt"],
                                         str(gate["work"]), str(int(valid))],
                                        cwd=ROOT, timeout=30, text=True).strip()
        return {"mark": gate["mark"], "nonce": nonce, "pixel_ratio": 2}

    def correct_verify(session, proof):
        with closing(sqlite3.connect(db)) as storage:
            mode, stored = storage.execute("SELECT mode,answer FROM challenges WHERE id=?", (session[0],)).fetchone()
        expected = json.loads(stored)
        answer = expected
        time.sleep(.20)
        return exchange(base, "verify", {"answer": answer, "mark": proof["mark"]}, session)

    def rotated(old):
        for _ in range(150):
            wire = request(base + "/load.js")[1]
            match = re.search(rb'"generation":"([a-f0-9]{16})"', wire) if isinstance(wire, bytes) else None
            if match and match[1].decode() != old:
                return widget()
            time.sleep(.2)
        raise AssertionError("Background prebuild did not publish")

    def get_board(init, session):
        payload = work(init)
        return exchange(base, "puzzle", payload, session), payload

    assert request(base + "/api/init")[0] == 405
    for version in (1, 2, 3, 4, 5, 6, 7, 8):
        assert request(base + "/api/init", {"v": version, "mode": "click", "generation": generation})[0] == 400
    assert init_for("auto", expected=403)["error"] == "site_not_allowed"
    with closing(sqlite3.connect(db)) as storage, storage:
        for site_key, key in APP_KEYS.items():
            storage.execute("INSERT INTO captcha_sites VALUES(?,?,?,?,?)",
                            (site_key, base, base, '["verify"]', json.dumps([site_key if site_key != "default" else "slider"])))
            storage.execute("INSERT INTO captcha_app_credentials VALUES(?,?)",
                            (site_key, sha256(("Bearer " + key).encode()).hexdigest()))
    for removed in ("click", "vt", "vt-opposite"):
        assert init_for("auto", expected=400, **{"mode": removed})["error"] == "invalid_site_context"
    assert request(base + "/api/token", {"v": 9})[0] == 401
    service = "", sha256(("dino-token-v1|" + APP_KEYS["default"]).encode()).digest()
    for mode in MODES:
        with closing(sqlite3.connect(db)) as storage, storage:
            storage.execute("DELETE FROM limits")
        init = init_for(mode)
        assert set(init) == {"id", "key", "mark", "work", "salt", "mode"}
        session = init["id"], b64decode(init["key"])
        assert request(base + "/api/puzzle", {"v": 9, "id": session[0], **client_data()})[0] == 400
        if mode == "slider":
            first, second = PROBES[:2]
            probes = client_data()
            wrong_name = {name: value for name, value in probes.items() if name != first}
            wrong_name["unknown"] = True
            for invalid in ({first: True}, wrong_name, {**probes, second: 0}, {**probes, "unknown": True}):
                assert init_for("click", expected=400, values=invalid)["error"] == "invalid_client_data"
            assert init_for("click", expected=400, swap=True)["error"] == "invalid_client_data"
            assert exchange(base, "puzzle", {"phase": "honey"}, session, 400)["error"] == "invalid_session_proof"
            with closing(sqlite3.connect(db)) as storage, storage:
                storage.execute("DELETE FROM reputation")
        assert exchange(base, "puzzle", {"nonce": "00000000"}, session, 400)["error"] == "invalid_session_proof"
        board, proof = get_board(init, session)
        assert board["mode"] == mode and "answer" not in board
        if mode != "click":
            image = b64decode(board["image"])
            assert image[:8] == b"\x89PNG\r\n\x1a\n"
            if mode != "icon":
                assert image[16:24] == bytes.fromhex("0000012c00000096")
                visible = top_left(board["image"])
                assert abs(visible[2] - (45 * 3 + 247) // 4) <= 5 and 85 <= visible[0] <= 100
        assert exchange(base, "puzzle", proof, session, 409)["error"] == "challenge_unavailable"
        with closing(sqlite3.connect(db)) as storage:
            expected = json.loads(storage.execute("SELECT answer FROM challenges WHERE id=?", (session[0],)).fetchone()[0])
        if mode in ("slider", "slider-v2"):
            piece = b64decode(board["piece"])
            assert int.from_bytes(piece[16:20], "big") == board["size"] and piece[25] == 6
            assert top_left(board["piece"]) == (0, 0, 0)
            assert ("bend" in board) == (mode == "slider-v2")
        if mode == "icon":
            assert board["target_count"] == len(expected) and len(expected) in (3, 4, 5)
            assert "prompt" not in board and top_left(board["hint_strip"]) == (252, 253, 255)
            picture = b64decode(board["image"])
            assert int.from_bytes(picture[16:20], "big") == 600 and int.from_bytes(picture[20:24], "big") == 300
        if mode == "curve":
            assert "curve" not in board and len(expected) == 2
        app_key = APP_KEYS[mode]
        app = "", sha256(("dino-token-v1|" + app_key).encode()).digest()
        if mode == "text":
            assert board["target_count"] == len(expected) and len(expected) in (3, 4)
            assert "prompt" not in board
            assert all(30 <= point["x"] < 270 and 30 <= point["y"] < 120 for point in expected)
            assert all((a["x"]-b["x"])**2 + (a["y"]-b["y"])**2 >= 51**2 for i,a in enumerate(expected) for b in expected[i+1:])
            hint_width = 52 * len(expected) + 16
            hint = b64decode(board["hint_strip"])
            assert int.from_bytes(hint[16:20], "big") == hint_width and int.from_bytes(hint[20:24], "big") == 52
            stride = 1 + hint_width * 3
            pixels = png_rows(board["hint_strip"])
            for y in range(52):
                row = pixels[y * stride + 1:(y + 1) * stride]
                if y < 3 or y >= 49:
                    assert row == b"\xff" * (hint_width * 3)
                else:
                    assert row[:24] == row[-24:] == b"\xff" * 24
            for index in range(len(expected)):
                left = 1 + 3 * (8 + index * 52)
                assert any(pixels[y * stride + left:y * stride + left + 156] != b"\xff" * 156 for y in range(3, 49))
        answer = expected
        if mode == "text":
            answer = [{"x": point["x"]+3, "y": point["y"]-3} for point in expected]
        time.sleep(0.20)
        verified = exchange(base, "verify", {"answer": answer, "mark": proof["mark"]}, session)
        assert set(verified) == {"token"}
        assert exchange(base, "verify", {"answer": answer, "mark": proof["mark"]}, session, 409)["error"] == "challenge_unavailable"
        assert exchange(base, "token", {**verified, "audience": "wrong"}, app, 400, app_secret=app_key)["error"] == "invalid_token"
        claims = exchange(base, "token", {**verified, "mode": mode, "origin": base, "purpose": "verify"}, app, app_secret=app_key)
        assert claims == {"valid": True, "mode": mode, "site_key":mode, "purpose":"verify", "origin":base, "audience":base, "flow":""}
        assert exchange(base, "token", verified, app, 400, app_secret=app_key)["error"] == "invalid_token"
    with closing(sqlite3.connect(db)) as storage, storage:
        storage.execute("DELETE FROM limits")
    icon_init = init_for("icon")
    icon_session = icon_init["id"], b64decode(icon_init["key"])
    _, icon_proof = get_board(icon_init, icon_session)
    with closing(sqlite3.connect(db)) as storage:
        icons = json.loads(storage.execute("SELECT answer FROM challenges WHERE id=?", (icon_session[0],)).fetchone()[0])
    wrong_order = list(reversed(icons))
    assert exchange(base, "verify", {"answer": wrong_order, "mark": icon_proof["mark"]}, icon_session, 400)["error"] == "incorrect_answer"

    init = init_for("click")
    session = init["id"], b64decode(init["key"])
    _, proof = get_board(init, session)
    assert exchange(base, "verify", {"answer": False, "mark": proof["mark"]}, session, 400)["error"] == "incorrect_answer"
    init = init_for("click")
    session = init["id"], b64decode(init["key"])
    _, proof = get_board(init, session)
    token = correct_verify(session, proof)["token"]
    with ThreadPoolExecutor(max_workers=2) as pool:
        def try_redeem():
            iv = secrets.token_bytes(12)
            data = AESGCM(service[1]).encrypt(iv, json.dumps({"token": token}).encode(), aad("token", "request", ""))
            return request(base + "/api/token", {"v": 9, "iv": b64encode(iv).decode(), "data": b64encode(data).decode()},
                           "Bearer " + APP_KEYS["default"])[0]
        assert sorted(job.result() for job in (pool.submit(try_redeem), pool.submit(try_redeem))) == [200, 400]

    with closing(sqlite3.connect(db)) as storage, storage:
        assert storage.execute("SELECT successes FROM js_generations WHERE id=?", (generation,)).fetchone()[0] == len(MODES) + 1
        storage.execute("UPDATE js_generations SET successes=499 WHERE id=?", (generation,))
    init = init_for("click")
    session = init["id"], b64decode(init["key"])
    _, proof = get_board(init, session)
    assert widget()[0] == generation
    correct_verify(session, proof)
    replacement, replacement_chunks, replacement_format = rotated(generation)
    assert replacement != generation and replacement_format != old_format
    assert request(old_chunks, extra=old_headers)[0] == 428
    assert request(old_chunks, extra={"X-Dino-Format": replacement_format})[0] == 426
    assert init_for("click", generation)["id"].startswith(generation)
    with closing(sqlite3.connect(db)) as storage, storage:
        assert storage.execute("SELECT successes FROM js_generations WHERE id=?", (generation,)).fetchone()[0] == 500
        storage.execute("UPDATE js_generations SET created=? WHERE id=?", (int(time.time()) - 3001, replacement))
    assert rotated(replacement)[0] != replacement
    assert init_for("click", replacement)["id"].startswith(replacement)
    with closing(sqlite3.connect(db)) as storage, storage:
        storage.execute("UPDATE js_generations SET retired=? WHERE id=?", (int(time.time()) - 1, replacement))
        storage.execute("UPDATE configuration SET outside_limit=1")
    assert init_for("click", replacement, 409)["error"] == "generation_expired"
    assert request(replacement_chunks, extra={"X-Dino-Format": replacement_format})[0] == 404
    active, _, _ = widget()
    proxy = {"X-Dino-Country": "US", "X-Real-IP": "198.51.100.77"}
    assert init_for("click", active, extra=proxy)["id"].startswith(active)
    assert init_for("click", active, 429, proxy)["error"] == "rate_limited"


    with closing(sqlite3.connect(db)) as storage, storage:
        storage.execute("DELETE FROM limits")
        storage.execute("DELETE FROM reputation")
    init = init_for("click", active)
    session = init["id"], b64decode(init["key"])
    assert init["work"] == 10000
    assert exchange(base, "puzzle", work(init, False), session, 400)["error"] == "invalid_proof"
    next_gate = init_for("click", active)
    next_session = next_gate["id"], b64decode(next_gate["key"])
    assert next_gate["work"] == 20000
    with closing(sqlite3.connect(db)) as storage, storage:
        assert storage.execute("SELECT score FROM reputation ORDER BY score").fetchall() == [(3,), (3,)]
    assert exchange(base, "puzzle", work(next_gate), next_session)["mode"] == "slider"
    assert exchange(base, "verify", {"answer": True}, next_session, 400)["error"] == "invalid_session_proof"
    assert "token" in correct_verify(next_session, next_gate)
    with closing(sqlite3.connect(db)) as storage:
        assert storage.execute("SELECT score FROM reputation ORDER BY score").fetchall() == [(5,), (5,)]

    init = init_for("click", active)
    session = init["id"], b64decode(init["key"])
    invalid = {"mark": init["mark"], "nonce": "invalid"}
    for index in range(5):
        address = {"X-Real-IP": f"198.51.100.{80 + index}"}
        expected = 429 if index == 4 else 400
        code = "rate_limited" if index == 4 else "invalid_proof"
        assert exchange(base, "puzzle", invalid, session, expected, address)["error"] == code


    with closing(sqlite3.connect(db)) as storage, storage:
        storage.execute("DELETE FROM limits")
        storage.execute("DELETE FROM reputation")
    for override in ({"webdriver": True}, {"canvas": False}):
        assert init_for("click", active, expected=403,
                        values=client_data() | override)["error"] == "browser_environment_rejected"
    values = client_data() | {"wasm": False}
    with closing(sqlite3.connect(db)) as storage, storage:
        storage.execute("UPDATE pow_compatibility SET sha256_compat=0")
    assert init_for("click", active, expected=403, values=values)["error"] == "browser_update_required"
    with closing(sqlite3.connect(db)) as storage, storage:
        storage.execute("UPDATE pow_compatibility SET sha256_compat=1")
    gate = init_for("click", active, values=values)
    session = gate["id"], b64decode(gate["key"])
    assert re.fullmatch(r"s[0-9a-f]{64}", gate["salt"]) and gate["work"] >= 40000
    nonce = sha256_nonce(gate)
    payload = {"mark": gate["mark"], "nonce": nonce}
    assert exchange(base, "puzzle", payload, session)["mode"] == "slider"
    assert "token" in correct_verify(session, gate)

    checkout_secret = "dino_app_" + secrets.token_hex(32)
    account_secret = "dino_app_" + secrets.token_hex(32)
    with closing(sqlite3.connect(db)) as storage, storage:
        storage.execute("DELETE FROM limits")
        storage.execute("DELETE FROM reputation")
        storage.execute("INSERT INTO captcha_sites VALUES(?,?,?,?,?)", ("checkout", base, "orders", '["pay"]', '["curve","icon"]'))
        storage.execute("INSERT INTO captcha_sites VALUES(?,?,?,?,?)", ("account", base, "users", '["signin"]', '["slider"]'))
        storage.executemany("INSERT INTO captcha_app_credentials VALUES(?,?)", ((name, sha256(("Bearer " + secret).encode()).hexdigest())
                            for name, secret in (("checkout", checkout_secret), ("account", account_secret))))
    site = {"site_key": "checkout", "purpose": "pay"}
    assert init_for("auto", active, 403, site_key="missing")["error"] == "site_not_allowed"
    assert init_for("auto", active, 403, {"Origin": "https://wrong.example"}, **site)["error"] == "site_not_allowed"
    assert init_for("auto", active, 400, mode="curve", **site)["error"] == "invalid_site_context"
    assert init_for("auto", active, 400, allowed_modes=["curve"], **site)["error"] == "invalid_site_context"
    with closing(sqlite3.connect(db)) as storage, storage:
        storage.execute("INSERT OR REPLACE INTO request_load VALUES(?,500)", (int(time.time()),))
    flow = secrets.token_hex(16)
    expiry = int(time.time()) + 120
    proof = hmac_digest(sha256(("Bearer " + checkout_secret).encode()).digest(),
                        f"dino-v9-flow|checkout|pay|{base}|{flow}|{expiry}".encode(), "sha256").hex()
    binding = {"flow": flow, "flow_exp": expiry, "flow_proof": proof}
    assert init_for("auto", active, 403, **site, **(binding | {"flow_proof": "0" * 64}))["error"] == "invalid_business_binding"
    gate = init_for("auto", active, **site, **binding)
    assert gate["work"] >= 40000 and gate["mode"] == "icon"
    session = gate["id"], b64decode(gate["key"])
    get_board(gate, session)
    token = correct_verify(session, gate)
    account = "", sha256(("dino-token-v1|" + account_secret).encode()).digest()
    assert exchange(base, "token", token, account, 400, app_secret=account_secret)["error"] == "invalid_token"
    assert exchange(base, "token", token, service, 400)["error"] == "invalid_token"
    assert exchange(base, "token", token, service, 401, app_secret=SECRET)["error"] == "unauthorized"
    replacement_secret = "dino_app_" + secrets.token_hex(32)
    with closing(sqlite3.connect(db)) as storage, storage:
        storage.execute("UPDATE captcha_app_credentials SET auth_hash=? WHERE site_key='checkout'", (sha256(("Bearer " + replacement_secret).encode()).hexdigest(),))
    old_checkout = "", sha256(("dino-token-v1|" + checkout_secret).encode()).digest()
    assert exchange(base, "token", token, old_checkout, 401, app_secret=checkout_secret)["error"] == "unauthorized"
    checkout = "", sha256(("dino-token-v1|" + replacement_secret).encode()).digest()
    assert exchange(base, "token", token, checkout, 400, app_secret=replacement_secret)["error"] == "invalid_token"
    assert exchange(base, "token", token | {"flow": "0" * 32}, checkout, 400, app_secret=replacement_secret)["error"] == "invalid_token"
    claims = exchange(base, "token", token | {"flow": flow}, checkout, app_secret=replacement_secret)
    assert claims == {"valid": True, "mode":"icon", "site_key":"checkout", "purpose":"pay", "origin":base, "audience":"orders", "flow":flow}
    assert exchange(base, "token", token, checkout, 400, app_secret=replacement_secret)["error"] == "invalid_token"

    # Each runtime uses the same bytes for Unicode, punctuation and numeric fingerprint values.
    values = client_data() | {"fp_platform": "汉字<>&", "fp_memory": 0.5, "fp_resolution": [1024, 768, -0.0]}
    wire = ("[s" + b64encode("汉字<>&".encode()).decode() + ",s" + b64encode(b"fixture 1").decode() +
            ",n,d" + struct.pack(">d", 4).hex() + ",d" + struct.pack(">d", 0.5).hex() +
            ",[" + ",".join("d" + struct.pack(">d", x).hex() for x in (1024, 768, 0)) +
            "],s" + b64encode(b"zh-CN").decode() + "]")
    ip = "2001:0db8:0000:0000:0000:0000:0000:002a"
    gate = init_for("auto", active, extra={"X-Real-IP": "2001:db8::2a"}, values=values)
    with closing(sqlite3.connect(db)) as storage:
        source, device = storage.execute("SELECT source,device FROM hashwx_gates WHERE id=?", (gate["id"],)).fetchone()
    assert source == sha256((SECRET + "|reputation|source|" + ip).encode()).hexdigest()
    assert device == sha256((SECRET + "|reputation|device|" + sha256(wire.encode()).hexdigest()).encode()).hexdigest()

    def behavior_attempt(policy, signals, expected_status=200, moved=False, repeat=False, wall=240):
        with closing(sqlite3.connect(db)) as storage, storage:
            storage.execute("DELETE FROM limits")
            storage.execute("DELETE FROM reputation")
            storage.execute("DELETE FROM behavior_bursts")
            storage.execute("DELETE FROM behavior_daily")
            storage.execute("UPDATE behavior_policy SET mode=?", (policy,))
        gate = init_for("auto", active)
        session = gate["id"], b64decode(gate["key"])
        board, proof = get_board(gate, session)
        assert board["behavior_enabled"] is (policy != 0)
        with closing(sqlite3.connect(db)) as storage, storage:
            stored, = storage.execute("SELECT answer FROM challenges WHERE id=?", (gate["id"],)).fetchone()
            if repeat:
                storage.execute("INSERT INTO behavior_bursts SELECT device,3,? FROM hashwx_gates WHERE id=?",
                                (int(time.time()) + 20, gate["id"]))
            storage.execute("UPDATE challenge_timing SET shown_ms=CAST((julianday('now')-2440587.5)*86400000 AS INTEGER)-? WHERE id=?",
                            (wall, gate["id"]))
        data = {"answer": json.loads(stored), "mark": proof["mark"]}
        if signals is not None:
            data["behavior"] = signals
        headers = {"X-Real-IP": "198.51.100.66"} if moved else None
        result = exchange(base, "verify", data, session, expected_status, headers)
        if expected_status == 403:
            assert result == {"error": "behavior_retry"}
            assert exchange(base, "verify", data, session, 409, headers)["error"] == "challenge_unavailable"
        else:
            assert "token" in result
        with closing(sqlite3.connect(db)) as storage:
            totals = storage.execute("SELECT assessed,elevated,retried FROM behavior_daily").fetchone()
            score, = storage.execute("SELECT coalesce(sum(score),0) FROM reputation").fetchone()
        return totals, score

    natural = {"v": 1, "input": "keyboard", "elapsed": 200, "trusted": 8, "synthetic": 0, "min_gap": 5, "max_gap": 6}
    contradictory = natural | {"input": "unknown", "elapsed": 60000, "trusted": 0, "synthetic": 4}
    assert behavior_attempt(2, natural) == ((1, 0, 0), 0)
    assert behavior_attempt(1, contradictory, moved=True) == ((1, 1, 0), 0)
    assert behavior_attempt(2, contradictory, expected_status=403, moved=True) == ((1, 1, 1), 6)
    assert behavior_attempt(2, None, repeat=True) == ((1, 1, 0), 4)
    assert behavior_attempt(0, contradictory, moved=True) == (None, 0)
    stroke = [[34, 16, 1], [44, 43, 3], [36, 50, -2], [125, 7, 0], [31, 42, 1],
              [34, 60, 0], [44, -12, 0], [29, 28, 1], [46, 24, 0], [32, 12, -2]]
    training_sample = natural | {"input": "mouse", "first_ms": 900, "elapsed": 3200, "min_gap": 110,
                                 "max_gap": 270, "stroke": stroke}
    assert behavior_attempt(1, training_sample, wall=4000) == ((1, 0, 0), 0)
    assert behavior_attempt(1, training_sample, wall=4000) == ((1, 0, 0), 0)
    with closing(sqlite3.connect(db)) as storage, storage:
        assert storage.execute("SELECT site_key,challenge_mode,input,samples,elapsed_center,first_center FROM behavior_models").fetchall() == [
            ("default", "slider", "mouse", 1, 3200.0, 900.0)
        ]
        assert storage.execute("SELECT site_key,challenge_mode,metric,samples FROM behavior_motion_models ORDER BY metric").fetchall() == [
            ("default", "slider", metric, 1) for metric in ("pause_ratio", "retrace_ratio", "speed_variation", "vertical_ratio")
        ]
        storage.execute("UPDATE behavior_models SET samples=32,elapsed_deviation=200,first_deviation=80")
    fast_relative = {key: value for key, value in training_sample.items() if key != "stroke"}
    fast_relative |= {"first_ms": 100, "elapsed": 350}
    assert behavior_attempt(2, fast_relative, wall=550) == ((1, 1, 0), 4)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("runtime", choices=["php", "node", "python", "java", "go"])
    parser.add_argument("--php", default=os.environ.get("PHP", "php"))
    parser.add_argument("--java", default=os.environ.get("JAVA", "java"))
    parser.add_argument("--go-server", default=str(ROOT / "var" / ("dino-go.exe" if os.name == "nt" else "dino-go")))
    args = parser.parse_args()
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        pow_port = sock.getsockname()[1]
    with tempfile.TemporaryDirectory() as directory:
        db = str(Path(directory) / "fixture.sqlite")
        env = {**os.environ, "DINO_SECRET": SECRET, "DINO_DB": db, "PORT": str(port), "HOST": "127.0.0.1",
               "DINO_TRUSTED_PROXY": "127.0.0.1", "DINO_POW_PORT": str(pow_port)}
        commands = {
            "php": [args.php, "-S", f"127.0.0.1:{port}", "-t", "php/public", "php/router.php"],
            "node": ["node", "node/server.mjs"],
            "python": [os.sys.executable, "python/server.py"],
            "java": [args.java, "-Djava.awt.headless=true", "-jar", "java/target/dinocaptcha-9.7.0.jar"],
            "go": [args.go_server],
        }
        with tempfile.TemporaryFile() as log:
            worker = subprocess.Popen([os.environ.get("DINO_NODE") or "node", "web/pow-service.cjs"], cwd=ROOT, env=env, stdout=log, stderr=log) if args.runtime != "node" else None
            server = None
            try:
                if worker is not None:
                    for _ in range(50):
                        if worker.poll() is not None:
                            raise RuntimeError("PoW service exited during startup")
                        try:
                            with socket.create_connection(("127.0.0.1", pow_port), timeout=0.2):
                                break
                        except OSError:
                            time.sleep(0.1)
                    else:
                        raise TimeoutError("PoW service did not start")
                server = subprocess.Popen(commands[args.runtime], cwd=ROOT, env=env, stdout=log, stderr=log)
                for _ in range(50):
                    if server.poll() is not None:
                        raise RuntimeError("Server exited before accepting requests")
                    try:
                        with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                            break
                    except OSError:
                        time.sleep(0.1)
                verify_contract(f"http://127.0.0.1:{port}", db)
            except Exception:
                log.seek(0)
                print(log.read().decode(errors="replace"))
                raise
            finally:
                if server is not None:
                    if server.poll() is None:
                        server.terminate()
                    server.wait(timeout=5)
                if worker is not None:
                    worker.terminate()
                    worker.wait(timeout=5)
    print(args.runtime + ": five challenge modes, smart selection, HashWX and SHA-256 PoW, reputation, scoped token redemption, rotation and regional limiting passed")


if __name__ == "__main__":
    main()
