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


def client_data(init):
    assert init["probes"] == PROBES
    return {"environment": {name: name != "webdriver" for name in PROBES}, "fingerprint": "a" * 64}


def aad(stage, direction, key_id, nonce=""):
    return f"dino-v6|{stage}|{direction}|{key_id}|{nonce}".encode()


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


def exchange(base, stage, data, session, expected=200, extra=None, client=None):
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
    body = {"v": 6, "id": ident, "iv": wire_iv, "data": b64encode(sealed).decode()}
    if client:
        body.update(generation=ident, client=client)
    auth = "Bearer " + SECRET if stage == "token" else None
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
    assert request(base + "/")[0] == 404
    assert request(base + "/config.php")[0] == 404
    assert request(base + "/widget.js")[0] == 404
    assert request(base + "/shared/schema.sql")[0] == 404
    status, wasm = request(base + "/hashwx.wasm")
    assert status == 200 and sha256(wasm).hexdigest() == "b1a0dbb3ef444d3c7069e0a5e0a0273ffa4cf8fef62cbbe43761c02f7cd6aff5"
    def widget():
        status, js = request(base + "/load.js")
        assert status == 200 and 1000 < len(js) and b"widget.src.js" in js, (status, type(js))
        manifest = json.loads(re.search(rb'\{"key":"[a-f0-9]{32}","blocks":\[.*?\],"generation":"[a-f0-9]{16}"\}', js).group(0))
        gen = manifest["generation"]
        assert 5 <= len(manifest["blocks"]) <= 8
        assert all(set(block) == {"id", "hash"} for block in manifest["blocks"])
        assert js.startswith(b"/*! DinoWebCaptcha | Copyright")
        total = len(js)
        url = f"{base}/widget-chunks/{gen}/bundle"
        status, gate = request(url)
        assert status == 428 and "chunks" not in gate
        assert request(url, extra={"X-Dino-Salt": "0" * 64, "X-Dino-Nonce": "0"})[0] == 403
        nonce = subprocess.check_output([os.environ.get("DINO_NODE") or "node", str(ROOT / "tests/hashwx-fixture.cjs"),
                                         gate["salt"], str(gate["work"]), "1"], cwd=ROOT, timeout=30, text=True).strip()
        headers = {"X-Dino-Salt": gate["salt"], "X-Dino-Nonce": nonce}
        status, bundle = request(url, extra=headers)
        assert status == 200
        assert request(url, extra=headers)[0] == 403
        assert len(bundle["chunks"]) == len(manifest["blocks"])
        for block in manifest["blocks"]:
            part = bundle["chunks"][block["id"]]
            assert re.fullmatch(r'/\*! DinoWebCaptcha [^\n]*\*/\n"use strict";\n"[A-Za-z0-9+/]+={0,2}";\n', part)
            total += len(part.encode())
        assert total <= 200000, total
        assert request(f"{base}/widget-chunks/{gen}/{manifest['blocks'][0]['id']}.js")[0] == 404
        return gen, url

    generation, old_chunks = widget()
    assert widget()[0] == generation
    def pixel(x, y):
        return (x % 150 + 40, y + 30, 45)

    def top_left(encoded):
        png = b64decode(encoded)
        chunks = []
        offset = 8
        while offset + 12 <= len(png):
            size = int.from_bytes(png[offset:offset + 4], "big")
            if png[offset + 4:offset + 8] == b"IDAT":
                chunks.append(png[offset + 8:offset + 8 + size])
            offset += size + 12
        return tuple(zlib.decompress(b"".join(chunks))[1:4])

    with closing(sqlite3.connect(db)) as storage, storage:
        source = bytes(channel for y in range(150) for x in range(300) for channel in pixel(x, y))
        storage.execute("INSERT INTO backgrounds(rgb,created) VALUES(?,?)", (source, int(time.time())))

    def init_for(mode, gen=None, expected=200, extra=None):
        ident = gen or generation
        with closing(sqlite3.connect(db)) as storage:
            pem, = storage.execute("SELECT private_key FROM js_transport_keys_v6 WHERE generation=?", (ident,)).fetchone()
        public = serialization.load_pem_private_key(pem.encode(), password=None).public_key()
        browser = ec.generate_private_key(ec.SECP256R1())
        key = browser.exchange(ec.ECDH(), public)
        spki = browser.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        return exchange(base, "init", {"mode": mode}, (ident, key), expected, extra, b64encode(spki).decode())

    def hello(init, session, **extra):
        proof = hmac_digest(session[1], ("dino-honey|" + session[0]).encode(), "sha256").hex()
        client = client_data(init)
        environment = extra.pop("environment", client["environment"])
        items = {}
        for name, value in {**environment, "fingerprint": client["fingerprint"]}.items():
            iv = secrets.token_bytes(12)
            context = f"dino-v6|environment|{session[0]}|{name}".encode()
            items[name] = b64encode(iv + layer(session[1], session[0], 0, context, iv, json.dumps(value).encode(), False)).decode()
        return {"items": items, "phase": "honey", "proof": proof, "website": "", **extra}

    def work(gate, valid=True):
        nonce = subprocess.check_output([os.environ.get("DINO_NODE") or "node",
                                         str(ROOT / "tests/hashwx-fixture.cjs"), gate["salt"],
                                         str(gate["work"]), str(int(valid))],
                                        cwd=ROOT, timeout=30, text=True).strip()
        return {"mark": gate["mark"], "nonce": nonce}

    def get_board(init, session):
        gate = exchange(base, "puzzle", hello(init, session), session)
        payload = work(gate)
        return exchange(base, "puzzle", payload, session), payload

    assert request(base + "/api/init")[0] == 405
    for version in (1, 2, 3, 4, 5, 6):
        assert request(base + "/api/init", {"v": version, "mode": "click", "generation": generation})[0] == 400
    for removed in ("vt", "vt-opposite"):
        assert init_for(removed, expected=400)["error"] == "invalid_mode"
    assert request(base + "/api/token", {"v": 6})[0] == 401
    service = "", sha256(("dino-token-v1|" + SECRET).encode()).digest()
    for mode in MODES:
        with closing(sqlite3.connect(db)) as storage, storage:
            storage.execute("DELETE FROM limits")
        init = init_for(mode)
        assert set(init) == {"id", "key", "probes"}
        client = client_data(init)
        session = init["id"], b64decode(init["key"])
        assert request(base + "/api/puzzle", {"v": 6, "id": session[0], **client})[0] == 400
        assert exchange(base, "verify", {"answer": True}, session, 409)["error"] == "challenge_unavailable"
        if mode == "click":
            first, second = init["probes"][:2]
            probes = client["environment"]
            wrong_name = {name: value for name, value in probes.items() if name != first}
            wrong_name["unknown"] = True
            for invalid in ({first: True}, wrong_name, {**probes, second: 0},
                            {**probes, "unknown": True}):
                error = exchange(base, "puzzle", hello(init, session, environment=invalid), session, 400)
                assert error["error"] == "invalid_client_data"
            swapped = hello(init, session)
            swapped["items"][first], swapped["items"][second] = swapped["items"][second], swapped["items"][first]
            assert exchange(base, "puzzle", swapped, session, 400)["error"] == "invalid_client_data"
        assert exchange(base, "puzzle", {"nonce": "00000000"}, session, 409)["error"] == "challenge_unavailable"
        board, proof = get_board(init, session)
        assert board["mode"] == mode and "answer" not in board
        if mode != "click":
            image = b64decode(board["image"])
            assert image[:8] == b"\x89PNG\r\n\x1a\n"
            assert image[16:24] == bytes.fromhex("0000012c00000096")
            visible = top_left(board["image"])
            assert visible[2] == (45 * 3 + 247) // 4 and 90 <= visible[0] <= 95
        assert exchange(base, "puzzle", proof, session, 409)["error"] == "challenge_unavailable"
        with closing(sqlite3.connect(db)) as storage:
            expected = json.loads(storage.execute("SELECT answer FROM challenges WHERE id=?", (session[0],)).fetchone()[0])
        if mode in ("slider", "slider-v2"):
            piece = b64decode(board["piece"])
            assert piece[16:24] == bytes.fromhex("0000002000000020") and piece[25] == 6
            assert top_left(board["piece"]) == (0, 0, 0)
            assert ("bend" in board) == (mode == "slider-v2")
        if mode == "icon":
            names = json.loads((ROOT / "shared/icon-names.json").read_text("utf-8"))
            assert len(board["prompt"]) == len(set(board["prompt"])) == 3
            assert set(board["prompt"]) <= set(names.values())
        answer = ([{"x": n % 4 * 75 + 38, "y": n // 4 * 75 + 38} for n in expected]
                  if mode in ("text", "icon") else expected)
        verified = exchange(base, "verify", {"answer": answer, "mark": proof["mark"]}, session)
        assert set(verified) == {"token"}
        assert exchange(base, "verify", {"answer": answer, "mark": proof["mark"]}, session, 409)["error"] == "challenge_unavailable"
        assert exchange(base, "token", verified, service)["valid"] is True
        assert exchange(base, "token", verified, service, 400)["error"] == "invalid_token"
    with closing(sqlite3.connect(db)) as storage, storage:
        storage.execute("DELETE FROM limits")
    icon_init = init_for("icon")
    icon_session = icon_init["id"], b64decode(icon_init["key"])
    _, icon_proof = get_board(icon_init, icon_session)
    with closing(sqlite3.connect(db)) as storage:
        icons = json.loads(storage.execute("SELECT answer FROM challenges WHERE id=?", (icon_session[0],)).fetchone()[0])
    wrong_order = [{"x": n % 4 * 75 + 38, "y": n // 4 * 75 + 38} for n in reversed(icons)]
    assert exchange(base, "verify", {"answer": wrong_order, "mark": icon_proof["mark"]}, icon_session, 400)["error"] == "incorrect_answer"

    init = init_for("click")
    session = init["id"], b64decode(init["key"])
    _, proof = get_board(init, session)
    assert exchange(base, "verify", {"answer": False, "mark": proof["mark"]}, session, 400)["error"] == "incorrect_answer"
    init = init_for("click")
    session = init["id"], b64decode(init["key"])
    _, proof = get_board(init, session)
    token = exchange(base, "verify", {"answer": True, "mark": proof["mark"]}, session)["token"]
    with ThreadPoolExecutor(max_workers=2) as pool:
        def try_redeem():
            iv = secrets.token_bytes(12)
            data = AESGCM(service[1]).encrypt(iv, json.dumps({"token": token}).encode(), aad("token", "request", ""))
            return request(base + "/api/token", {"v": 6, "iv": b64encode(iv).decode(), "data": b64encode(data).decode()},
                           "Bearer " + SECRET)[0]
        assert sorted(job.result() for job in (pool.submit(try_redeem), pool.submit(try_redeem))) == [200, 400]

    with closing(sqlite3.connect(db)) as storage, storage:
        assert storage.execute("SELECT successes FROM js_generations WHERE id=?", (generation,)).fetchone()[0] == len(MODES) + 1
        storage.execute("UPDATE js_generations SET successes=499 WHERE id=?", (generation,))
    init = init_for("click")
    session = init["id"], b64decode(init["key"])
    _, proof = get_board(init, session)
    assert widget()[0] == generation
    exchange(base, "verify", {"answer": True, "mark": proof["mark"]}, session)
    replacement, replacement_chunks = widget()
    assert replacement != generation
    assert request(old_chunks)[0] == 428
    assert init_for("click", generation)["id"].startswith(generation)
    with closing(sqlite3.connect(db)) as storage, storage:
        assert storage.execute("SELECT successes FROM js_generations WHERE id=?", (generation,)).fetchone()[0] == 500
        storage.execute("UPDATE js_generations SET created=? WHERE id=?", (int(time.time()) - 3001, replacement))
    assert widget()[0] != replacement
    assert init_for("click", replacement)["id"].startswith(replacement)
    with closing(sqlite3.connect(db)) as storage, storage:
        storage.execute("UPDATE js_generations SET retired=? WHERE id=?", (int(time.time()) - 1, replacement))
        storage.execute("UPDATE configuration SET outside_limit=1")
    assert init_for("click", replacement, 409)["error"] == "generation_expired"
    assert request(replacement_chunks)[0] == 404
    active, _ = widget()
    proxy = {"X-Dino-Country": "US", "X-Real-IP": "198.51.100.77"}
    assert init_for("click", active, extra=proxy)["id"].startswith(active)
    assert init_for("click", active, 429, proxy)["error"] == "rate_limited"


    with closing(sqlite3.connect(db)) as storage, storage:
        storage.execute("DELETE FROM limits")
        storage.execute("DELETE FROM reputation")
    init = init_for("click", active)
    session = init["id"], b64decode(init["key"])
    assert exchange(base, "puzzle", hello(init, session, website="unexpected"), session, 400)["error"] == "invalid_handshake"
    gate = exchange(base, "puzzle", hello(init, session), session)
    assert gate["work"] == 20000
    assert exchange(base, "puzzle", hello(init, session), session, 409)["error"] == "challenge_unavailable"
    assert exchange(base, "puzzle", work(gate, False), session, 400)["error"] == "invalid_proof"
    next_init = init_for("click", active)
    next_session = next_init["id"], b64decode(next_init["key"])
    next_gate = exchange(base, "puzzle", hello(next_init, next_session), next_session)
    assert next_gate["work"] == 80000
    with closing(sqlite3.connect(db)) as storage:
        assert storage.execute("SELECT score FROM reputation ORDER BY score").fetchall() == [(6,), (6,)]
    assert exchange(base, "puzzle", work(next_gate), next_session)["mode"] == "click"
    assert exchange(base, "verify", {"answer": True}, next_session, 400)["error"] == "invalid_handshake"
    assert "token" in exchange(base, "verify", {"answer": True, "mark": next_gate["mark"]}, next_session)
    with closing(sqlite3.connect(db)) as storage:
        assert storage.execute("SELECT score FROM reputation ORDER BY score").fetchall() == [(6,), (6,)]

    init = init_for("click", active)
    session = init["id"], b64decode(init["key"])
    gate = exchange(base, "puzzle", hello(init, session), session)
    invalid = {"mark": gate["mark"], "nonce": "invalid"}
    for index in range(4):
        address = {"X-Real-IP": f"198.51.100.{80 + index}"}
        expected = 429 if index == 3 else 400
        code = "rate_limited" if index == 3 else "invalid_proof"
        assert exchange(base, "puzzle", invalid, session, expected, address)["error"] == code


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
    with tempfile.TemporaryDirectory() as directory:
        db = str(Path(directory) / "fixture.sqlite")
        env = {**os.environ, "DINO_SECRET": SECRET, "DINO_DB": db, "PORT": str(port), "HOST": "127.0.0.1",
               "DINO_TRUSTED_PROXY": "127.0.0.1"}
        commands = {
            "php": [args.php, "-S", f"127.0.0.1:{port}", "-t", "php/public", "php/router.php"],
            "node": ["node", "node/server.mjs"],
            "python": [os.sys.executable, "python/server.py"],
            "java": [args.java, "-Djava.awt.headless=true", "-jar", "java/target/dinocaptcha-1.0.0.jar"],
            "go": [args.go_server],
        }
        with tempfile.TemporaryFile() as log:
            server = subprocess.Popen(commands[args.runtime], cwd=ROOT, env=env, stdout=log, stderr=log)
            try:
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
                if server.poll() is None:
                    server.terminate()
                server.wait(timeout=5)
    print(args.runtime + ": six modes, ordered icon selection, honey handshake, HashWX proof of work, reputation, nested encrypted envelope, one-time redemption, generation rotation and regional limiting passed")


if __name__ == "__main__":
    main()
