# api/index.py — Free Fire OB56 JWT Generator (fixed MajorLogin LoginReq)
import asyncio
import json
import os
import time
import uuid
from datetime import datetime

import httpx
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad
from flask import Flask, jsonify, request
from flask_cors import CORS

HEX_KEY = "2ee44819e9b4598845141067b281621874d0d5d7af9d8f7e00c1e54715b7d1e3"
APP_ID  = "100067"

RELEASE_VERSION     = "OB56"
APP_VERSION         = "1.135.1"
CLIENT_VERSION_CODE = "2019121487"

GRANT_UA = "GarenaMSDK/4.0.34 (iPhone12,1;ios - 26.2.1;en-BD;BD;app v1.135.1 2019121487)"
MAJOR_UA = "Dalvik/2.1.0 (Linux; U; Android 15; I2404 Build/AP3A.240905.015.A2_V000L1)"
UNITY_VER = "2018.4.11f1"

TOKEN_GRANT_URL = "https://ffmconnect.ppmainecoonghj.com/api/v2/oauth/guest/token:grant"
MAJOR_LOGIN_URLS = [
    "https://loginbp.ggwhitehawk.com/MajorLogin",
    "https://loginbp.ppmainecoonghj.com/MajorLogin",
]
DEFAULT_CLIENT = "https://clientbp.ppmainecoonghj.com"

REGION_LANG = {
    "IND": "hi", "BR": "pt", "USA": "en", "ID": "id", "TH": "th",
    "VN": "vi", "ME": "ar", "SG": "ms", "PK": "ur", "BD": "bn",
    "EUROPE": "fr", "RU": "ru", "NA": "en", "SAC": "es", "TW": "zh",
}

AES_KEY = bytes([89,103,38,116,99,37,68,69,117,104,54,37,90,99,94,56])
AES_IV  = bytes([54,111,121,90,68,114,50,50,69,51,121,99,104,106,77,37])


def encode_varint(n: int) -> bytes:
    if n < 0:
        n &= (1 << 64) - 1
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            b |= 0x80
        out.append(b)
        if not n:
            break
    return bytes(out)


def make_field(field_num: int, value) -> bytes:
    if isinstance(value, bool):
        return encode_varint((field_num << 3) | 0) + encode_varint(1 if value else 0)
    if isinstance(value, int):
        return encode_varint((field_num << 3) | 0) + encode_varint(value)
    if isinstance(value, dict):
        nested = build_proto(value)
        return encode_varint((field_num << 3) | 2) + encode_varint(len(nested)) + nested
    if isinstance(value, (bytes, bytearray)):
        return encode_varint((field_num << 3) | 2) + encode_varint(len(value)) + bytes(value)
    if isinstance(value, str):
        raw = value.encode("utf-8")
        return encode_varint((field_num << 3) | 2) + encode_varint(len(raw)) + raw
    return b""


def build_proto(fields: dict) -> bytes:
    return b"".join(make_field(k, v) for k, v in fields.items())


def _read_varint(buf: bytes, offset: int):
    result, shift = 0, 0
    while True:
        if offset >= len(buf):
            raise ValueError("Truncated varint")
        byte = buf[offset]
        offset += 1
        result |= (byte & 0x7F) << shift
        if not (byte & 0x80):
            return result, offset
        shift += 7
        if shift > 63:
            raise ValueError("Varint overflow")


def parse_proto_recursive(buf: bytes) -> dict:
    out, offset = {}, 0
    while offset < len(buf):
        try:
            tag, offset = _read_varint(buf, offset)
        except Exception:
            break
        fn, wt = tag >> 3, tag & 7
        if fn == 0:
            break
        try:
            if wt == 0:
                val, offset = _read_varint(buf, offset)
            elif wt == 1:
                val = buf[offset:offset + 8]
                offset += 8
            elif wt == 2:
                length, offset = _read_varint(buf, offset)
                raw = buf[offset:offset + length]
                offset += length
                nested = parse_proto_recursive(raw)
                if nested:
                    val = nested
                else:
                    try:
                        val = raw.decode("utf-8")
                    except Exception:
                        val = raw
            elif wt == 5:
                val = buf[offset:offset + 4]
                offset += 4
            else:
                break
        except Exception:
            break
        out[fn] = val
    return out


def aes_encrypt(plain: bytes) -> bytes:
    return AES.new(AES_KEY, AES.MODE_CBC, AES_IV).encrypt(pad(plain, AES.block_size))


def build_device() -> dict:
    return {
        "unique_device_id": f"01-{uuid.uuid4()}",
        "model": "iPhone12,1",
        "os": "iOS 26.2.1 / Darwin 25.2.0",
    }


async def grant_token(client: httpx.AsyncClient, uid: str, password: str, device_id: str = None) -> dict:
    if not device_id:
        device_id = f"01-{uuid.uuid4()}"
    body = {
        "source": 1,
        "password": password,
        "uid": int(uid),
        "response_type": "token",
        "device_id": device_id,
        "client_type": 1,
        "client_secret": HEX_KEY,
        "client_id": APP_ID,
    }
    headers = {
        "Host": "ffmconnect.ppmainecoonghj.com",
        "Content-Type": "application/json",
        "Connection": "keep-alive",
        "Accept": "application/json",
        "User-Agent": GRANT_UA,
        "Accept-Language": "en-GB,en;q=0.9",
        "Accept-Encoding": "gzip, deflate, br",
    }
    r = await client.post(
        TOKEN_GRANT_URL,
        headers=headers,
        content=json.dumps(body, separators=(",", ":")),
        timeout=10.0,
    )
    if r.status_code == 403:
        return {"error": "BANNED", "status": 403}
    if r.status_code != 200:
        return {"error": f"HTTP {r.status_code}", "body": r.text[:300]}
    try:
        data = r.json()
    except Exception:
        return {"error": "non-json response", "body": r.text[:300]}

    d = data.get("data") if isinstance(data, dict) else None
    if isinstance(d, dict) and d.get("access_token") and d.get("open_id"):
        return {
            "open_id": d["open_id"],
            "access_token": d["access_token"],
            "platform": int(d.get("platform", 4) or 4),
            "device_id": device_id,
        }
    if isinstance(data, dict) and data.get("access_token") and data.get("open_id"):
        return {
            "open_id": data["open_id"],
            "access_token": data["access_token"],
            "platform": int(data.get("platform", 4) or 4),
            "device_id": device_id,
        }
    return {"error": "invalid response", "body": data}


def build_minimal_login_req(open_id: str, access_token: str, platform: int = 4) -> bytes:
    """LoginReq — only 4 fields. Server returns 500 if sent full device profile."""
    plat_str = str(platform)
    return build_proto({
        1: open_id,              # open_id
        2: plat_str,             # open_id_type = "4"
        3: access_token,         # login_token
        4: plat_str,             # orign_platform_type = "4"
    })


def _parse_major_response(raw: bytes, region: str):
    # 1) Direct parse from byte 0 (working script style)
    cand = parse_proto_recursive(raw)
    if not cand or 8 not in cand:
        # 2) Fallback: scan offsets
        best, best_score = None, -1
        for off in [64, 48, 32, 80, 16, 128, 8, 96, 60, 56, 40, 24, 20, 12, 4]:
            if off >= len(raw):
                continue
            c = parse_proto_recursive(raw[off:])
            if not c:
                continue
            keys = set(c.keys())
            score = len(c) + (100 if 8 in keys else 0)
            if score > best_score:
                best, best_score = c, score
            if 8 in keys:
                break
        cand = best

    if not cand or 8 not in cand:
        return None

    server_url = DEFAULT_CLIENT
    if 16 in cand and isinstance(cand[16], str):
        host = cand[16].split(";")[0].strip()
        if host:
            server_url = "https://" + host
    elif 10 in cand and isinstance(cand[10], str):
        server_url = cand[10]

    return {
        "account_id": cand.get(1),
        "region": cand.get(2) if isinstance(cand.get(2), str) else region.upper(),
        "token": cand.get(8),
        "server_url": server_url,
        "server_time": cand.get(21) or int(time.time()),
        "aes_ak": cand.get(22) if isinstance(cand.get(22), bytes) else AES_KEY,
        "iv_i": cand.get(23) if isinstance(cand.get(23), bytes) else AES_IV,
        "raw_fields": list(cand.keys()),
    }


async def major_login(client: httpx.AsyncClient, access_token: str, open_id: str, region: str = "BD", platform: int = 4) -> dict:
    payload = aes_encrypt(build_minimal_login_req(open_id, access_token, platform))

    base_headers = {
        "User-Agent": MAJOR_UA,
        "Connection": "Keep-Alive",
        "Accept-Encoding": "gzip",
        "Content-Type": "application/octet-stream",
        "Expect": "100-continue",
        "X-Unity-Version": UNITY_VER,
        "X-GA": "v1 1",
        "ReleaseVersion": RELEASE_VERSION,
    }

    last_status = None
    last_body = b""
    for url in MAJOR_LOGIN_URLS:
        headers = dict(base_headers)
        headers["Host"] = url.replace("https://", "").split("/")[0]
        try:
            r = await client.post(url, headers=headers, content=payload, timeout=12.0)
        except Exception as e:
            last_status = None
            last_body = str(e).encode()
            continue

        last_status, last_body = r.status_code, r.content

        if r.status_code == 403:
            return {"error": "BANNED", "status": 403}
        if r.status_code != 200:
            continue

        raw = r.content
        low = raw.decode("latin1", errors="ignore").lower()
        if any(w in low for w in ("protection bypass", "suspended", "account banned", "frozen")):
            return {"error": "BANNED", "reason": "banned"}

        parsed = _parse_major_response(raw, region)
        if parsed:
            parsed.update({
                "access_token": access_token,
                "open_id": open_id,
                "platform": platform,
            })
            return parsed

    return {
        "error": f"HTTP {last_status}",
        "body": last_body[:200].hex(),
        "raw_hex_head": last_body[:64].hex(),
    }


async def get_login_data(client: httpx.AsyncClient, jwt_token: str, server_url: str = DEFAULT_CLIENT, region: str = "BD") -> dict:
    url = f"{server_url.rstrip('/')}/GetLoginData"
    host = url.replace("https://", "").replace("http://", "").split("/")[0]
    fields = {
        7: APP_VERSION,
        21: REGION_LANG.get(region.upper(), "en"),
        26: region.upper(),
        83: CLIENT_VERSION_CODE,
    }
    payload = aes_encrypt(build_proto(fields))
    headers = {
        "Host": host,
        "content-type": "application/x-www-form-urlencoded",
        "x-unity-version": UNITY_VER,
        "accept": "*/*",
        "authorization": f"Bearer {jwt_token}",
        "releaseversion": RELEASE_VERSION,
        "x-ga": "v1 1",
        "x-ga-sv": str(int(time.time())),
        "user-agent": MAJOR_UA,
    }
    r = await client.post(url, headers=headers, content=payload, timeout=10.0)
    if r.status_code != 200:
        return {"error": f"HTTP {r.status_code}"}
    raw = r.content
    for off in [0, 64, 48, 32, 80, 16, 128, 8]:
        if off >= len(raw):
            continue
        cand = parse_proto_recursive(raw[off:])
        if cand and len(cand) >= 3:
            return {
                "nickname": cand.get(4, ""),
                "level": cand.get(6, 1),
                "exp": cand.get(7, 0),
                "likes": cand.get(8, 0),
                "functional_addrs": cand.get(14, ""),
                "informational_addrs": cand.get(32, ""),
                "raw_fields": list(cand.keys()),
            }
    return {"error": "parse failed", "raw_hex_head": raw[:64].hex()}


async def generate_jwt(uid: str, password: str, region: str = "BD") -> dict:
    dev = build_device()
    async with httpx.AsyncClient(verify=False, timeout=15.0) as client:
        g = await grant_token(client, uid, password, device_id=dev["unique_device_id"])
        if "error" in g:
            return {"stage": "grant", **g}

        platform = int(g.get("platform", 4) or 4)
        m = await major_login(
            client,
            access_token=g["access_token"],
            open_id=g["open_id"],
            region=region,
            platform=platform,
        )
        if "error" in m:
            return {"stage": "major_login", "grant": g, **m}

        ld = await get_login_data(
            client,
            jwt_token=m["token"],
            server_url=m["server_url"],
            region=region,
        )

        return {
            "ok": True,
            "uid": str(uid),
            "password": password,
            "region": m["region"],
            "account_id": str(m["account_id"]),
            "nickname": ld.get("nickname") or f"U_{str(uid)[-4:]}",
            "level": ld.get("level", 1),
            "exp": ld.get("exp", 0),
            "likes": ld.get("likes", 0),
            "token": m["token"],
            "server_url": m["server_url"],
            "functional_addrs": ld.get("functional_addrs") or "202.81.106.94:39699",
            "informational_addrs": ld.get("informational_addrs") or "202.81.106.13:39801",
            "access_token": g["access_token"],
            "open_id": g["open_id"],
            "device_id": g["device_id"],
            "aes_ak": m["aes_ak"].hex() if isinstance(m["aes_ak"], (bytes, bytearray)) else str(m["aes_ak"]),
            "iv_i": m["iv_i"].hex() if isinstance(m["iv_i"], (bytes, bytearray)) else str(m["iv_i"]),
            "server_time": m["server_time"],
            "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "get_login_data": ld,
        }


app = Flask(__name__)
CORS(app)


@app.route("/", methods=["GET"])
def index():
    return jsonify({
        "service": "FF OB56 JWT Generator",
        "release": RELEASE_VERSION,
        "app_version": APP_VERSION,
        "endpoints": {
            "/token": "GET ?uid=...&password=...&region=BD",
            "/oauth": "GET ?uid=...&password=...",
            "/ping": "GET",
        },
    })


@app.route("/ping", methods=["GET"])
def ping():
    return jsonify({"pong": True, "release": RELEASE_VERSION, "time": int(time.time())})


@app.route("/token", methods=["GET"])
def token_endpoint():
    uid = request.args.get("uid")
    pw = request.args.get("password")
    region = (request.args.get("region") or "BD").upper()
    if not uid or not pw:
        return jsonify({"error": "uid and password required"}), 400
    try:
        res = asyncio.run(generate_jwt(uid, pw, region))
        return jsonify(res), 200 if res.get("ok") else 500
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/oauth", methods=["GET"])
def oauth_endpoint():
    uid = request.args.get("uid")
    pw = request.args.get("password")
    if not uid or not pw:
        return jsonify({"error": "uid and password required"}), 400
    try:
        async def _go():
            async with httpx.AsyncClient(verify=False, timeout=10.0) as c:
                return await grant_token(c, uid, pw)
        res = asyncio.run(_go())
        return jsonify(res), 200 if "access_token" in res else 500
    except Exception as e:
        return jsonify({"error": str(e)}), 500


def handler(request, response):
    return app(request.environ, response.start_response)
