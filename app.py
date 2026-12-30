# api/index.py — Free Fire OB56 JWT Generator (uses thunderFF_pb2 + level/exp)
import os
import random
import time
import uuid
from datetime import datetime, timezone

import httpx
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad
from flask import Flask, jsonify, request
from flask_cors import CORS

import thunderFF_pb2

# ===================== CONSTANTS =====================
class Config:
    CLIENT_SECRET = "2ee44819e9b4598845141067b281621874d0d5d7af9d8f7e00c1e54715b7d1e3"
    APP_ID = 100067

    # OB56 keys
    AES_KEY = b"4>!?DMF*4U+:T$.4"
    AES_IV = b"tru1*eN!tIC.b}j~"

    RELEASE_VER = "OB56"
    GAME_VERSION = "1.135.3"
    GAME_VERSION_CODE = "2019121489"
    UNITY_VERSION = "2018.4.12f1"

    URL_TOKEN_GRANT = "https://100067.connect.garena.com/api/v2/oauth/guest/token:grant"
    URL_MAJOR_LOGIN = "https://loginbp.ppmainecoonghj.com/MajorLogin"

    REGION_LANG = {
        "BD": "bn", "IND": "hi", "PK": "ur", "SG": "en", "ID": "id",
        "ME": "ar", "CIS": "ru", "TH": "th", "EU": "en", "US": "en",
        "SAC": "es", "LK": "en", "VN": "vi", "BR": "pt", "NA": "en",
    }


REGIONAL_IPS = {
    "BD": ["103.145.210.140", "103.191.178.178", "103.191.179.228", "103.205.180.12", "103.108.144.50"],
    "IND": ["103.212.144.10", "49.36.128.45", "106.51.72.18", "117.211.89.20"],
    "ME": ["178.130.120.15", "82.167.12.33", "212.100.220.14"],
    "SG": ["103.252.112.5", "118.189.15.22", "165.225.112.44"],
    "ID": ["103.10.66.12", "180.252.88.19", "114.124.200.55"],
    "PK": ["110.37.224.15", "182.185.120.25"],
}

USER_AGENTS = [
    "GarenaMSDK/4.0.44(samsung SM-E135F;Android 14;bn;BD;app 1.135.3 2019121489;)",
    "GarenaMSDK/4.0.44(Samsung SM-E135F;Android 14;en;BD;app 1.135.3 2019121489;)",
]

FIELD_22 = bytes.fromhex(
    "474752450101010074020000a1c032da9739fca9d42675b36ae2d8bb1eb62363db9e9aacf5e31b69bba429f196af2a8d"
    "07fc613241718f7b614109fa3ad737f74ed07d8102719606abe4a08b9535b4edebc820f32a71b5ec6c13691b95ff26dc"
    "3fc04c7b56961743ba398580cc82fe653005f417a05814f4d9a724a4b0c88954c141c765de7ee4833cf72db56cb65b04"
    "1440fbc85cb901eb6a8c391989645e18233d40eb488411d71cda9af027b9746d05a8d4eafa737db9dd4a876eee8ccb5a"
    "7d76ae9ac3c786a2e601bc0ebd50696a34b3b0e0e6ba74b4608cd73b3a513acda9eddc05d23dad74b4840d99e1c7abb7"
    "d880c1519806124ba63aeda42a5658e45b7311d5a7d0e1d1e17c95bb83c9f23c6d5ffa32ef2aa1314084727fff95704f"
    "5194e2f79cd02c5dd5407a31fade65f53246d7f1f2672ebad8ecbd5cef2f55358f20307b80642f2b694bb34bb51a3eeb"
    "f615f9e0dc8157f15adea4fb1187daeaf11141c5f4299bdfebf5da802ffcaa2d2c1dcda0ecba2af2fb95a03a93a60189"
    "508f1d55a3e8759fc12f1589a40be776f941250127a3a4c50cfb3c5272201181c615a479ff73b269f4d0ad427ec9579fe"
    "c714ce46821db1285f3aa6c4ac08c18d209dd1db665c497f24926fb63ffc299236bc12b8b0a8eec7b02fa1bd2a0d163b"
    "52520706a96aeda5b715144ad6f43760ac1b8e64d5513c4eb0a7beb8f1fc45acc92a8f7cee77fee3e3411a94fb81921a"
    "b347a61284d2031899677a0efe11a4fa40a46e53ff3d9e1e333de215eeaab16d8f16885c45f1a11cf28d4fe3d08f58d3"
    "4a0a326bb9bc4374fc5ebf3f8df781630b04d106791397c26a37f891aeb1722b72c3c21789f0753d63d508b2705d62a4b"
    "5671aefae8e902c041dea04bdbf71523a85bbbb3798e162133017d4751665cd1f6f3959dd5d48d7873541b8c0ade5731"
    "e94b8177f6b089"
)

_FIELD_102_BYTES = bytes.fromhex(
    "4a521717585a5f0848530e170e58110d173a5d0508545c730914076a1507525b436b5a0162"
)

_VERCFG_SIGN_CACHE = {
    "IND": "1.763c4ba554933976",
    "BD": "1.d730388340c30660",
    "SG": "1.f03abb0051baf3c6",
}
DEFAULT_VERCFG_SIGN = "1.d730388340c30660"

_REAL_CLIENT_PROFILE = {
    8:  "Android OS 14 / API-34 (UP1A.231005.007/E135FXXSEEZE2)",
    9:  "Handheld",
    10: "airtel",
    12: 1672,
    13: 750,
    14: "338",
    15: "ARMv7 VFPv3 NEON | 2002 | 8",
    16: 3702,
    17: "Mali-G52",
    18: "OpenGL ES 3.2 v1.r38p1-01bet0-mbs2v41_0.6d20ec041e51b2f2d25dfc265586ebe8",
    24: "Handheld",
    25: "samsung SM-E135F",
    41: "airtel",
    57: "7428b253defc164018c604a1ebbfebdf",
    60: 52037, 61: 5355, 62: 3723, 63: 3,
    64: 5483, 65: 52037, 66: 5483, 67: 52037,
    74: "/data/app/com.dts.freefireth-luEmAzOfnaLrcevaINXDzw==/lib/arm64",
    77: "2005116b63d621a3d42d55a46afff998|/data/app/com.dts.freefireth-luEmAzOfnaLrcevaINXDzw==/base.apk",
    94: "KqsHT3Yeqo3RLRl8efNiL3aL/1SHwlSrtK0DwNAqdkNBQz70TeVy+icaIwuR3UK4b65Uf3IG5xBFEv0uu+jQZI+rOYCmNCsXjJT4QcZaYgoaaUGG",
    96: '{"cur_rate":null,"support_etc2":false}',
    104: 53792,
    105: 1,
    106: "https://dl-bs.ggpolarbear.com/live/ABHotUpdates/|https://core-bs.ggpolarbear.com/live/ABHotUpdates/|6a424c8e961f5b2ca2bb70259b5a2685",
    107: DEFAULT_VERCFG_SIGN,
    108: FIELD_22,
}


# ===================== PROTOBUF =====================
def encode_varint(n: int) -> bytes:
    if n < 0:
        return b""
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def create_proto(fields: dict) -> bytes:
    buf = bytearray()
    for fn in sorted(int(k) for k in fields.keys()):
        val = fields[fn] if fn in fields else fields.get(str(fn))
        if val is None:
            continue
        if isinstance(val, bool):
            buf.extend(encode_varint((fn << 3) | 0))
            buf.extend(encode_varint(int(val)))
        elif isinstance(val, int):
            buf.extend(encode_varint((fn << 3) | 0))
            buf.extend(encode_varint(val))
        elif isinstance(val, str):
            enc = val.encode("utf-8")
            buf.extend(encode_varint((fn << 3) | 2))
            buf.extend(encode_varint(len(enc)))
            buf.extend(enc)
        elif isinstance(val, (bytes, bytearray)):
            buf.extend(encode_varint((fn << 3) | 2))
            buf.extend(encode_varint(len(val)))
            buf.extend(val)
        elif isinstance(val, dict):
            sub = create_proto(val)
            buf.extend(encode_varint((fn << 3) | 2))
            buf.extend(encode_varint(len(sub)))
            buf.extend(sub)
    return bytes(buf)


def _read_varint_raw(buf: bytes, offset: int):
    result, shift = 0, 0
    while True:
        if offset >= len(buf):
            raise ValueError("Truncated varint")
        b = buf[offset]
        offset += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, offset
        shift += 7
        if shift > 63:
            raise ValueError("Varint overflow")


def extract_ld_fields_raw(raw: bytes) -> dict:
    """GetLoginData raw scan: level (field 6) and exp (field 7)."""
    out = {}
    for off in (0, 64, 48, 32, 16, 8, 4):
        if off >= len(raw):
            continue
        buf = raw[off:]
        o = 0
        while o < len(buf):
            try:
                tag, o = _read_varint_raw(buf, o)
            except Exception:
                break
            fn, wt = tag >> 3, tag & 7
            if fn == 0:
                break
            try:
                if wt == 0:
                    val, o = _read_varint_raw(buf, o)
                    if fn == 6 and "level" not in out:
                        out["level"] = int(val)
                    elif fn == 7 and "exp" not in out:
                        out["exp"] = int(val)
                elif wt == 1:
                    o += 8
                elif wt == 2:
                    ln, o = _read_varint_raw(buf, o)
                    o += ln
                elif wt == 5:
                    o += 4
                else:
                    break
            except Exception:
                break
        if "level" in out and "exp" in out:
            break
    return out


# ===================== PAYLOAD BUILDERS =====================
def build_major_login_payload(access_token, open_id, platform, region="BD",
                              client_ip=None, device_id=None) -> bytes:
    device_id = device_id or f"Google|{uuid.uuid4()}"
    plat_str = str(platform)
    plat_int = int(platform) if str(platform).isdigit() else 4
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    reg_upper = region.upper()
    lang = Config.REGION_LANG.get(reg_upper, "en")

    if not client_ip:
        client_ip = random.choice(REGIONAL_IPS.get(reg_upper, REGIONAL_IPS["BD"]))

    ml = dict(_REAL_CLIENT_PROFILE)
    ml[107] = _VERCFG_SIGN_CACHE.get(reg_upper, DEFAULT_VERCFG_SIGN)
    ml.update({
        3: now_str,
        4: "free fire",
        5: 1 if plat_str in ("1", "4") else plat_int,
        7: Config.GAME_VERSION,
        11: "CarrierDataNetwork",
        19: device_id,
        20: client_ip,
        21: lang,
        22: str(open_id),
        23: plat_str,
        26: reg_upper,
        29: str(access_token),
        30: 1,
        42: "Cellular",
        73: 1, 76: 1, 78: 3, 79: 2, 81: "64",
        83: Config.GAME_VERSION_CODE,
        85: 3,
        86: "OpenGLES2",
        87: 8191,
        88: plat_int,
        92: random.randint(8000, 18000),
        93: "android",
        95: 111107,
        97: 1, 98: 1,
        99: plat_str,
        100: plat_str,
        102: _FIELD_102_BYTES,
        108: FIELD_22,
    })

    cipher = AES.new(Config.AES_KEY, AES.MODE_CBC, Config.AES_IV)
    return cipher.encrypt(pad(create_proto(ml), AES.block_size))


def build_get_login_data_payload(access_token, open_id, platform, region="BD",
                                 client_ip=None, device_id=None) -> bytes:
    device_id = device_id or f"Google|{uuid.uuid4()}"
    plat_str = str(platform)
    plat_int = int(platform) if str(platform).isdigit() else 4
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    reg_upper = region.upper()
    lang = Config.REGION_LANG.get(reg_upper, "en")

    if not client_ip:
        client_ip = random.choice(REGIONAL_IPS.get(reg_upper, REGIONAL_IPS["BD"]))

    ml = dict(_REAL_CLIENT_PROFILE)
    ml[107] = _VERCFG_SIGN_CACHE.get(reg_upper, DEFAULT_VERCFG_SIGN)
    ml.update({
        3: now_str,
        4: "free fire",
        5: 1 if plat_str in ("1", "4") else plat_int,
        7: Config.GAME_VERSION,
        11: "CarrierDataNetwork",
        19: device_id,
        20: client_ip,
        21: lang,
        22: str(open_id),
        23: plat_str,
        26: reg_upper,
        29: str(access_token),
        30: 1,
        42: "Cellular",
        73: 1, 76: 1, 78: 3, 79: 2, 81: "64",
        83: Config.GAME_VERSION_CODE,
        85: 3,
        86: "OpenGLES2",
        87: 8191,
        88: plat_int,
        92: random.randint(8000, 18000),
        93: "android",
        95: 111107,
        97: 1, 98: 1,
        99: "0",
        100: plat_str,
        102: _FIELD_102_BYTES,
        103: 1,
        108: FIELD_22,
    })

    cipher = AES.new(Config.AES_KEY, AES.MODE_CBC, Config.AES_IV)
    return cipher.encrypt(pad(create_proto(ml), AES.block_size))


# ===================== HTTP =====================
def _unity_headers(host_hdr, rver, auth_token=""):
    hdrs = {
        "Host": host_hdr,
        "Accept": "*/*",
        "Accept-Encoding": "deflate, gzip",
        "Content-Type": "application/x-www-form-urlencoded",
        "ReleaseVersion": rver,
        "User-Agent": f"UnityPlayer/{Config.UNITY_VERSION} (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
        "X-GA": "v1 1",
        "X-GA-SV": str(int(time.time())),
        "X-Unity-Version": Config.UNITY_VERSION,
    }
    if auth_token:
        hdrs["Authorization"] = f"Bearer {auth_token}"
    return hdrs


def grant_token(client: httpx.Client, uid: str, password: str):
    body = {
        "uid": int(uid) if str(uid).isdigit() else uid,
        "password": password,
        "client_id": Config.APP_ID,
        "client_secret": Config.CLIENT_SECRET,
        "client_type": 2,
        "response_type": "token",
    }
    headers = {
        "Host": "100067.connect.garena.com",
        "Accept": "application/json",
        "Accept-Encoding": "gzip",
        "Connection": "Keep-Alive",
        "Content-Type": "application/json; charset=utf-8",
        "User-Agent": random.choice(USER_AGENTS),
    }
    r = client.post(Config.URL_TOKEN_GRANT, headers=headers, json=body, timeout=10.0)
    if r.status_code == 403:
        return {"error": "BANNED"}
    if r.status_code != 200:
        return {"error": f"grant HTTP {r.status_code}", "body": r.text[:200]}
    try:
        rj = r.json()
    except Exception:
        return {"error": "grant non-json", "body": r.text[:200]}
    data = rj.get("data", rj)
    if "open_id" in data and "access_token" in data:
        return {
            "open_id": data["open_id"],
            "access_token": data["access_token"],
            "platform": int(data.get("platform", 4) or 4),
        }
    return {"error": "grant bad body", "body": rj}


def parse_major_login_response(raw: bytes):
    best = None
    best_score = -1
    best_off = 0
    for off in [0, 64, 48, 32, 80, 16, 128, 8, 96, 60, 56, 40, 24, 20, 12, 4]:
        if off >= len(raw):
            continue
        res = thunderFF_pb2.MajorLoginRes()
        try:
            res.ParseFromString(raw[off:])
        except Exception:
            continue
        if res.token and res.url:
            score = 100 + (50 if res.account_id else 0)
            if score > best_score:
                best = res
                best_score = score
                best_off = off
            break
        elif res.token:
            score = 50 + len(res.SerializeToString())
            if score > best_score:
                best = res
                best_score = score
                best_off = off
    if best is None:
        return None
    return {
        "account_id": int(best.account_id),
        "region": best.region,
        "token": best.token,
        "server_url": best.url or "https://clientbp.ppmainecoonghj.com",
        "server_time": int(best.server_time) if best.server_time else int(time.time()),
        "aes_ak": bytes(best.aes_ak) if best.aes_ak else Config.AES_KEY,
        "iv_i": bytes(best.iv_i) if best.iv_i else Config.AES_IV,
        "_offset": best_off,
    }


def parse_get_login_data_response(raw: bytes):
    out = {}
    # raw field scan for level (6) + exp (7)
    out.update(extract_ld_fields_raw(raw))

    for off in [0, 64, 48, 32, 16, 8, 4]:
        if off >= len(raw):
            continue
        res = thunderFF_pb2.GetLoginDataRes()
        try:
            res.ParseFromString(raw[off:])
        except Exception:
            continue
        if res.nickname or res.functional_addrs or res.informational_addrs:
            out.update({
                "nickname": res.nickname,
                "functional_addrs": res.functional_addrs,
                "informational_addrs": res.informational_addrs,
            })
            break
    return out


def major_login(client: httpx.Client, access_token: str, open_id: str,
                platform: int, region: str = "BD", device_id: str = None):
    device_id = device_id or f"Google|{uuid.uuid4()}"
    payload = build_major_login_payload(
        access_token, open_id, platform, region=region, device_id=device_id
    )
    url = Config.URL_MAJOR_LOGIN
    host = "loginbp.ppmainecoonghj.com"
    hdrs = _unity_headers(host, Config.RELEASE_VER)

    r = client.post(url, headers=hdrs, content=payload, timeout=10.0)
    if r.status_code == 403:
        return {"error": "BANNED"}
    if r.status_code != 200:
        return {"error": f"major HTTP {r.status_code}", "body_hex": r.content[:120].hex()}

    low = r.content.decode("latin1", errors="ignore").lower()
    if any(w in low for w in ("protection bypass", "suspended", "account banned", "frozen")):
        return {"error": "BANNED"}

    parsed = parse_major_login_response(r.content)
    if not parsed:
        return {"error": "major parse fail", "raw_hex_head": r.content[:64].hex()}

    parsed.update({
        "ok": True,
        "access_token": access_token,
        "open_id": open_id,
        "device_id": device_id,
        "platform": platform,
    })
    return parsed


def get_login_data(client: httpx.Client, access_token: str, open_id: str,
                   platform: int, jwt_token: str, server_url: str,
                   region: str = "BD", device_id: str = None):
    base = server_url.rstrip("/")
    url = f"{base}/GetLoginData"
    host = base.replace("https://", "").replace("http://", "").split("/")[0]
    payload = build_get_login_data_payload(
        access_token, open_id, platform, region=region, device_id=device_id
    )
    hdrs = _unity_headers(host, Config.RELEASE_VER, jwt_token)
    try:
        r = client.post(url, headers=hdrs, content=payload, timeout=10.0)
        if r.status_code != 200:
            return {"error": f"ld HTTP {r.status_code}"}
        return parse_get_login_data_response(r.content) or {}
    except Exception as e:
        return {"error": str(e)}


# ===================== FLASK APP =====================
app = Flask(__name__)
CORS(app)


@app.route("/", methods=["GET"])
def index():
    return jsonify({
        "service": "FF OB56 JWT Generator",
        "release": Config.RELEASE_VER,
        "endpoints": {
            "/token": "GET ?uid=...&password=...&region=BD",
            "/oauth": "GET ?uid=...&password=...",
            "/ping": "GET",
        },
    })


@app.route("/ping", methods=["GET"])
def ping():
    return jsonify({"pong": True, "release": Config.RELEASE_VER, "time": int(time.time())})


@app.route("/oauth", methods=["GET"])
def oauth_endpoint():
    uid = request.args.get("uid")
    pw = request.args.get("password")
    if not uid or not pw:
        return jsonify({"error": "uid and password required"}), 400
    with httpx.Client(verify=False, timeout=15.0) as client:
        g = grant_token(client, uid, pw)
        if "error" in g:
            return jsonify(g), 500
        return jsonify(g), 200


@app.route("/token", methods=["GET"])
def token_endpoint():
    uid = request.args.get("uid")
    pw = request.args.get("password")
    region = (request.args.get("region") or "BD").upper()
    if not uid or not pw:
        return jsonify({"error": "uid and password required"}), 400

    with httpx.Client(verify=False, timeout=15.0) as client:
        g = grant_token(client, uid, pw)
        if "error" in g:
            return jsonify({"stage": "grant", **g}), 500

        m = major_login(
            client,
            access_token=g["access_token"],
            open_id=g["open_id"],
            platform=g["platform"],
            region=region,
        )
        if "error" in m:
            return jsonify({"stage": "major_login", "grant": g, **m}), 500

        ld = get_login_data(
            client,
            access_token=g["access_token"],
            open_id=g["open_id"],
            platform=g["platform"],
            jwt_token=m["token"],
            server_url=m["server_url"],
            region=region,
            device_id=m.get("device_id"),
        )

        return jsonify({
            "ok": True,
            "uid": str(uid),
            "region": m.get("region") or region,
            "account_id": str(m.get("account_id") or ""),
            "nickname": ld.get("nickname") or f"U_{str(uid)[-4:]}",
            "level": int(ld.get("level") or 1),
            "exp": int(ld.get("exp") or 0),
            "token": m["token"],
            "server_url": m["server_url"],
            "functional_addrs": ld.get("functional_addrs") or "202.81.106.94:39699",
            "informational_addrs": ld.get("informational_addrs") or "202.81.106.13:39801",
            "access_token": g["access_token"],
            "open_id": g["open_id"],
            "device_id": m.get("device_id"),
            "server_time": m["server_time"],
            "aes_ak": m["aes_ak"].hex() if isinstance(m.get("aes_ak"), (bytes, bytearray)) else "",
            "iv_i": m["iv_i"].hex() if isinstance(m.get("iv_i"), (bytes, bytearray)) else "",
        }), 200


def handler(request, response):
    return app(request.environ, response.start_response)


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=False, threaded=True)
