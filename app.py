# api/index.py — Free Fire OB56 JWT Generator + Decrypt UI (complete)
import asyncio
import json
import random
import re
import time
import urllib.parse
import uuid
from datetime import datetime

import httpx
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
from flask import Flask, jsonify, request
from flask_cors import CORS

HEX_KEY = "2ee44819e9b4598845141067b281621874d0d5d7af9d8f7e00c1e54715b7d1e3"
APP_ID = "100067"

RELEASE_VERSION = "OB56"
APP_VERSION = "1.135.4"
CLIENT_VERSION_CODE = "2019121487"

GRANT_UA = "GarenaMSDK/4.0.34 (iPhone12,1;ios - 26.2.1;en-BD;BD;app v1.135.4 2019121487)"
MAJOR_UA = "Free%20Fire/2019121487 CFNetwork/3860.300.31 Darwin/25.2.0"
UNITY_VER = "2018.4.11f1"

TOKEN_GRANT_URL = "https://ffmconnect.ppmainecoonghj.com/api/v2/oauth/guest/token:grant"
MAJOR_LOGIN_URL = "https://loginbp.ppmainecoonghj.com/MajorLogin"
DEFAULT_CLIENT = "https://clientbp.ppmainecoonghj.com"
VER_URL = "https://version.ggwhitehawk.com/live/ver.php"

REGION_LANG = {
    "IND": "hi", "BR": "pt", "USA": "en", "ID": "id", "TH": "th",
    "VN": "vi", "ME": "ar", "SG": "ms", "PK": "ur", "BD": "bn",
    "EUROPE": "fr", "RU": "ru", "NA": "en", "SAC": "es", "TW": "zh",
}

AES_KEY = bytes([89,103,38,116,99,37,68,69,117,104,54,37,90,99,94,56])
AES_IV  = bytes([54,111,121,90,68,114,50,50,69,51,121,99,104,106,77,37])


def encode_varint(n):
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


def make_field(fn, v):
    if isinstance(v, bool):
        return encode_varint((fn << 3) | 0) + encode_varint(1 if v else 0)
    if isinstance(v, int):
        return encode_varint((fn << 3) | 0) + encode_varint(v)
    if isinstance(v, dict):
        n = build_proto(v)
        return encode_varint((fn << 3) | 2) + encode_varint(len(n)) + n
    if isinstance(v, (bytes, bytearray)):
        return encode_varint((fn << 3) | 2) + encode_varint(len(v)) + bytes(v)
    if isinstance(v, str):
        raw = v.encode("utf-8")
        return encode_varint((fn << 3) | 2) + encode_varint(len(raw)) + raw
    return b""


def build_proto(fields):
    return b"".join(make_field(k, v) for k, v in fields.items())


def _read_varint(buf, offset):
    result, shift = 0, 0
    while True:
        if offset >= len(buf):
            raise ValueError("Truncated")
        byte = buf[offset]
        offset += 1
        result |= (byte & 0x7F) << shift
        if not (byte & 0x80):
            return result, offset
        shift += 7
        if shift > 63:
            raise ValueError("Overflow")


def parse_proto_recursive(buf):
    out, off = {}, 0
    while off < len(buf):
        try:
            tag, off = _read_varint(buf, off)
        except Exception:
            break
        fn, wt = tag >> 3, tag & 7
        if fn == 0:
            break
        try:
            if wt == 0:
                val, off = _read_varint(buf, off)
            elif wt == 1:
                val = buf[off:off + 8]; off += 8
            elif wt == 2:
                ln, off = _read_varint(buf, off)
                raw = buf[off:off + ln]; off += ln
                nested = parse_proto_recursive(raw)
                if nested:
                    val = nested
                else:
                    try:
                        val = raw.decode("utf-8")
                    except Exception:
                        val = raw
            elif wt == 5:
                val = buf[off:off + 4]; off += 4
            else:
                break
        except Exception:
            break
        out[fn] = val
    return out


def jsonify_proto(obj):
    if isinstance(obj, dict):
        return {str(k): jsonify_proto(v) for k, v in obj.items()}
    if isinstance(obj, (bytes, bytearray)):
        try:
            s = bytes(obj).decode("utf-8")
            if s and all(32 <= ord(c) < 127 or c in "\n\r\t" for c in s):
                return {"_type": "bytes_ascii", "hex": bytes(obj).hex(), "text": s}
        except Exception:
            pass
        return {"_type": "bytes", "hex": bytes(obj).hex()}
    return obj


def aes_encrypt(p):
    return AES.new(AES_KEY, AES.MODE_CBC, AES_IV).encrypt(pad(p, AES.block_size))


def aes_decrypt(c):
    return unpad(AES.new(AES_KEY, AES.MODE_CBC, AES_IV).decrypt(c), AES.block_size)


async def fetch_ver_config(client, region="BD"):
    lang = REGION_LANG.get(region.upper(), "en")
    url = (
        f"{VER_URL}?version={APP_VERSION}&lang={lang}&device=android"
        f"&channel=android&appstore=googleplay&region={region.upper()}"
        f"&whitelist_version=1.3.0&whitelist_sp_version=1.0.0"
    )
    try:
        r = await client.get(url, timeout=8.0)
        if r.status_code == 200:
            return r.json()
    except Exception as e:
        return {"error": str(e)}
    return {"error": f"HTTP {r.status_code}"}


async def grant_token(client, uid, password, device_id=None):
    if not device_id:
        device_id = f"01-{uuid.uuid4()}"
    body = {
        "source": 1, "password": password, "uid": int(uid),
        "response_type": "token", "device_id": device_id,
        "client_type": 1, "client_secret": HEX_KEY, "client_id": APP_ID,
    }
    headers = {
        "Host": "ffmconnect.ppmainecoonghj.com",
        "Content-Type": "application/json", "Connection": "keep-alive",
        "Accept": "application/json", "User-Agent": GRANT_UA,
        "Accept-Language": "en-GB,en;q=0.9",
        "Accept-Encoding": "gzip, deflate, br",
    }
    r = await client.post(
        TOKEN_GRANT_URL, headers=headers,
        content=json.dumps(body, separators=(",", ":")), timeout=10.0,
    )
    if r.status_code == 403:
        return {"error": "BANNED", "status": 403}
    if r.status_code != 200:
        return {"error": f"HTTP {r.status_code}", "body": r.text[:300]}
    try:
        data = r.json()
    except Exception:
        return {"error": "non-json", "body": r.text[:300]}
    d = data.get("data") if isinstance(data, dict) else None
    for src in (d, data):
        if isinstance(src, dict) and src.get("access_token") and src.get("open_id"):
            return {
                "open_id": src["open_id"],
                "access_token": src["access_token"],
                "platform": int(src.get("platform", 4) or 4),
                "device_id": device_id,
            }
    return {"error": "invalid response", "body": data}


def build_major_fields(access_token, open_id, device_id, region="BD",
                       platform=1, ver_cfg=None, app_version=None,
                       is_ios=True, security_variant="random"):
    now = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")
    lang = REGION_LANG.get(region.upper(), "en")
    plat_str = str(platform)
    app_ver = str(app_version or APP_VERSION)

    ver_cfg = ver_cfg or {}
    vercfg_sign = str(ver_cfg.get("vercfg_sign") or "c8e41b7a93f02d56e1a94c7b8203f5d1")
    hotfix_hash = str(ver_cfg.get("hotfix_hash") or "6b2078db9d22dd98f8e9386a39af8462")
    hotfix_url = str(
        ver_cfg.get("hotfix_url")
        or "https://dl-bs.ggpolarbear.com/live/ABHotUpdates/"
        "|https://core-bs.ggpolarbear.com/live/ABHotUpdates/|" + hotfix_hash
    )

    if is_ios:
        os_ver = "iOS 26.2.1 / Darwin 25.2.0"
        model = "iPhone12,1"
        cpu = "ARM64E | 2650 | 6"
        gpu = "Apple GPU"
        gpu_ver = "Metal 3.0"
        graphics_api = "Metal"
        channel = "ios"
        lib_path = "/private/var/containers/Bundle/Application/FreeFire.app/Frameworks"
        apk_path = "7428b253defc164018c604a1ebbfebdf|/private/var/containers/Bundle/Application/FreeFire.app"
        lib_arch_int, cpu_arch, cpu_arch_int = 3, "64", 2
        sw, sh, dpi, mem = 828, 1792, "326", 3702
        carrier = "Carrier"
        ctype = "WiFi"
    else:
        os_ver = "Android OS 14 / API-34 (UP1A.231005.007/E135FXXSEEZE2)"
        model = "samsung SM-E135F"
        cpu = "ARMv7 VFPv3 NEON | 2002 | 8"
        gpu = "Mali-G52"
        gpu_ver = "OpenGL ES 3.2 v1.r38p1-01bet0-mbs2v41_0.6d20ec041e51b2f2d25dfc265586ebe8"
        graphics_api = "OpenGLES2"
        channel = "android"
        lib_path = "/data/app/~~yACsV8QOk9OexgajWQP30A==/com.dts.freefireth-Bi_wPVrrhYM2nYncc29q7Q==/lib/arm"
        apk_path = "7428b253defc164018c604a1ebbfebdf|/data/app/~~yACsV8QOk9OexgajWQP30A==/com.dts.freefireth-Bi_wPVrrhYM2nYncc29q7Q==/base.apk"
        lib_arch_int, cpu_arch, cpu_arch_int = 2, "32", 1
        sw, sh, dpi, mem = 1672, 750, "338", 3702
        carrier = "airtel"
        ctype = "Cellular"

    fields = {
        3: now,
        4: "free fire",
        5: platform,
        7: app_ver,
        8: os_ver,
        9: model,
        10: carrier,
        11: ctype,
        12: sw,
        13: sh,
        14: dpi,
        15: cpu,
        16: mem,
        17: gpu,
        18: gpu_ver,
        19: device_id,
        20: "148.222.66.1",
        21: lang,
        22: open_id,
        23: plat_str,
        24: "Handheld",
        26: region.upper(),
        29: access_token,
        30: 1,
        41: carrier,
        42: ctype,
        57: "7428b253defc164018c604a1ebbfebdf",
        60: 52037, 61: 5355, 62: 3723, 63: 3,
        64: 5483, 65: 52037, 66: 5483, 67: 52037,
        73: lib_arch_int,
        74: lib_path,
        76: 1,
        77: apk_path,
        78: 3,
        79: cpu_arch_int,
        81: cpu_arch,
        83: CLIENT_VERSION_CODE,
        86: graphics_api,
        87: 8191,
        88: platform,
        92: random.randint(8000, 18000),
        93: channel,
        94: b"KqsHT3Yeqo3RLRl8efNiL3aL/1SHwlSrtK0DwNAqdkNBQz70TeVy+icaIwuR3UK4b65Uf3IG5xBFEv0uu+jQZI+rOYCmNCsXjJT4QcZaYgoaaUGG",
        95: 111207,
        96: '{"cur_rate":null,"support_etc2":false}',
        97: 1, 98: 1,
        99: plat_str,
        100: plat_str,
        102: bytes.fromhex("4503454457550c0766") if is_ios else bytes.fromhex("43014246555d055663"),
        103: 1,
        104: 53792,
        105: 1,
        106: hotfix_url,
        107: vercfg_sign,
    }

    if security_variant == "random":
        fields[25] = {6: 6, 8: random.getrandbits(63)}
    elif security_variant == "zero":
        fields[25] = {6: 6, 8: 0}
    elif security_variant == "vercfg_hex":
        try:
            fields[25] = {6: 6, 8: int(vercfg_sign[:16], 16)}
        except Exception:
            fields[25] = {6: 6, 8: 0}
    return fields


def _parse_major_response(raw, region):
    best, best_score = None, -1
    for off in [0, 64, 48, 32, 80, 16, 128, 8, 96, 60, 56, 40, 24, 20, 12, 4]:
        if off >= len(raw):
            continue
        cand = parse_proto_recursive(raw[off:])
        if not cand:
            continue
        keys = set(cand.keys())
        score = len(cand) + (100 if 8 in keys else 0) + (50 if (16 in keys or 10 in keys) else 0)
        if score > best_score:
            best, best_score = cand, score
        if 8 in keys and (16 in keys or 10 in keys):
            break
    if not best or 8 not in best:
        return None

    server_url = DEFAULT_CLIENT
    if 16 in best and isinstance(best[16], str):
        host = best[16].split(";")[0].strip()
        if host:
            server_url = "https://" + host
    elif 10 in best and isinstance(best[10], str):
        server_url = best[10]

    return {
        "account_id": best.get(1),
        "region": best.get(2) if isinstance(best.get(2), str) else region.upper(),
        "token": best.get(8),
        "server_url": server_url,
        "server_time": best.get(21) or int(time.time()),
        "aes_ak": best.get(22) if isinstance(best.get(22), bytes) else AES_KEY,
        "iv_i": best.get(23) if isinstance(best.get(23), bytes) else AES_IV,
        "raw_fields": list(best.keys()),
    }


async def major_login(client, access_token, open_id, device_id,
                      region="BD", platform=1, ver_cfg=None, app_version=None):
    attempts_info = []
    real_ver = (ver_cfg or {}).get("remote_version") or app_version or APP_VERSION

    variants = [
        {"platform": 1, "is_ios": True, "sec": "random"},
        {"platform": 1, "is_ios": True, "sec": "zero"},
        {"platform": 1, "is_ios": True, "sec": "vercfg_hex"},
        {"platform": 4, "is_ios": False, "sec": "random"},
    ]

    for v in variants:
        fields = build_major_fields(
            access_token, open_id, device_id, region,
            platform=v["platform"], ver_cfg=ver_cfg, app_version=real_ver,
            is_ios=v["is_ios"], security_variant=v["sec"],
        )
        payload = aes_encrypt(build_proto(fields))

        headers = {
            "Host": "loginbp.ppmainecoonghj.com",
            "content-type": "application/x-www-form-urlencoded",
            "x-unity-version": UNITY_VER,
            "accept": "*/*",
            "authorization": "Bearer",
            "releaseversion": RELEASE_VERSION,
            "x-ga": "v1 1",
            "priority": "u=3, i",
            "accept-language": "en-GB,en;q=0.9",
            "accept-encoding": "gzip, deflate, br",
            "x-ga-sv": str(int(time.time())),
            "user-agent": MAJOR_UA,
        }

        r = await client.post(MAJOR_LOGIN_URL, headers=headers, content=payload, timeout=12.0)
        attempts_info.append({
            "variant": v, "status": r.status_code,
            "body_preview": r.content[:60].decode("latin1", errors="replace").replace("\n", "\\n"),
        })

        if r.status_code == 403:
            return {"error": "BANNED", "status": 403}
        if r.status_code == 200:
            raw = r.content
            low = raw.decode("latin1", errors="ignore").lower()
            if any(w in low for w in ("protection bypass", "suspended", "account banned", "frozen")):
                return {"error": "BANNED", "reason": "banned"}
            parsed = _parse_major_response(raw, region)
            if parsed:
                parsed.update({
                    "access_token": access_token,
                    "open_id": open_id,
                    "device_id": device_id,
                    "platform": v["platform"],
                    "variant_used": v,
                })
                return parsed

    return {"error": "all variants failed", "attempts": attempts_info}


async def get_login_data(client, jwt_token, server_url=DEFAULT_CLIENT, region="BD"):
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


async def generate_jwt(uid, password, region="BD"):
    device_id = f"01-{uuid.uuid4()}"
    async with httpx.AsyncClient(verify=False, timeout=15.0) as client:
        ver_cfg = await fetch_ver_config(client, region)
        g = await grant_token(client, uid, password, device_id=device_id)
        if "error" in g:
            return {"stage": "grant", **g}

        platform = int(g.get("platform", 4) or 4)
        m = await major_login(
            client,
            access_token=g["access_token"],
            open_id=g["open_id"],
            device_id=g["device_id"],
            region=region,
            platform=platform,
            ver_cfg=ver_cfg,
        )
        if "error" in m:
            return {"stage": "major_login", "grant": g, "ver_cfg": ver_cfg, **m}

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


def decode_capture_input(text):
    if not text:
        return None, "empty input"
    t = text.strip()
    compact = re.sub(r"\s+", "", t)

    if re.fullmatch(r"[0-9a-fA-F]+", compact) and len(compact) >= 32 and len(compact) % 2 == 0:
        try:
            b = bytes.fromhex(compact)
            return b, f"hex ({len(b)} bytes)"
        except Exception as e:
            return None, f"hex error: {e}"

    if "%" in t:
        try:
            b = urllib.parse.unquote_to_bytes(t)
            return b, f"url-decoded ({len(b)} bytes)"
        except Exception as e:
            return None, f"url-decode error: {e}"

    try:
        b = t.encode("latin-1")
        return b, f"latin1 ({len(b)} bytes)"
    except Exception:
        pass
    try:
        b = t.encode("utf-8")
        return b, f"utf8 ({len(b)} bytes)"
    except Exception as e:
        return None, f"encode error: {e}"


def decrypt_payload_bytes(cipher):
    if len(cipher) == 0:
        return None, "empty bytes"
    if len(cipher) % 16 != 0:
        return None, f"len {len(cipher)} not multiple of 16 (expected 1152)"
    try:
        plain = aes_decrypt(cipher)
    except Exception as e:
        return None, f"aes decrypt failed: {e}"
    parsed = parse_proto_recursive(plain)
    return {
        "plain_len": len(plain),
        "plain_hex": plain.hex(),
        "fields": jsonify_proto(parsed),
        "field_keys": list(parsed.keys()),
    }, None


app = Flask(__name__)
CORS(app)


@app.route("/", methods=["GET"])
def index():
    return jsonify({
        "service": "FF OB56 JWT Generator + Decryptor",
        "release": RELEASE_VERSION,
        "app_version": APP_VERSION,
        "endpoints": {
            "/token": "GET ?uid=...&password=...&region=BD",
            "/oauth": "GET ?uid=...&password=...",
            "/ver": "GET ?region=BD",
            "/decrypt": "GET/POST (HTML form or hex/data)",
            "/ping": "GET",
        },
    })


@app.route("/ping", methods=["GET"])
def ping():
    return jsonify({"pong": True, "release": RELEASE_VERSION, "time": int(time.time())})


@app.route("/ver", methods=["GET"])
def ver_endpoint():
    region = (request.args.get("region") or "BD").upper()
    async def _go():
        async with httpx.AsyncClient(verify=False, timeout=10.0) as c:
            return await fetch_ver_config(c, region)
    try:
        return jsonify(asyncio.run(_go()))
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/decrypt", methods=["GET", "POST"])
def decrypt_endpoint():
    if request.method == "GET" and not (request.args.get("hex") or request.args.get("data")):
        html = """<!doctype html>
<html><head><meta name="viewport" content="width=device-width,initial-scale=1">
<title>FF Capture Decrypt</title></head>
<body style="font-family:sans-serif;padding:16px;background:#111;color:#eee">
<h2>OB56 MajorLogin Decrypt</h2>
<p>Capture app theke <b>Hex</b> tab er puro body paste koro (URL Decode/text na):</p>
<form method="POST">
<textarea name="data" rows="10" style="width:100%;padding:8px;font-size:14px;background:#222;color:#eee;border:1px solid #444"></textarea><br><br>
<button type="submit" style="padding:10px 18px;font-size:16px">Decrypt</button>
</form>
</body></html>"""
        return html

    raw_input = ""
    if request.method == "POST":
        raw_input = request.form.get("data") or (request.get_json(silent=True) or {}).get("data", "") or ""
    else:
        raw_input = request.args.get("hex") or request.args.get("data") or ""

    cipher, how = decode_capture_input(raw_input)
    if cipher is None:
        return jsonify({"error": how}), 400

    result, err = decrypt_payload_bytes(cipher)
    if err:
        return jsonify({
            "error": err,
            "cipher_len": len(cipher),
            "decoded_as": how,
            "cipher_head_hex": cipher[:32].hex(),
        }), 400

    result["decoded_as"] = how
    result["cipher_len"] = len(cipher)
    return jsonify(result)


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
