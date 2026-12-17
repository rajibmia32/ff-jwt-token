import os
import sys
import json
import time
import gzip
import uuid
import base64
import asyncio
import aiohttp
import urllib3
import requests
from io import BytesIO
from datetime import datetime, timezone
from concurrent.futures import ThreadPoolExecutor

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad
from google.protobuf import json_format
from google.protobuf import descriptor_pool as _descriptor_pool
from google.protobuf import symbol_database as _symbol_database
from google.protobuf.internal import builder as _builder
from flask import Flask, request, jsonify
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

try:
    import orjson
    def _json_loads(s): return orjson.loads(s)
except ImportError:
    def _json_loads(s): return json.loads(s)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, BASE_DIR)

import MajoRLoGinrEs_pb2

# ============================================================
# INLINED FreeFire.proto DESCRIPTOR (LoginReq + LoginRes)
# ============================================================
_ff_sym_db = _symbol_database.Default()
_FF_DESCRIPTOR = _descriptor_pool.Default().AddSerializedFile(
    base64.b64decode("Cg5GcmVlRmlyZS5wcm90byJjCghMb2dpblJlcRIPCgdvcGVuX2lkGBYgASgJEhQKDG9wZW5faWRfdHlwZRgXIAEoCRITCgtsb2dpbl90b2tlbhgdIAEoCRIbChNvcmlnbl9wbGF0Zm9ybV90eXBlGGMgASgJIl0KEEJsYWNrbGlzdEluZm9SZXMSHgoKYmFuX3JlYXNvbhgBIAEoDjIKLkJhblJlYXNvbhIXCg9leHBpcmVfZHVyYXRpb24YAiABKA0SEAoIYmFuX3RpbWUYAyABKA0iZgoOTG9naW5RdWV1ZUluZm8SDQoFYWxsb3cYASABKAgSFgoOcXVldWVfcG9zaXRpb24YAiABKA0SFgoObmVlZF93YWl0X3NlY3MYAyABKA0SFQoNcXVldWVfaXNfZnVsbBgEIAEoCCKgAwoITG9naW5SZXMSEgoKYWNjb3VudF9pZBgBIAEoBBITCgtsb2NrX3JlZ2lvbhgCIAEoCRITCgtub3RpX3JlZ2lvbhgDIAEoCRIRCglpcF9yZWdpb24YBCABKAkSGQoRYWdvcmFfZW52aXJvbm1lbnQYBSABKAkSGQoRbmV3X2FjdGl2ZV9yZWdpb24YBiABKAkSGQoRcmVjb21tZW5kX3JlZ2lvbnMYByADKAkSDQoFdG9rZW4YCCABKAkSCwoDdHRsGAkgASgNEhIKCnNlcnZlcl91cmwYCiABKAkSFgoOZW11bGF0b3Jfc2NvcmUYCyABKA0SJAoJYmxhY2tsaXN0GAwgASgLMhEuQmxhY2tsaXN0SW5mb1JlcxIjCgpxdWV1ZV9pbmZvGA0gASgLMg8uTG9naW5RdWV1ZUluZm8SDgoGdHBfdXJsGA4gASgJEhUKDWFwcF9zZXJ2ZXJfaWQYDyABKA0SDwoHYW5vX3VybBgQIAEoCRIPCgdpcF9jaXR5GBEgASgJEhYKDmlwX3N1YmRpdmlzaW9uGBIgASgJKqgBCglCYW5SZWFzb24SFgoSQkFOX1JFQVNPTl9VTktOT1dOEAASGwoXQkFOX1JFQVNPTl9JTl9HQU1FX0FVVE8QARIVChFCQU5fUkVBU09OX1JFRlVORBACEhUKEUJBTl9SRUFTT05fT1RIRVJTEAMSFgoSQkFOX1JFQVNPTl9TS0lOTU9EEAQSIAobQkFOX1JFQVNPTl9JTl9HQU1FX0FVVE9fTkVXEPYHYgZwcm90bzM=")
)
_ff_globals = {}
_builder.BuildMessageAndEnumDescriptors(_FF_DESCRIPTOR, _ff_globals)
_builder.BuildTopDescriptorsAndMessages(_FF_DESCRIPTOR, "FreeFire_pb2", _ff_globals)
FFLoginReq = _ff_globals["LoginReq"]
FFLoginRes = _ff_globals["LoginRes"]

app = Flask(__name__)
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# ============================================================
# CONFIG — OB56 (Captured from ProxyPin)
# ============================================================
MajorLoginHost       = "loginbp.ppmainecoonghj.com"
MajorLoginPath       = "/MajorLogin"
FreeFireVersion      = "OB56"

GUEST_OAUTH_PRIMARY  = "https://ffmconnect.ppmainecoonghj.com/api/v2/oauth/guest/token:grant"
GUEST_OAUTH_FALLBACK = "https://ffmconnect.live.gop.garenanow.com/oauth/guest/token/grant"
CLIENT_ID            = 100067
CLIENT_SECRET        = "2ee44819e9b4598845141067b281621874d0d5d7af9d8f7e00c1e54715b7d1e3"

DEFAULT_X_GA_SV      = "1797543866"
DEFAULT_UA_MAJOR     = "Free%20Fire/2019121487 CFNetwork/3860.300.31 Darwin/25.2.0"
DEFAULT_UA_OAUTH     = "GarenaMSDK/4.0.34 (iPhone12,1;ios - 26.2.1;en-BD;BD;app v1.135.1 2019121487)"

AES_KEY              = base64.b64decode("WWcmdGMlREV1aDYlWmNeOA==")
AES_IV               = base64.b64decode("Nm95WkRyMjJFM3ljaGpNJQ==")

OAUTH_TIMEOUT_TOTAL  = 8
TOKEN_TIMEOUT_TOTAL  = 12
TOKEN_MAX_ATTEMPTS   = 3
TOKEN_RETRY_SLEEP    = 0.5
TOKEN_EXPIRY_HOURS   = 5

MAJOR_LOGIN_EXECUTOR = ThreadPoolExecutor(max_workers=8, thread_name_prefix="ff_jwt_major")
_major_login_session = requests.Session()
_retry_cfg = Retry(total=1, backoff_factor=0.2, status_forcelist=[502, 503, 504])
_adapter = HTTPAdapter(pool_connections=16, pool_maxsize=16, max_retries=_retry_cfg)
_major_login_session.mount("https://", _adapter)
_major_login_session.mount("http://", _adapter)
_major_login_session.verify = False


# ============================================================
# CRYPTO & DYNAMIC PROTOBUF PARSER
# ============================================================
def aes_cbc_encrypt_bytes(plaintext: bytes) -> bytes:
    cipher = AES.new(AES_KEY, AES.MODE_CBC, AES_IV)
    return cipher.encrypt(pad(plaintext, AES.block_size))


def _try_parse_ff_login_res(data: bytes):
    try:
        msg = FFLoginRes()
        msg.ParseFromString(data)
        if msg.account_id and msg.account_id > 0:
            return json_format.MessageToDict(msg, preserving_proto_field_name=True)
    except Exception:
        pass
    return None


def _try_parse_major_login_res(data: bytes):
    try:
        m = MajoRLoGinrEs_pb2.MajorLoginRes()
        m.ParseFromString(data)
        if m.account_id > 0 or m.token or m.blacklist.ban_reason > 0 or m.blacklist.expire_duration > 0:
            return {
                "account_id": m.account_id,
                "lock_region": m.lock_region,
                "noti_region": m.noti_region,
                "token": m.token,
                "server_url": m.server_url,
                "blacklist": {
                    "ban_reason": m.blacklist.ban_reason,
                    "expire_duration": m.blacklist.expire_duration,
                    "ban_time": m.blacklist.ban_time,
                } if (m.blacklist.ban_reason > 0 or m.blacklist.expire_duration > 0) else {},
            }
    except Exception:
        pass
    return None


def extract_login_res_dynamic(raw: bytes) -> dict:
    for parser in (_try_parse_ff_login_res, _try_parse_major_login_res):
        parsed = parser(raw)
        if parsed:
            return parsed

    idx = 0
    while True:
        idx = raw.find(b"\x08", idx)
        if idx == -1:
            break
        for parser in (_try_parse_ff_login_res, _try_parse_major_login_res):
            parsed = parser(raw[idx:])
            if parsed:
                return parsed
        idx += 1

    jwt_marker = raw.find(b"eyJhbGciOiJIUzI1NiIs")
    if jwt_marker != -1:
        for i in range(jwt_marker - 1, max(jwt_marker - 300, -1), -1):
            if raw[i] == 0x42:
                for parser in (_try_parse_ff_login_res, _try_parse_major_login_res):
                    parsed = parser(raw[i:])
                    if parsed:
                        return parsed
                break
        end_idx = jwt_marker
        while end_idx < len(raw) and (33 <= raw[end_idx] <= 126):
            end_idx += 1
        candidate_jwt = raw[jwt_marker:end_idx].decode("ascii", errors="ignore")
        if candidate_jwt.count(".") == 2:
            return {"token": candidate_jwt, "account_id": 0}

    return {}


def decode_jwt(token: str) -> dict:
    try:
        if not token or not isinstance(token, str):
            return {}
        parts = token.split(".")
        if len(parts) != 3:
            return {}
        payload_b64 = parts[1] + "=" * (-len(parts[1]) % 4)
        raw = base64.urlsafe_b64decode(payload_b64)
        return _json_loads(raw.decode("utf-8"))
    except Exception:
        return {}


def _build_login_req_variants(access_token: str, open_id: str):
    variants = []

    m1 = FFLoginReq()
    m1.open_id = str(open_id)
    m1.open_id_type = "4"
    m1.login_token = str(access_token)
    m1.orign_platform_type = "4"
    variants.append(("v1_plat4", aes_cbc_encrypt_bytes(m1.SerializeToString())))

    m2 = FFLoginReq()
    m2.open_id = str(open_id)
    m2.open_id_type = "1"
    m2.login_token = str(access_token)
    m2.orign_platform_type = "4"
    variants.append(("v2_idtype1", aes_cbc_encrypt_bytes(m2.SerializeToString())))

    m3 = FFLoginReq()
    m3.open_id = str(open_id)
    m3.open_id_type = "4"
    m3.login_token = str(access_token)
    m3.orign_platform_type = "1"
    variants.append(("v3_plat1", aes_cbc_encrypt_bytes(m3.SerializeToString())))

    return variants


# ============================================================
# OAUTH + MAJOR LOGIN (OB56)
# ============================================================
def _extract_oauth_pair(text_body: str):
    j = _json_loads(text_body)
    if not isinstance(j, dict):
        return None, None, None
    at = j.get("access_token") or j.get("open_access_token")
    oid = j.get("open_id")
    if at and oid:
        return str(at), str(oid), None
    data_obj = j.get("data")
    if isinstance(data_obj, dict):
        at2 = data_obj.get("access_token") or data_obj.get("open_access_token")
        oid2 = data_obj.get("open_id")
        if at2 and oid2:
            return str(at2), str(oid2), None
    code = j.get("code")
    err_msg = j.get("msg") or j.get("error") or f"code_{code}"
    return None, None, f"oauth_code_{code}:{err_msg}"


async def _async_oauth(session, uid: str, password: str):
    json_payload = {
        "source": 1,
        "password": str(password),
        "uid": int(uid) if str(uid).isdigit() else str(uid),
        "response_type": "token",
        "device_id": str(uuid.uuid4()),
        "client_type": 1,
        "client_secret": CLIENT_SECRET,
        "client_id": str(CLIENT_ID),
    }
    json_headers = {
        "User-Agent": DEFAULT_UA_OAUTH,
        "Accept": "application/json",
        "Accept-Language": "en-GB,en;q=0.9",
        "Accept-Encoding": "gzip, deflate",
        "Content-Type": "application/json",
    }

    last_err = "oauth_unknown"
    try:
        async with session.post(
            GUEST_OAUTH_PRIMARY,
            json=json_payload,
            headers=json_headers,
            timeout=aiohttp.ClientTimeout(total=OAUTH_TIMEOUT_TOTAL, connect=3),
        ) as r:
            text_body = await r.text()
            if r.status == 200:
                at, oid, err_detail = _extract_oauth_pair(text_body)
                if at and oid:
                    return at, oid, "ok", False
                last_err = err_detail or "oauth_missing_token"
                is_perm_bad = any(
                    k in last_err.lower()
                    for k in ("1002", "1004", "1005", "1006", "2001", "2003", "auth_error", "ban")
                )
                if is_perm_bad:
                    return None, None, last_err, True
            else:
                last_err = f"oauth_http_{r.status}"
                if r.status == 400 and ("1002" in text_body or "auth_error" in text_body):
                    return None, None, last_err, True
    except asyncio.TimeoutError:
        last_err = "oauth_timeout"
    except Exception as e:
        last_err = f"oauth_err:{e}"

    form_payload = {
        "uid": str(uid),
        "password": str(password),
        "response_type": "token",
        "client_type": "2",
        "client_secret": CLIENT_SECRET,
        "client_id": str(CLIENT_ID),
    }
    form_headers = {
        "User-Agent": "UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
        "Connection": "Keep-Alive",
        "Accept-Encoding": "gzip",
        "Content-Type": "application/x-www-form-urlencoded",
    }
    try:
        async with session.post(
            GUEST_OAUTH_FALLBACK,
            data=form_payload,
            headers=form_headers,
            timeout=aiohttp.ClientTimeout(total=OAUTH_TIMEOUT_TOTAL, connect=3),
        ) as r2:
            text_body2 = await r2.text()
            if r2.status == 200:
                at, oid, err_detail = _extract_oauth_pair(text_body2)
                if at and oid:
                    return at, oid, "ok", False
                last_err = err_detail or last_err
            else:
                last_err = f"oauth_fb_http_{r2.status}"
    except Exception:
        pass

    return None, None, last_err, False


def _sync_major_login(access_token: str, open_id: str):
    payload_variants = _build_login_req_variants(access_token, open_id)
    last_err = "unknown"

    rel_ver = FreeFireVersion
    headers = {
        "User-Agent": DEFAULT_UA_MAJOR,
        "Accept": "*/*",
        "Accept-Language": "en-GB,en;q=0.9",
        "Accept-Encoding": "gzip, deflate, br",
        "X-Ga-Sv": DEFAULT_X_GA_SV,
        "Authorization": "Bearer",
        "X-Ga": "v1 1",
        "Priority": "u=3, i",
        "Releaseversion": rel_ver,
        "Content-Type": "application/x-www-form-urlencoded",
        "X-Unity-Version": "2018.4.12f1",
    }

    for v_name, encrypted_body in payload_variants:
        try:
            r = _major_login_session.post(
                f"https://{MajorLoginHost}{MajorLoginPath}",
                data=encrypted_body,
                headers=headers,
                timeout=TOKEN_TIMEOUT_TOTAL,
            )
            raw = r.content
            if r.headers.get("Content-Encoding") == "gzip" and raw[:2] == b"\x1f\x8b":
                with gzip.GzipFile(fileobj=BytesIO(raw)) as f:
                    raw = f.read()

            if r.status_code in (200, 201) and raw:
                return raw, f"{rel_ver}_{v_name}", None

            err_body = raw[:80].decode("utf-8", errors="ignore").strip() if raw else ""
            last_err = f"major_http_{r.status_code}_{rel_ver}_{v_name}" + (f":{err_body}" if err_body else "")
            if r.status_code != 500:
                break
        except Exception as e:
            last_err = f"major_err_{rel_ver}_{v_name}:{e}"

    return None, None, last_err


async def generate_single_jwt(uid: str, password: str) -> dict:
    loop = asyncio.get_running_loop()
    last_reason = "unknown"
    last_raw_hex = ""

    connector = aiohttp.TCPConnector(ssl=False)
    async with aiohttp.ClientSession(connector=connector) as session:
        for attempt in range(TOKEN_MAX_ATTEMPTS):
            at, oid, oauth_status, is_perm_bad = await _async_oauth(session, uid, password)
            if not at or not oid:
                last_reason = oauth_status
                if is_perm_bad:
                    return {
                        "status": "banned",
                        "uid": str(uid),
                        "error": f"Invalid/Blocked Guest Account ({oauth_status})",
                    }
                if attempt < TOKEN_MAX_ATTEMPTS - 1:
                    await asyncio.sleep(TOKEN_RETRY_SLEEP * (attempt + 1))
                continue

            raw, used_ver, err = await loop.run_in_executor(
                MAJOR_LOGIN_EXECUTOR, _sync_major_login, at, oid
            )
            if not raw:
                last_reason = err or "empty_major_response"
                if attempt < TOKEN_MAX_ATTEMPTS - 1:
                    await asyncio.sleep(TOKEN_RETRY_SLEEP * (attempt + 1))
                continue

            last_raw_hex = raw[:120].hex()
            msg = extract_login_res_dynamic(raw)
            if not msg:
                last_reason = f"parse_failed_{used_ver} (len={len(raw)})"
                if attempt < TOKEN_MAX_ATTEMPTS - 1:
                    await asyncio.sleep(TOKEN_RETRY_SLEEP * (attempt + 1))
                continue

            bl = msg.get("blacklist") or {}
            ban_reason = bl.get("ban_reason")
            expire_dur = bl.get("expire_duration", 0)
            if ban_reason and str(ban_reason) not in {"0", "BAN_REASON_UNKNOWN"}:
                return {
                    "status": "banned",
                    "uid": str(uid),
                    "ban_reason": ban_reason,
                    "expire_duration": expire_dur,
                    "error": f"MajorLogin Blacklist (reason={ban_reason}, duration={expire_dur}s)",
                }

            token = msg.get("token", "")
            if not token:
                last_reason = f"no_jwt_token_in_res_{used_ver}"
                if attempt < TOKEN_MAX_ATTEMPTS - 1:
                    await asyncio.sleep(TOKEN_RETRY_SLEEP * (attempt + 1))
                continue

            payload = decode_jwt(token)
            exp = payload.get("exp", int(time.time()) + (TOKEN_EXPIRY_HOURS * 3600))
            expires_at = datetime.fromtimestamp(exp, tz=timezone.utc).isoformat()
            lock_region = (
                msg.get("lock_region")
                or msg.get("lockRegion")
                or msg.get("noti_region")
                or msg.get("notiRegion")
                or payload.get("lock_region")
                or ""
            )

            return {
                "status": "success",
                "uid": str(uid),
                "account_id": msg.get("account_id") or payload.get("account_id") or str(uid),
                "token": token,
                "access_token": at,
                "open_id": oid,
                "version": used_ver,
                "lock_region": str(lock_region).upper(),
                "server_url": msg.get("server_url") or msg.get("serverUrl") or "",
                "expires_at": expires_at,
            }

    res = {
        "status": "error",
        "uid": str(uid),
        "error": last_reason,
    }
    if last_raw_hex:
        res["raw_hex_preview"] = last_raw_hex
    return res


# ============================================================
# FLASK ROUTES
# ============================================================
@app.route("/", methods=["GET"])
def index():
    return jsonify({
        "service": "FF JWT Token Generator API",
        "version": FreeFireVersion,
        "status": "online",
        "oauth_endpoint": GUEST_OAUTH_PRIMARY,
        "major_login_endpoint": f"https://{MajorLoginHost}{MajorLoginPath}",
        "endpoints": {
            "single_jwt": "/token?uid=<UID>&password=<PASSWORD>",
            "alias_jwt": "/jwt?uid=<UID>&password=<PASSWORD>",
            "batch_jwt": "POST /batch-token  JSON: {\"accounts\": [{\"uid\": \"...\", \"password\": \"...\"}]}",
        },
    })


@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok", "version": FreeFireVersion})


@app.route("/token", methods=["GET", "POST"])
@app.route("/jwt", methods=["GET", "POST"])
def get_jwt():
    data = request.get_json(silent=True) or {}
    uid = (request.args.get("uid") or data.get("uid") or "").strip()
    password = (request.args.get("password") or data.get("password") or "").strip()

    if not uid or not password:
        return jsonify({
            "status": "error",
            "error": "Missing required parameters: uid and password",
        }), 400

    result = asyncio.run(generate_single_jwt(uid, password))
    code = 200 if result.get("status") == "success" else (403 if result.get("status") == "banned" else 502)
    return jsonify(result), code


@app.route("/batch-token", methods=["POST"])
def batch_jwt():
    body = request.get_json(silent=True) or {}
    accounts = body.get("accounts") or []
    if not isinstance(accounts, list) or not accounts:
        return jsonify({
            "status": "error",
            "error": "Provide JSON body: {\"accounts\": [{\"uid\": \"...\", \"password\": \"...\"}]}",
        }), 400

    async def _run_all():
        sem = asyncio.Semaphore(3)
        async def _one(acc):
            u = str(acc.get("uid", "")).strip()
            p = str(acc.get("password", "")).strip()
            if not u or not p:
                return {"status": "error", "uid": u, "error": "missing_uid_or_password"}
            async with sem:
                return await generate_single_jwt(u, p)
        return await asyncio.gather(*[_one(a) for a in accounts])

    results = asyncio.run(_run_all())
    ok_count = sum(1 for r in results if r.get("status") == "success")
    return jsonify({
        "status": "completed",
        "total": len(results),
        "success_count": ok_count,
        "results": results,
    })


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=False)
