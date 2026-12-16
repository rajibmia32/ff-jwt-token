#ob56 ZX jwt api src leak karna hei to aloyz credit https://t.me/jihad_x_leaker 
import base64
import json
import re
import time
from typing import Any, Dict, List, Optional, Tuple

import httpx
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
from flask import Flask, jsonify, request
from flask_cors import CORS


class SessionCrypto:
    def __init__(self, key_b64: str, iv_b64: str):
        self._key = base64.b64decode(key_b64)
        self._iv = base64.b64decode(iv_b64)

    def encrypt_block(self, raw: bytes) -> bytes:
        engine = AES.new(self._key, AES.MODE_CBC, self._iv)
        return engine.encrypt(pad(raw, AES.block_size))

    def decrypt_block(self, enc: bytes) -> Optional[bytes]:
        if len(enc) < 16 or len(enc) % 16 != 0:
            return None
        try:
            engine = AES.new(self._key, AES.MODE_CBC, self._iv)
            return unpad(engine.decrypt(enc), AES.block_size)
        except Exception:
            return None


class BinaryFrame:
    @staticmethod
    def write_varint(num: int) -> bytes:
        out = bytearray()
        while True:
            part = num & 0x7F
            num >>= 7
            if num:
                part |= 0x80
            out.append(part)
            if not num:
                break
        return bytes(out)

    @classmethod
    def write_str_field(cls, field_id: int, value: str) -> bytes:
        encoded = value.encode("utf-8")
        header = (field_id << 3) | 2
        return cls.write_varint(header) + cls.write_varint(len(encoded)) + encoded

    @staticmethod
    def read_varint(data: bytes, cursor: int) -> Tuple[Optional[int], int]:
        result = 0
        shift = 0
        while cursor < len(data):
            byte = data[cursor]
            cursor += 1
            result |= (byte & 0x7F) << shift
            if not (byte & 0x80):
                return result, cursor
            shift += 7
            if shift > 64:
                return None, cursor
        return None, cursor

    @classmethod
    def read_fields(cls, data: bytes) -> Dict[int, Any]:
        items: Dict[int, Any] = {}
        cursor = 0
        size = len(data)
        while cursor < size:
            tag, cursor = cls.read_varint(data, cursor)
            if tag is None:
                break
            wtype = tag & 0x07
            fid = tag >> 3
            if fid == 0 or fid > 250:
                break
            if wtype == 0:
                val, cursor = cls.read_varint(data, cursor)
                if val is None:
                    break
                items[fid] = val
            elif wtype == 2:
                length, cursor = cls.read_varint(data, cursor)
                if length is None or length < 0 or cursor + length > size:
                    break
                items[fid] = data[cursor : cursor + length]
                cursor += length
            elif wtype == 1:
                cursor += 8
            elif wtype == 5:
                cursor += 4
            else:
                break
        return items


class JihadTokenService:
    AGENT = "UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)"
    APP_ID = "100067"
    APP_SECRET = "2ee44819e9b4598845141067b281621874d0d5d7af9d8f7e00c1e54715b7d1e3"
    JWT_REGEX = re.compile(rb"eyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+")

    GRANT_SERVERS = (
        "https://ffmconnect.live.gop.garenanow.com/oauth/guest/token/grant",
        "https://ffmconnect.ppmainecoonghj.com/oauth/guest/token/grant",
    )

    LOGIN_SERVERS = {
        "BD": "https://loginbp.ppmainecoonghj.com",
        "IND": "https://loginbp.ggmainpugachev.com",
    }

    BUILD_PROFILES = (
        ("1.132.12", "OB56", "1789534056"),
        ("1.132.12", "OB56", "dynamic"),
        ("1.132.12", "OB56", "1789534056"),
    )

    def __init__(self):
        self.crypto = SessionCrypto("WWcmdGMlREV1aDYlWmNeOA==", "Nm95WkRyMjJFM3ljaGpNJQ==")
        self.client = httpx.Client(
            limits=httpx.Limits(max_keepalive_connections=25, max_connections=60),
            timeout=httpx.Timeout(15.0, connect=5.0),
            verify=False,
        )

    def _fetch_grant_credentials(self, uid: str, password: str) -> List[Tuple[str, str, str]]:
        body = (
            f"uid={uid}&password={password}"
            f"&response_type=token&client_type=2"
            f"&client_secret={self.APP_SECRET}"
            f"&client_id={self.APP_ID}"
        )
        headers = {
            "User-Agent": self.AGENT,
            "Connection": "Keep-Alive",
            "Accept-Encoding": "gzip",
            "Content-Type": "application/x-www-form-urlencoded",
        }
        grants: List[Tuple[str, str, str]] = []
        last_err = None
        for url in self.GRANT_SERVERS:
            try:
                resp = self.client.post(url, data=body, headers=headers)
                data = resp.json()
                tok = data.get("access_token")
                oid = data.get("open_id")
                if tok and oid:
                    grants.append((str(tok), str(oid), url))
            except Exception as err:
                last_err = err
        if not grants:
            if last_err:
                raise RuntimeError(f"OAuth grant error: {last_err}")
            raise ValueError("Invalid UID or Password")
        return grants

    @staticmethod
    def _decode_jwt_account(token: str) -> str:
        try:
            parts = token.split(".")
            if len(parts) < 2:
                return ""
            padded = parts[1] + "=" * (-len(parts[1]) % 4)
            claims = json.loads(base64.urlsafe_b64decode(padded).decode("utf-8", errors="ignore"))
            return str(claims.get("account_id", ""))
        except Exception:
            return ""

    def _decode_login_packet(self, raw: bytes) -> Tuple[str, str]:
        candidates = [raw]
        unsealed = self.crypto.decrypt_block(raw)
        if unsealed:
            candidates.insert(0, unsealed)

        for chunk in candidates:
            for offset in (0, 64, 48, 32, 80, 16, 8):
                if offset >= len(chunk):
                    continue
                parsed = BinaryFrame.read_fields(chunk[offset:])
                tok_bytes = parsed.get(8)
                uid_val = parsed.get(1)
                if isinstance(tok_bytes, bytes) and tok_bytes.startswith(b"eyJ"):
                    jwt_str = tok_bytes.decode("utf-8", errors="ignore")
                    uid_str = str(uid_val) if isinstance(uid_val, int) else self._decode_jwt_account(jwt_str)
                    return uid_str, jwt_str

            found = self.JWT_REGEX.search(chunk)
            if found:
                jwt_str = found.group(0).decode("utf-8", errors="ignore")
                return self._decode_jwt_account(jwt_str), jwt_str

        raise RuntimeError(f"Unrecognized login payload ({len(raw)}B)")

    def create_token(self, uid: str, password: str, region: str = "BD") -> Dict[str, Any]:
        started = time.perf_counter()
        reg = region.upper() if region and region.upper() in self.LOGIN_SERVERS else "BD"
        target_host = self.LOGIN_SERVERS[reg]

        grants = self._fetch_grant_credentials(uid, password)
        last_status = 500
        last_detail = ""

        for access_token, open_id, _ in grants:
            proto_raw = (
                BinaryFrame.write_str_field(22, open_id)
                + BinaryFrame.write_str_field(23, "4")
                + BinaryFrame.write_str_field(29, access_token)
                + BinaryFrame.write_str_field(99, "4")
            )
            encrypted_payload = self.crypto.encrypt_block(proto_raw)

            for app_ver, ob_ver, sv_mode in self.BUILD_PROFILES:
                ga_sv = str(int(time.time())) if sv_mode == "dynamic" else sv_mode
                headers = {
                    "User-Agent": self.AGENT,
                    "Accept": "*/*",
                    "Accept-Encoding": "deflate, gzip",
                    "X-Ga-Sv": ga_sv,
                    "Authorization": "Bearer",
                    "X-Ga": "v1 1",
                    "Releaseversion": ob_ver,
                    "Content-Type": "application/x-www-form-urlencoded",
                    "X-Unity-Version": "2018.4.12f1",
                    "PlAy_VeR": app_ver,
                    "Ob_VeR": ob_ver,
                }
                resp = self.client.post(f"{target_host}/MajorLogin", data=encrypted_payload, headers=headers)
                last_status = resp.status_code
                if resp.status_code == 200 and resp.content:
                    try:
                        real_uid, jwt_token = self._decode_login_packet(resp.content)
                        elapsed = round(time.perf_counter() - started, 2)
                        return {
                            "status": "success",
                            "developer": "Jihad",
                            "region": reg,
                            "version": f"{app_ver} ({ob_ver})",
                            "real_uid": real_uid,
                            "open_id": open_id,
                            "access_token": access_token,
                            "token": jwt_token,
                            "time": f"{elapsed}s",
                        }
                    except Exception as parse_err:
                        last_detail = str(parse_err)
                else:
                    last_detail = resp.text[:120] if resp.text else resp.content[:60].hex()

        raise RuntimeError(f"Login failed (HTTP {last_status}): {last_detail}")


app = Flask(__name__)
CORS(app)
service = JihadTokenService()


@app.route("/", methods=["GET"])
def root_status():
    return jsonify({
        "service": "Jihad Token API",
        "status": "online",
        "endpoint": "/token?uid=UID&password=PASS&region=BD",
    }), 200


@app.route("/token", methods=["GET", "POST"])
def token_endpoint():
    if request.method == "POST" and request.is_json:
        payload = request.get_json(silent=True) or {}
        uid = str(payload.get("uid", "")).strip()
        password = str(payload.get("password", "")).strip()
        region = str(payload.get("region", "BD")).strip()
    else:
        uid = (request.args.get("uid") or "").strip()
        password = (request.args.get("password") or "").strip()
        region = (request.args.get("region") or "BD").strip()

    if not uid or not password:
        return jsonify({
            "status": "error",
            "developer": "Jihad",
            "message": "Both uid and password are required",
        }), 400

    try:
        data = service.create_token(uid, password, region)
        return jsonify(data), 200
    except Exception as err:
        return jsonify({
            "status": "error",
            "developer": "Jihad",
            "message": str(err),
        }), 500


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5002, debug=False)
