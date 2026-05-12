import hmac, hashlib, json, base64, time
from datetime import datetime

SECRET_KEY = "80a9936885d0e1e994d11e8ab38b3b82d6dd17632659c3942ad98234efe75111"
APP_VERSION = "1.1.0"

def _sign(payload: str) -> str:
    return hmac.new(
        SECRET_KEY.encode(),
        payload.encode(),
        hashlib.sha256
    ).hexdigest()

def validate_code(code: str) -> dict:
    try:
        if not code or "." not in code:
            return {"ok": False, "error": "Invalid code format"}

        b64, sig_given = code.rsplit(".", 1)
        sig_expected = _sign(b64)[:16]
        
        if not hmac.compare_digest(sig_given.lower(), sig_expected.lower()):
            return {"ok": False, "error": "Invalid signature"}

        payload = json.loads(base64.urlsafe_b64decode(b64 + "==").decode())
        exp_ts = payload.get("exp", 0)
        sub_id = payload.get("id", "unknown")
        now_ts = int(time.time())

        if now_ts > exp_ts:
            return {"ok": False, "error": "Code expired", "subscriber_id": sub_id}

        return {
            "ok": True,
            "subscriber_id": sub_id,
            "expires_at": datetime.fromtimestamp(exp_ts).isoformat(),
            "days_left": max(0, (exp_ts - now_ts) // 86400)
        }
    except Exception as e:
        return {"ok": False, "error": str(e)}
