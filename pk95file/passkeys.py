"""Passkeys for the web interface's one user (Core's UI kit README → "Passkeys", v1.38.0).

Relying party = the host of PK95_UI_URL (https only), origin = its origin, name "PK95 File". Discoverable credentials
(residentKey required), userVerification preferred, attestation none. Stored in the data volume (passkeys.json, 0600);
keys, challenges and credentials are never logged. py_webauthn is imported lazily, so the rest of the app runs without.
"""

from __future__ import annotations

import base64
import os
import secrets
import threading
import time
from urllib.parse import urlsplit

from .store import load_json, save_json

TIMEOUT_MS = 5 * 60 * 1000
# A few well-known authenticators (AAGUID → name); anything else shows no name.
AAGUIDS = {
    "fbfc3007-154e-4ecc-8c0b-6e020557d7bd": "iCloud-Schlüsselbund",
    "ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4": "Google Passwortmanager",
    "08987058-cadc-4b81-b6e1-30de50dcbe96": "Windows Hello",
    "9ddd1817-af5a-4672-a2b9-3e3dd95000a9": "Windows Hello",
    "6028b017-b1d4-4c02-b4b3-afcdafc96bb2": "Windows Hello",
    "bada5566-a7aa-401f-bd96-45619a55120d": "1Password",
    "d548826e-79b4-db40-a3d8-11116f7e8349": "Bitwarden",
    "adce0002-35bc-c60a-648b-0b25f1f05503": "Chrome auf dem Mac",
}


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def relying_party(url: str) -> tuple[str, str] | None:
    """(rp id, origin) from PK95_UI_URL, or None without an https address (pure)."""
    parts = urlsplit((url or "").strip())
    if parts.scheme != "https" or not parts.hostname:
        return None
    origin = f"https://{parts.hostname}" + (f":{parts.port}" if parts.port and parts.port != 443 else "")
    return parts.hostname, origin


class Passkeys:
    def __init__(self, data_dir: str, url: str, rp_name: str = "PK95 File", user: str = "admin"):
        self.path = os.path.join(data_dir, "passkeys.json")
        self.rp = relying_party(url)
        self.rp_name = rp_name
        self.user = user
        self._lock = threading.Lock()

    @property
    def enabled(self) -> bool:
        return self.rp is not None

    def _load(self) -> dict:
        data = load_json(self.path, {})
        if not data.get("user_handle"):
            data = {"user_handle": b64(secrets.token_bytes(32)), "credentials": []}
            save_json(self.path, data)
        data.setdefault("credentials", [])
        return data

    def list(self) -> list[dict]:
        with self._lock:
            creds = self._load()["credentials"]
        return [{"id": c["id"], "name": c["name"], "authenticator": AAGUIDS.get(c.get("aaguid", ""), ""),
                 "created_at": c["created_at"], "last_used_at": c.get("last_used_at", 0)} for c in creds]

    # -- registration -----------------------------------------------------------------------------------------
    def registration_options(self) -> tuple[dict, bytes]:
        import json

        from webauthn import generate_registration_options, options_to_json
        from webauthn.helpers.structs import (AttestationConveyancePreference, AuthenticatorSelectionCriteria,
                                              PublicKeyCredentialDescriptor, ResidentKeyRequirement,
                                              UserVerificationRequirement)
        with self._lock:
            data = self._load()
        opts = generate_registration_options(
            rp_id=self.rp[0], rp_name=self.rp_name, user_id=unb64(data["user_handle"]), user_name=self.user,
            user_display_name=self.user, timeout=TIMEOUT_MS, attestation=AttestationConveyancePreference.NONE,
            authenticator_selection=AuthenticatorSelectionCriteria(resident_key=ResidentKeyRequirement.REQUIRED,
                                                                   user_verification=UserVerificationRequirement.PREFERRED),
            exclude_credentials=[PublicKeyCredentialDescriptor(id=unb64(c["id"])) for c in data["credentials"]])
        return json.loads(options_to_json(opts)), opts.challenge

    def register(self, name: str, credential, challenge: bytes) -> dict:
        from webauthn import verify_registration_response

        v = verify_registration_response(credential=credential, expected_challenge=challenge,
                                         expected_rp_id=self.rp[0], expected_origin=self.rp[1],
                                         require_user_verification=False)
        transports = list(((credential or {}).get("response") or {}).get("transports") or []) \
            if isinstance(credential, dict) else []
        entry = {"id": b64(v.credential_id), "public_key": b64(v.credential_public_key), "sign_count": v.sign_count,
                 "transports": transports, "aaguid": str(v.aaguid or ""), "name": name,
                 "created_at": int(time.time()), "last_used_at": 0}
        with self._lock:
            data = self._load()
            if any(c["id"] == entry["id"] for c in data["credentials"]):
                raise ValueError("Diesen Passkey gibt es schon.")
            data["credentials"].append(entry)
            save_json(self.path, data)
        return entry

    def delete(self, cred_id: str) -> bool:
        with self._lock:
            data = self._load()
            keep = [c for c in data["credentials"] if c["id"] != cred_id]
            if len(keep) == len(data["credentials"]):
                return False
            data["credentials"] = keep
            save_json(self.path, data)
        return True

    # -- authentication ---------------------------------------------------------------------------------------
    def authentication_options(self) -> tuple[dict, bytes]:
        import json

        from webauthn import generate_authentication_options, options_to_json
        from webauthn.helpers.structs import UserVerificationRequirement
        opts = generate_authentication_options(rp_id=self.rp[0], allow_credentials=[], timeout=TIMEOUT_MS,
                                               user_verification=UserVerificationRequirement.PREFERRED)
        return json.loads(options_to_json(opts)), opts.challenge

    def authenticate(self, credential, challenge: bytes) -> None:
        """Raises on an unknown or invalid credential; updates the sign count and last_used_at."""
        from webauthn import verify_authentication_response

        cred_id = credential.get("id") if isinstance(credential, dict) else None
        with self._lock:
            data = self._load()
            stored = next((c for c in data["credentials"] if c["id"] == cred_id), None)
        if stored is None:
            raise ValueError("Unbekannter Passkey.")
        v = verify_authentication_response(credential=credential, expected_challenge=challenge,
                                           expected_rp_id=self.rp[0], expected_origin=self.rp[1],
                                           credential_public_key=unb64(stored["public_key"]),
                                           credential_current_sign_count=stored["sign_count"],
                                           require_user_verification=False)
        with self._lock:
            data = self._load()
            for c in data["credentials"]:
                if c["id"] == cred_id:
                    c["sign_count"], c["last_used_at"] = v.new_sign_count, int(time.time())
            save_json(self.path, data)
