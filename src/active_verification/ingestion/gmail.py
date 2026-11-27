"""Gmail API read-only OAuth ingestion poller and OAuth2 helper."""

import base64
import logging
from pathlib import Path
from typing import List, Optional, Dict, Any
from urllib.parse import urlencode

from active_verification.config import settings
from active_verification.models.schemas import EmailMessage, IngestionSource
from active_verification.ingestion.parser import parser

logger = logging.getLogger(__name__)


def _persist_env_vars(updates: Dict[str, str]) -> None:
    """Safely update or append key=value pairs in the project .env file."""
    env_path = Path(".env")
    lines: List[str] = []
    if env_path.exists():
        lines = env_path.read_text(encoding="utf-8").splitlines()

    remaining = dict(updates)
    new_lines: List[str] = []
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in line:
            new_lines.append(line)
            continue
        key = line.split("=", 1)[0].strip()
        if key in remaining:
            new_lines.append(f"{key}={remaining.pop(key)}")
        else:
            new_lines.append(line)

    for key, val in remaining.items():
        new_lines.append(f"{key}={val}")

    env_path.write_text("\n".join(new_lines) + "\n", encoding="utf-8")


class GmailIngestion:
    """Ingests emails from Gmail via read-only OAuth API."""

    READONLY_SCOPE = "https://www.googleapis.com/auth/gmail.readonly"
    AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
    TOKEN_URL = "https://oauth2.googleapis.com/token"

    def __init__(
        self,
        client_id: Optional[str] = None,
        client_secret: Optional[str] = None,
        refresh_token: Optional[str] = None,
    ):
        self.client_id = client_id or settings.GMAIL_CLIENT_ID
        self.client_secret = client_secret or settings.GMAIL_CLIENT_SECRET
        self.refresh_token = refresh_token or settings.GMAIL_REFRESH_TOKEN
        self.last_error: Optional[str] = None
        self.connected_email: Optional[str] = None

    def has_client_credentials(self) -> bool:
        """Check whether OAuth client ID and secret are configured."""
        return bool(self.client_id and self.client_secret)

    def is_configured(self) -> bool:
        """Verify whether full Gmail OAuth credentials (including refresh token) are configured."""
        return bool(self.client_id and self.client_secret and self.refresh_token)

    def configure(
        self,
        client_id: Optional[str] = None,
        client_secret: Optional[str] = None,
        refresh_token: Optional[str] = None,
        persist: bool = True,
    ) -> None:
        """Update credentials in memory, settings, and optionally .env."""
        updates: Dict[str, str] = {}
        if client_id is not None:
            self.client_id = client_id.strip() or None
            settings.GMAIL_CLIENT_ID = self.client_id
            if self.client_id:
                updates["GMAIL_CLIENT_ID"] = self.client_id
        if client_secret is not None:
            self.client_secret = client_secret.strip() or None
            settings.GMAIL_CLIENT_SECRET = self.client_secret
            if self.client_secret:
                updates["GMAIL_CLIENT_SECRET"] = self.client_secret
        if refresh_token is not None:
            self.refresh_token = refresh_token.strip() or None
            settings.GMAIL_REFRESH_TOKEN = self.refresh_token
            if self.refresh_token:
                updates["GMAIL_REFRESH_TOKEN"] = self.refresh_token

        self.last_error = None
        if persist and updates:
            _persist_env_vars(updates)

    def get_authorization_url(self, redirect_uri: str) -> str:
        """Build the Google OAuth2 consent URL for read-only Gmail access."""
        if not self.has_client_credentials():
            raise ValueError("GMAIL_CLIENT_ID and GMAIL_CLIENT_SECRET must be set first.")
        params = {
            "client_id": self.client_id,
            "redirect_uri": redirect_uri,
            "response_type": "code",
            "scope": self.READONLY_SCOPE,
            "access_type": "offline",
            "prompt": "consent",
        }
        return f"{self.AUTH_URL}?{urlencode(params)}"

    def exchange_code_for_token(self, code: str, redirect_uri: str) -> Dict[str, Any]:
        """Exchange an OAuth2 authorization code for a refresh token and save it."""
        import httpx

        if not self.has_client_credentials():
            raise ValueError("GMAIL_CLIENT_ID and GMAIL_CLIENT_SECRET must be configured.")

        data = {
            "code": code,
            "client_id": self.client_id,
            "client_secret": self.client_secret,
            "redirect_uri": redirect_uri,
            "grant_type": "authorization_code",
        }
        with httpx.Client(timeout=15.0) as client:
            resp = client.post(self.TOKEN_URL, data=data)
            resp.raise_for_status()
            token_data = resp.json()

        refresh_token = token_data.get("refresh_token")
        if refresh_token:
            self.configure(refresh_token=refresh_token, persist=True)

        access_token = token_data.get("access_token")
        if access_token:
            self._fetch_profile_with_token(access_token)

        return token_data

    def _get_access_token(self, client) -> str:
        """Exchange refresh token for a short-lived access token."""
        data = {
            "client_id": self.client_id,
            "client_secret": self.client_secret,
            "refresh_token": self.refresh_token,
            "grant_type": "refresh_token",
        }
        token_resp = client.post(self.TOKEN_URL, data=data)
        token_resp.raise_for_status()
        access_token = token_resp.json().get("access_token")
        if not access_token:
            raise RuntimeError("Google OAuth token endpoint did not return an access_token.")
        return access_token

    def _fetch_profile_with_token(self, access_token: str) -> Optional[str]:
        """Fetch connected Gmail address using an active access token."""
        import httpx

        try:
            with httpx.Client(timeout=10.0) as client:
                resp = client.get(
                    "https://gmail.googleapis.com/gmail/v1/users/me/profile",
                    headers={"Authorization": f"Bearer {access_token}"},
                )
                if resp.status_code == 200:
                    self.connected_email = resp.json().get("emailAddress")
                    return self.connected_email
        except Exception:
            pass
        return None

    def fetch_recent_messages(self, query: str = "in:inbox", max_results: int = 10) -> List[EmailMessage]:
        """Fetch recent messages via Gmail REST API in raw RFC 822 format."""
        if not self.is_configured():
            logger.info("Gmail credentials not configured; skipping remote Gmail fetch.")
            return []

        self.last_error = None
        try:
            import httpx

            with httpx.Client(timeout=20.0) as client:
                access_token = self._get_access_token(client)
                headers = {"Authorization": f"Bearer {access_token}"}

                # Fetch connected profile email if not cached
                if not self.connected_email:
                    prof = client.get(
                        "https://gmail.googleapis.com/gmail/v1/users/me/profile",
                        headers=headers,
                    )
                    if prof.status_code == 200:
                        self.connected_email = prof.json().get("emailAddress")

                # List messages (includeSpamTrash=true when querying spam/trash)
                list_url = "https://gmail.googleapis.com/gmail/v1/users/me/messages"
                params: Dict[str, Any] = {"q": query, "maxResults": max_results}
                q_lower = query.lower()
                if "in:spam" in q_lower or "in:trash" in q_lower or "in:anywhere" in q_lower:
                    params["includeSpamTrash"] = "true"
                resp = client.get(list_url, headers=headers, params=params)
                resp.raise_for_status()
                message_stubs = resp.json().get("messages", [])

                emails: List[EmailMessage] = []
                for stub in message_stubs:
                    m_id = stub.get("id")
                    msg_url = f"https://gmail.googleapis.com/gmail/v1/users/me/messages/{m_id}"
                    msg_resp = client.get(msg_url, headers=headers, params={"format": "raw"})
                    if msg_resp.status_code == 200:
                        payload = msg_resp.json()
                        raw_b64 = payload.get("raw", "")
                        # Decode urlsafe base64 (pad if needed)
                        padded = raw_b64 + "=" * (-len(raw_b64) % 4)
                        raw_bytes = base64.urlsafe_b64decode(padded.encode("utf-8"))
                        parsed = parser.parse_raw(raw_bytes, source=IngestionSource.GMAIL)
                        parsed.id = f"gmail_{m_id}"
                        label_ids = payload.get("labelIds", [])
                        if label_ids:
                            parsed.gmail_labels = list(label_ids)
                        emails.append(parsed)

                return emails
        except Exception as e:
            self.last_error = str(e)
            logger.error(f"Gmail ingestion encountered error: {e}")
            return []


gmail_ingestion = GmailIngestion()
