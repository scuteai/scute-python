from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ..client import Scute
    from ..tokens import Session


def access_token(header: Callable[[str], str | None], cookies: Mapping[str, str], app_ids: list[str]) -> str | None:
    """X-Authorization (what the Scute SDKs send), then Authorization: Bearer,
    then the browser SDK's cookie (sc-access-token__<app id>)."""
    token = (header("X-Authorization") or "").strip()
    if token:
        return token
    auth = header("Authorization") or ""
    if auth[:7].lower() == "bearer " and auth[7:].strip():
        return auth[7:].strip()
    for app_id in app_ids:
        value = cookies.get(f"sc-access-token__{app_id}")
        if value:
            return value
    return None


def verify_request(
    scute: Scute, header: Callable[[str], str | None], cookies: Mapping[str, str], *, remote: bool = False
) -> Session:
    """The request's session: its access token (access_token), verified. The
    public app id is only looked up when a browser SDK cookie is present.
    Raises InvalidToken; each framework turns that into its own 401."""
    ids = [scute.app_id]
    if any(k.startswith("sc-access-token__") for k in cookies):
        ids.append(scute.tokens.public_app_id)
    return scute.tokens.verify(access_token(header, cookies, ids), remote=remote)
