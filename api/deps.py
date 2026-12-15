"""FastAPI dependency helpers for session authentication and SOC L1/L2 RBAC."""

from __future__ import annotations

from typing import Any, Dict, Optional

from fastapi import Depends, HTTPException, Request, status

from soc import auth


def extract_token(request: Request) -> Optional[str]:
    """Read session token from Authorization Bearer header or HttpOnly cookie."""
    auth_hdr = request.headers.get("Authorization", "")
    if auth_hdr.lower().startswith("bearer "):
        return auth_hdr[7:].strip()
    cookie_tok = request.cookies.get(auth.SESSION_COOKIE_NAME)
    if cookie_tok:
        return cookie_tok
    return None


def get_optional_user(request: Request) -> Optional[Dict[str, Any]]:
    tok = extract_token(request)
    if not tok:
        return None
    return auth.verify_session_token(tok)


def require_auth(request: Request) -> Dict[str, Any]:
    """Require an authenticated SOC L1 or SOC L2 analyst."""
    user = get_optional_user(request)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required. Please log in with SOC L1 or SOC L2 credentials.",
        )
    return user


def require_l2(user: Dict[str, Any] = Depends(require_auth)) -> Dict[str, Any]:
    """Require SOC L2 Senior Analyst role."""
    if user.get("role") != "SOC_L2":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="SOC L2 privileges required for this action.",
        )
    return user
