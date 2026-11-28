from pathlib import Path
from urllib.parse import quote

from fastapi import APIRouter, Depends, Request
from fastapi.responses import RedirectResponse
from fastapi.templating import Jinja2Templates

from ..authentication import get_optional_user
from ..config import DEPARTMENTS
from ..models import User

templates = Jinja2Templates(directory=str(Path(__file__).resolve().parent.parent / "templates"))
router = APIRouter(include_in_schema=False)


def _render(request: Request, name: str, user: User | None, **extra):
    ctx = {"user": user.to_public() if user else None, "departments": DEPARTMENTS, "page": name.split(".")[0], **extra}
    return templates.TemplateResponse(request, name, ctx)


def _private(name: str):
    def view(request: Request, user: User | None = Depends(get_optional_user)):
        if user is None:
            return RedirectResponse(f"/login?next={quote(request.url.path)}", status_code=303)
        return _render(request, name, user)
    return view


@router.get("/")
def landing(request: Request, user: User | None = Depends(get_optional_user)):
    return _render(request, "landing.html", user)


@router.get("/login")
def login_page(request: Request, user: User | None = Depends(get_optional_user)):
    if user:
        return RedirectResponse("/dashboard", status_code=303)
    return _render(request, "login.html", None)


@router.get("/register")
def register_page(request: Request, user: User | None = Depends(get_optional_user)):
    if user:
        return RedirectResponse("/dashboard", status_code=303)
    return _render(request, "register.html", None)


@router.get("/dashboard")
def dashboard(request: Request, user: User | None = Depends(get_optional_user)):
    if user is None:
        return RedirectResponse("/login?next=/dashboard", status_code=303)
    return _render(request, "professor_dashboard.html" if user.role == "professor" else "student_dashboard.html", user)


for _path, _tpl in (("/chat", "chat.html"), ("/voice", "voice.html"), ("/lab", "lab.html"),
                    ("/compare", "compare.html"), ("/profile", "profile.html")):
    router.add_api_route(_path, _private(_tpl), methods=["GET"])


@router.get("/security")
def security_page(request: Request, user: User | None = Depends(get_optional_user)):
    return _render(request, "security.html", user)
