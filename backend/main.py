# Author: TSP Team, 2026
# Created for Baiterek Hackathon
import os
import uuid
import random
import string
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

import bcrypt
from fastapi import Depends, FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jose import JWTError, jwt
from pydantic import BaseModel
from sqlalchemy.orm import Session

from database import engine, get_db
import models
from engine import calculate, load_atom, list_atoms, save_atom, delete_atom
from verification_layer import stamp_atom, verify_tol, settle_amanat

models.Base.metadata.create_all(bind=engine)


def _migrate():
    from sqlalchemy import text
    new_cols = [
        "ALTER TABLE applications ADD COLUMN tamga_id TEXT",
        "ALTER TABLE applications ADD COLUMN atom_tamga_id TEXT",
        "ALTER TABLE applications ADD COLUMN trust_score REAL",
        "ALTER TABLE applications ADD COLUMN verification_status TEXT",
        "ALTER TABLE applications ADD COLUMN amanat_id TEXT",
        "ALTER TABLE applications ADD COLUMN amanat_signature TEXT",
        "ALTER TABLE applications ADD COLUMN rejection_reasons TEXT",
    ]
    with engine.connect() as conn:
        for stmt in new_cols:
            try:
                conn.execute(text(stmt))
                conn.commit()
            except Exception:
                pass


_migrate()

_JWT_SECRET = os.environ.get("JWT_SECRET", "baiterek-dev-secret")
_JWT_ALG = "HS256"
_security = HTTPBearer(auto_error=False)

app = FastAPI(
    title="Baiterek Leasing Engine",
    description="No-code платформа-конструктор форм. Genesis Atom архитектура.",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ── Статусы заявки ────────────────────────────────────────────────────────────
APP_STATUSES = {
    "pending":       "На рассмотрении",
    "under_review":  "Проверка документов",
    "approved":      "Одобрено",
    "rejected":      "Отклонено",
    "requires_docs": "Требуются документы",
}


# ── Auth helpers ──────────────────────────────────────────────────────────────

def _create_token(user_id: str) -> str:
    exp = datetime.now(timezone.utc) + timedelta(days=30)
    return jwt.encode({"sub": user_id, "exp": exp}, _JWT_SECRET, algorithm=_JWT_ALG)


def _decode(token: str) -> Optional[str]:
    try:
        return jwt.decode(token, _JWT_SECRET, algorithms=[_JWT_ALG]).get("sub")
    except JWTError:
        return None


def _get_user_optional(
    creds: Optional[HTTPAuthorizationCredentials] = Depends(_security),
    db: Session = Depends(get_db),
) -> Optional[models.User]:
    if not creds:
        return None
    uid = _decode(creds.credentials)
    if not uid:
        return None
    return db.query(models.User).filter(models.User.user_id == uid).first()


def _get_user(
    creds: Optional[HTTPAuthorizationCredentials] = Depends(_security),
    db: Session = Depends(get_db),
) -> models.User:
    if not creds:
        raise HTTPException(401, "Требуется авторизация")
    uid = _decode(creds.credentials)
    if not uid:
        raise HTTPException(401, "Недействительный токен")
    user = db.query(models.User).filter(models.User.user_id == uid).first()
    if not user:
        raise HTTPException(401, "Пользователь не найден")
    return user


def _get_admin(user: models.User = Depends(_get_user)) -> models.User:
    if not user.is_admin:
        raise HTTPException(403, "Требуются права администратора")
    return user


# ── Schemas ───────────────────────────────────────────────────────────────────

class RegisterRequest(BaseModel):
    email: str
    name: str
    password: str


class LoginRequest(BaseModel):
    email: str
    password: str


class CalcRequest(BaseModel):
    equipment_cost: float
    advance_pct: float
    term_months: int


class ApplicationRequest(BaseModel):
    form_data: dict[str, Any]


class StatusUpdateRequest(BaseModel):
    status: str
    admin_comment: Optional[str] = None


class AtomCreateRequest(BaseModel):
    atom_id: str
    data: dict[str, Any]


class AtomUpdateRequest(BaseModel):
    data: dict[str, Any]


# ── System ────────────────────────────────────────────────────────────────────

@app.get("/health", tags=["System"])
def health():
    return {"status": "ok", "service": "Baiterek Leasing Engine", "version": "1.0.0"}


# ── Auth ──────────────────────────────────────────────────────────────────────

@app.post("/auth/register", tags=["Auth"])
def register(body: RegisterRequest, db: Session = Depends(get_db)):
    if db.query(models.User).filter(models.User.email == body.email).first():
        raise HTTPException(400, "Email уже зарегистрирован")
    pw = bcrypt.hashpw(body.password.encode(), bcrypt.gensalt()).decode()
    user = models.User(user_id=str(uuid.uuid4()), email=body.email, name=body.name, password_hash=pw)
    db.add(user)
    db.commit()
    return {"user_id": user.user_id, "name": user.name, "email": user.email,
            "is_admin": user.is_admin, "token": _create_token(user.user_id)}


@app.post("/auth/login", tags=["Auth"])
def login(body: LoginRequest, db: Session = Depends(get_db)):
    user = db.query(models.User).filter(models.User.email == body.email).first()
    if not user or not bcrypt.checkpw(body.password.encode(), user.password_hash.encode()):
        raise HTTPException(401, "Неверный email или пароль")
    return {"user_id": user.user_id, "name": user.name, "email": user.email,
            "is_admin": user.is_admin, "token": _create_token(user.user_id)}


# ── Atoms (конструктор) ───────────────────────────────────────────────────────

@app.get("/atoms", tags=["Constructor"])
def get_atoms():
    return list_atoms()


@app.get("/atoms/{atom_id}", tags=["Constructor"])
def get_atom(atom_id: str):
    try:
        return load_atom(atom_id)
    except FileNotFoundError:
        raise HTTPException(404, f"Атом '{atom_id}' не найден")


@app.post("/atoms", tags=["Constructor"])
def create_atom(body: AtomCreateRequest, _: models.User = Depends(_get_admin)):
    try:
        load_atom(body.atom_id)
        raise HTTPException(400, f"Атом '{body.atom_id}' уже существует")
    except FileNotFoundError:
        pass
    save_atom(body.atom_id, body.data)
    # Ставим Tamga-штамп на атом сразу после сохранения
    atom = load_atom(body.atom_id)
    stamp = stamp_atom(atom)
    atom["atom_tamga_id"] = stamp["atom_tamga_id"]
    save_atom(body.atom_id, atom)
    return {"status": "created", "atom_id": body.atom_id, "atom_tamga_id": stamp["atom_tamga_id"]}


@app.put("/atoms/{atom_id}", tags=["Constructor"])
def update_atom(atom_id: str, body: AtomUpdateRequest, _: models.User = Depends(_get_admin)):
    try:
        load_atom(atom_id)
    except FileNotFoundError:
        raise HTTPException(404, f"Атом '{atom_id}' не найден")
    save_atom(atom_id, body.data)
    # Пересчитываем Tamga — атом изменился, старый штамп невалиден
    atom = load_atom(atom_id)
    stamp = stamp_atom(atom)
    atom["atom_tamga_id"] = stamp["atom_tamga_id"]
    save_atom(atom_id, atom)
    return {"status": "updated", "atom_id": atom_id, "atom_tamga_id": stamp["atom_tamga_id"]}


@app.delete("/atoms/{atom_id}", tags=["Constructor"])
def remove_atom(atom_id: str, _: models.User = Depends(_get_admin)):
    try:
        delete_atom(atom_id)
    except FileNotFoundError:
        raise HTTPException(404, f"Атом '{atom_id}' не найден")
    return {"status": "deleted", "atom_id": atom_id}


# ── Calculator ────────────────────────────────────────────────────────────────

@app.post("/calculate/{atom_id}", tags=["Calculator"])
def run_calculate(
    atom_id: str,
    body: CalcRequest,
    db: Session = Depends(get_db),
    current_user: Optional[models.User] = Depends(_get_user_optional),
):
    try:
        result = calculate(atom_id, body.equipment_cost, body.advance_pct, body.term_months)
    except FileNotFoundError:
        raise HTTPException(404, f"Продукт '{atom_id}' не найден")
    except ValueError as e:
        raise HTTPException(400, str(e))

    if current_user:
        db.add(models.CalcRecord(
            record_id=str(uuid.uuid4()),
            user_id=current_user.user_id,
            atom_id=atom_id,
            equipment_cost=body.equipment_cost,
            advance_pct=body.advance_pct,
            term_months=body.term_months,
            monthly_payment=result["monthly_payment"],
        ))
        db.commit()

    return result


# ── Applications (заявки) ─────────────────────────────────────────────────────

@app.post("/applications/{atom_id}", tags=["Applications"])
def submit_application(
    atom_id: str,
    body: ApplicationRequest,
    db: Session = Depends(get_db),
    current_user: Optional[models.User] = Depends(_get_user_optional),
):
    try:
        atom = load_atom(atom_id)
    except FileNotFoundError:
        raise HTTPException(404, f"Услуга '{atom_id}' не найдена")

    # ── Tol: верификация данных заявки ──
    verification = verify_tol(atom, body.form_data)
    if verification["status"] == "BLOCKED":
        raise HTTPException(400, {
            "message": "Заявка заблокирована системой верификации",
            "trust_score": verification["trust_score"],
            "tol_sources": verification["tol_sources"],
            "reasons": verification["reasons"],
        })

    app_id = str(uuid.uuid4())
    eis_ref = "EIS-" + "".join(random.choices(string.ascii_uppercase + string.digits, k=8))

    record = models.Application(
        app_id=app_id,
        user_id=current_user.user_id if current_user else None,
        atom_id=atom_id,
        form_data=body.form_data,
        status="pending",
        eis_ref=eis_ref,
        tamga_id=verification["tamga_id"],
        atom_tamga_id=atom.get("atom_tamga_id"),
        trust_score=verification["trust_score"],
        verification_status=verification["status"],
        rejection_reasons=verification["reasons"],
    )
    db.add(record)
    db.commit()

    return {
        "app_id": app_id,
        "status": "pending",
        "status_label": APP_STATUSES["pending"],
        "eis_ref": eis_ref,
        "message": "Заявка принята. Ожидайте уведомления.",
        "tamga_id": verification["tamga_id"],
        "trust_score": verification["trust_score"],
        "tol_sources": verification["tol_sources"],
        "created_at": record.created_at,
    }


@app.get("/applications", tags=["Applications"])
def list_applications(
    current_user: models.User = Depends(_get_user),
    db: Session = Depends(get_db),
):
    query = db.query(models.Application)
    if not current_user.is_admin:
        query = query.filter(models.Application.user_id == current_user.user_id)
    records = query.order_by(models.Application.created_at.desc()).limit(50).all()
    return [_app_to_dict(r) for r in records]


@app.get("/applications/{app_id}", tags=["Applications"])
def get_application(
    app_id: str,
    current_user: models.User = Depends(_get_user),
    db: Session = Depends(get_db),
):
    record = db.query(models.Application).filter(models.Application.app_id == app_id).first()
    if not record:
        raise HTTPException(404, "Заявка не найдена")
    if not current_user.is_admin and record.user_id != current_user.user_id:
        raise HTTPException(403, "Нет доступа")
    return _app_to_dict(record)


@app.patch("/applications/{app_id}/status", tags=["Applications"])
def update_status(
    app_id: str,
    body: StatusUpdateRequest,
    _: models.User = Depends(_get_admin),
    db: Session = Depends(get_db),
):
    if body.status not in APP_STATUSES:
        raise HTTPException(400, f"Неверный статус. Допустимые: {list(APP_STATUSES.keys())}")
    record = db.query(models.Application).filter(models.Application.app_id == app_id).first()
    if not record:
        raise HTTPException(404, "Заявка не найдена")
    record.status = body.status
    if body.admin_comment:
        record.admin_comment = body.admin_comment

    # ── Amanat: фиксируем график при одобрении ──
    if body.status == "approved" and not record.amanat_id:
        try:
            schedule_result = calculate(
                record.atom_id,
                float(record.form_data.get("equipment_cost", 0)),
                float(record.form_data.get("advance_pct", 0)),
                int(record.form_data.get("term_months", 12)),
            )
            amanat = settle_amanat(
                app_id=record.app_id,
                tamga_id=record.tamga_id or "",
                payment_schedule=schedule_result.get("schedule", []),
                atom_tamga_id=record.atom_tamga_id or "",
            )
            record.amanat_id = amanat["amanat_id"]
            record.amanat_signature = amanat.get("amanat_signature")
        except Exception:
            pass  # не ломаем одобрение если нет финансовых полей

    db.commit()
    db.refresh(record)
    return _app_to_dict(record)


def _app_to_dict(r: models.Application) -> dict:
    return {
        "app_id": r.app_id,
        "atom_id": r.atom_id,
        "status": r.status,
        "status_label": APP_STATUSES.get(r.status, r.status),
        "eis_ref": r.eis_ref,
        "admin_comment": r.admin_comment,
        "form_data": r.form_data,
        "verification": {
            "tamga_id": r.tamga_id,
            "atom_tamga_id": r.atom_tamga_id,
            "trust_score": r.trust_score,
            "verification_status": r.verification_status,
            "amanat_id": r.amanat_id,
            "amanat_signature": r.amanat_signature,
            "rejection_reasons": r.rejection_reasons or [],
        },
        "created_at": str(r.created_at),
        "updated_at": str(r.updated_at) if r.updated_at else None,
    }


# ── Cabinet ───────────────────────────────────────────────────────────────────

@app.get("/cabinet", tags=["Cabinet"])
def cabinet(current_user: models.User = Depends(_get_user), db: Session = Depends(get_db)):
    apps = (
        db.query(models.Application)
        .filter(models.Application.user_id == current_user.user_id)
        .order_by(models.Application.created_at.desc())
        .limit(50).all()
    )
    calcs = (
        db.query(models.CalcRecord)
        .filter(models.CalcRecord.user_id == current_user.user_id)
        .order_by(models.CalcRecord.created_at.desc())
        .limit(20).all()
    )
    return {
        "user": {"name": current_user.name, "email": current_user.email, "is_admin": current_user.is_admin},
        "stats": {
            "total_applications": len(apps),
            "approved": sum(1 for a in apps if a.status == "approved"),
            "pending": sum(1 for a in apps if a.status == "pending"),
            "total_calculations": len(calcs),
        },
        "applications": [_app_to_dict(a) for a in apps],
        "calculations": [
            {
                "record_id": c.record_id,
                "atom_id": c.atom_id,
                "equipment_cost": c.equipment_cost,
                "monthly_payment": c.monthly_payment,
                "term_months": c.term_months,
                "created_at": str(c.created_at),
            }
            for c in calcs
        ],
    }


# ── Aksakal Ask ───────────────────────────────────────────────────────────────

class AskRequest(BaseModel):
    question: str


@app.post("/admin/ask-aksakal", tags=["Admin"])
async def ask_aksakal(
    body: AskRequest,
    _: models.User = Depends(_get_admin),
    db: Session = Depends(get_db),
):
    records = db.query(models.Application).order_by(models.Application.created_at.desc()).limit(200).all()
    apps = [
        {
            "app_id": r.app_id,
            "atom_id": r.atom_id,
            "status": r.status,
            "trust_score": r.trust_score or 0.0,
            "verification_status": r.verification_status or "",
            "rejection_reasons": r.rejection_reasons or [],
            "created_at": str(r.created_at),
        }
        for r in records
    ]
    try:
        import httpx as _httpx
        resp = await _httpx.AsyncClient().post(
            f"{os.environ.get('AKSAKAL_URL', 'http://localhost:8080')}/ask",
            json={"question": body.question, "apps": apps},
            timeout=5.0,
        )
        if resp.is_success:
            return resp.json()
    except Exception:
        pass
    # Fallback если Aksakal не запущен
    return {
        "answer": f"Aksakal недоступен. В системе {len(apps)} заявок.",
        "confidence": 0.0,
    }


# ── Mock integrations ─────────────────────────────────────────────────────────

@app.post("/mock/egov/bin", tags=["Mock Integrations"])
def mock_egov_bin(body: dict):
    """Mock eGov — возвращает данные компании по БИН."""
    bin_num = body.get("bin", "")
    if not bin_num or len(bin_num) != 12:
        raise HTTPException(400, "БИН должен содержать 12 цифр")
    return {
        "bin": bin_num,
        "company_name": f"ТОО «Компания {bin_num[:4]}»",
        "director_name": "Иванов Иван Иванович",
        "registration_date": "2015-03-15",
        "status": "active",
        "source": "mock_egov",
    }


@app.post("/mock/egov/iin", tags=["Mock Integrations"])
def mock_egov_iin(body: dict):
    """Mock eGov — возвращает данные физлица по ИИН."""
    iin = body.get("iin", "")
    if not iin or len(iin) != 12:
        raise HTTPException(400, "ИИН должен содержать 12 цифр")
    return {
        "iin": iin,
        "full_name": "Сейткали Айбек Маратович",
        "birth_date": "1985-07-20",
        "status": "active",
        "source": "mock_egov",
    }


@app.post("/mock/eis/submit", tags=["Mock Integrations"])
def mock_eis_submit(body: dict):
    """Mock ЕИШ — имитирует отправку заявки во внешнюю BPM-систему."""
    ref = "EIS-" + "".join(random.choices(string.ascii_uppercase + string.digits, k=8))
    return {
        "eis_ref": ref,
        "status": "received",
        "bpm_system": "mock_baiterek_bpm",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "message": "Заявка принята в обработку",
    }


@app.get("/mock/eis/status/{ref}", tags=["Mock Integrations"])
def mock_eis_status(ref: str):
    """Mock ЕИШ — статус заявки в BPM."""
    statuses = ["received", "processing", "approved", "rejected"]
    return {
        "eis_ref": ref,
        "status": random.choice(statuses),
        "last_updated": datetime.now(timezone.utc).isoformat(),
        "source": "mock_eis",
    }
