# Author: TSP Team, 2026
# Created for Baiterek Hackathon
"""
Verification Layer — Python → Aksakal (Go, порт 8080) напрямую.
Fallback: локальная проверка если Aksakal недоступен.
"""

import hashlib
import json
import os
from datetime import datetime, timezone
from typing import Any

import httpx

_AKSAKAL_URL = os.environ.get("AKSAKAL_URL", "http://localhost:8080")

_fl_buffer: list[dict] = []
_FL_BATCH_SIZE = 10


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _sha256(data: dict) -> str:
    raw = json.dumps(data, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(raw.encode()).hexdigest()


# ── 1. Tamga на атом ──────────────────────────────────────────────────────────

def stamp_atom(atom_data: dict) -> dict:
    """Подписывает JSON атома через Aksakal Ed25519. Fallback — SHA256."""
    clean = {k: v for k, v in atom_data.items() if k not in ("atom_tamga_id", "stamped_at", "aksakal_signature", "aksakal_pub_key")}
    tamga_id = _sha256(clean)

    try:
        resp = httpx.post(f"{_AKSAKAL_URL}/internal/sign", json=clean, timeout=3.0)
        if resp.is_success:
            data = resp.json()
            return {
                "atom_tamga_id": tamga_id,
                "stamped_at": _now(),
                "aksakal_signature": data.get("signature"),
                "aksakal_pub_key": data.get("pub_key"),
            }
    except Exception:
        pass

    return {"atom_tamga_id": tamga_id, "stamped_at": _now(), "aksakal_signature": None}


def verify_atom_integrity(atom: dict) -> bool:
    stored = atom.get("atom_tamga_id")
    if not stored:
        return True
    clean = {k: v for k, v in atom.items() if k not in ("atom_tamga_id", "stamped_at", "aksakal_signature", "aksakal_pub_key")}
    return _sha256(clean) == stored


# ── 2. Tol-верификация заявки ─────────────────────────────────────────────────

def _all_fields(atom: dict) -> list:
    """Собирает все поля из атома — поддерживает flat fields и steps[].fields."""
    if "steps" in atom:
        result = []
        for step in atom["steps"]:
            result.extend(step.get("fields", []))
        return result
    return atom.get("fields", [])


def _compute_features(atom: dict, form_data: dict) -> dict:
    params = atom.get("params", {})
    fields = _all_fields(atom)

    skip_types = ("calculated",)
    required_fields = [f for f in fields if f.get("validation", {}).get("required") or f.get("required")]
    required_non_file = [f for f in required_fields if f.get("type") not in skip_types and f.get("type") != "file"]
    all_file_fields = [f for f in fields if f.get("type") == "file"]

    filled_non_file = sum(1 for f in required_non_file if form_data.get(f["id"]) not in (None, "", 0, False))
    fields_completeness = filled_non_file / len(required_non_file) if required_non_file else 1.0

    filled_files = sum(1 for f in all_file_fields if form_data.get(f["id"]) not in (None, ""))
    doc_presence = filled_files / len(all_file_fields) if all_file_fields else 1.0

    def _num(v):
        try: return float(v)
        except Exception: return None

    params_ok = True
    amount_ratio = 0.5

    cost = _num(form_data.get("equipment_cost"))
    if cost is not None:
        max_amount = params.get("max_amount", 1) or 1
        amount_ratio = min(cost / max_amount, 1.0)
        if params.get("min_amount") and cost < params["min_amount"]: params_ok = False
        if params.get("max_amount") and cost > params["max_amount"]: params_ok = False

    adv = _num(form_data.get("advance_pct"))
    if adv is not None:
        if params.get("advance_pct_min") and adv < params["advance_pct_min"]: params_ok = False
        if params.get("advance_pct_max") and adv > params["advance_pct_max"]: params_ok = False

    term = _num(form_data.get("term_months"))
    if term is not None:
        if params.get("min_months") and term < params["min_months"]: params_ok = False
        if params.get("max_months") and term > params["max_months"]: params_ok = False

    return {
        "fields_completeness": round(fields_completeness, 4),
        "params_compliance": 1.0 if params_ok else 0.0,
        "amount_ratio": round(amount_ratio, 4),
        "doc_presence": round(doc_presence, 4),
    }


def verify_tol(atom: dict, form_data: dict) -> dict[str, Any]:
    features = _compute_features(atom, form_data)
    tamga_id = _sha256({"atom_id": atom.get("atom_id"), "form": form_data, "ts": _now()})

    try:
        resp = httpx.post(f"{_AKSAKAL_URL}/internal/score", json=features, timeout=5.0)
        if resp.is_success:
            result = resp.json()
            trust_score = result.get("trust_score", 0.5)
            status = result.get("status", "BLOCKED")
            reasons = result.get("reasons", [])

            _fl_buffer.append({
                "trust_score": trust_score,
                "status": status,
                "sources": {
                    "fields_check": features["fields_completeness"] >= 0.9,
                    "params_check": features["params_compliance"] == 1.0,
                },
            })
            if len(_fl_buffer) >= _FL_BATCH_SIZE:
                push_gradient("baiterek_node")

            return {
                "tamga_id": tamga_id,
                "trust_score": trust_score,
                "status": status,
                "aksakal_used": True,
                "tol_sources": {**features, "aksakal_used": True},
                "reasons": reasons,
            }
    except Exception:
        pass

    # Fallback — локальная проверка
    params_ok = features["params_compliance"] == 1.0
    fields_ok = features["fields_completeness"] >= 0.9
    trust_score = 0.87 if (params_ok and fields_ok) else 0.45
    status = "VERIFIED" if trust_score >= 0.80 else "BLOCKED"
    reasons = []
    if not fields_ok:
        reasons.append(f"Заполнено только {int(features['fields_completeness'] * 100)}% обязательных полей")
    if not params_ok:
        reasons.append("Параметры заявки не соответствуют условиям продукта")
    if not reasons:
        reasons.append("Все проверки пройдены успешно")

    return {
        "tamga_id": tamga_id,
        "trust_score": trust_score,
        "status": status,
        "aksakal_used": False,
        "tol_sources": {**features, "aksakal_used": False},
        "reasons": reasons,
    }


# ── 3. Amanat — фиксация графика платежей ────────────────────────────────────

def settle_amanat(app_id: str, tamga_id: str, payment_schedule: list, atom_tamga_id: str) -> dict[str, Any]:
    payload = {
        "app_id": app_id,
        "tamga_id": tamga_id,
        "atom_tamga_id": atom_tamga_id,
        "schedule_hash": _sha256({"payments": payment_schedule}),
        "settled_at": _now(),
    }
    amanat_id = _sha256(payload)

    try:
        resp = httpx.post(f"{_AKSAKAL_URL}/internal/sign", json=payload, timeout=5.0)
        if resp.is_success:
            data = resp.json()
            return {
                "amanat_id": amanat_id,
                "status": "SETTLED",
                "settled_at": _now(),
                "amanat_signature": data.get("signature"),
            }
    except Exception:
        pass

    return {"amanat_id": amanat_id, "status": "SETTLED", "settled_at": _now(), "amanat_signature": None}


# ── Federated Learning ────────────────────────────────────────────────────────

def push_gradient(node_id: str) -> bool:
    global _fl_buffer
    if not _fl_buffer:
        return False

    n = len(_fl_buffer)
    grad = [0.0, 0.0, 0.0, 0.0]
    bias_delta = 0.0

    for item in _fl_buffer:
        score = item["trust_score"]
        target = 1.0 if item["status"] == "VERIFIED" else 0.0
        err = target - score
        s = item.get("sources", {})
        grad[0] += err * (1.0 if s.get("fields_check") else 0.5)
        grad[1] += err * (1.0 if s.get("params_check") else 0.0)
        grad[2] += err * 0.1
        grad[3] += err * 0.25
        bias_delta += err

    grad = [g / n for g in grad]
    bias_delta /= n
    _fl_buffer = []

    try:
        resp = httpx.post(
            f"{_AKSAKAL_URL}/federated/update",
            json={"node_id": node_id, "gradients": grad, "bias_delta": bias_delta, "n_samples": n},
            timeout=3.0,
        )
        return resp.is_success
    except Exception:
        return False
