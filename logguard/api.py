"""FastAPI backend, security middleware, rate limiter, and static web UI for LogGuard."""

from __future__ import annotations

import math
import os
import threading
import time
from collections import Counter, deque
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, File, Form, HTTPException, Query, Request, UploadFile
from fastapi.responses import Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from logguard.detectors import DetectorConfig, Severity
from logguard.eval import generate_synthetic_dataset, run_threshold_sweep
from logguard.parsers import LogFormat
from logguard.response import AnalysisReport, analyze_log_text

MAX_UPLOAD_BYTES = 10 * 1024 * 1024  # 10 MB
DEFAULT_RATE_LIMIT_PER_MIN = 10

ALLOWED_EXTENSIONS = {".log", ".txt", ".csv", ".json", ".ndjson", ".jsonl"}
ALLOWED_CONTENT_TYPES = {
    "",
    "text/plain",
    "text/csv",
    "text/x-log",
    "application/json",
    "application/x-ndjson",
    "application/octet-stream",
    "application/vnd.ms-excel",
}

WEB_STATIC_DIR = Path(__file__).resolve().parent / "web" / "static"

CSP_POLICY = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "frame-ancestors 'none'; "
    "form-action 'self'"
)


class SlidingWindowRateLimiter:
    """Thread-safe in-memory sliding-window rate limiter with bounded bucket pruning."""

    def __init__(self, *, window_seconds: float = 60.0) -> None:
        self.window_seconds = window_seconds
        self._lock = threading.Lock()
        self._requests: dict[str, deque[float]] = {}
        self._last_prune: float = 0.0

    def reset(self) -> None:
        """Clear all tracked client timestamps (intended for test isolation)."""
        with self._lock:
            self._requests.clear()
            self._last_prune = 0.0

    def _prune_stale_clients(self, cutoff: float, now: float) -> None:
        if len(self._requests) < 64 and (now - self._last_prune) < self.window_seconds:
            return
        stale_ips = [
            ip for ip, timestamps in self._requests.items() if not timestamps or timestamps[-1] <= cutoff
        ]
        for ip in stale_ips:
            del self._requests[ip]
        self._last_prune = now

    def check_and_record(self, client_ip: str, *, limit: int) -> tuple[bool, int]:
        """Return (allowed, retry_after_seconds)."""
        now = time.monotonic()
        cutoff = now - self.window_seconds

        with self._lock:
            self._prune_stale_clients(cutoff, now)
            dq = self._requests.get(client_ip)
            if dq is None:
                dq = deque()
                self._requests[client_ip] = dq

            while dq and dq[0] <= cutoff:
                dq.popleft()

            if len(dq) >= limit:
                retry_after = max(1, math.ceil(dq[0] + self.window_seconds - now))
                return False, retry_after

            dq.append(now)
            return True, 0


rate_limiter = SlidingWindowRateLimiter(window_seconds=60.0)


def get_rate_limit_per_min() -> int:
    """Read LOGGUARD_RATE_LIMIT_PER_MIN from environment, defaulting safely to 10."""
    raw = os.environ.get("LOGGUARD_RATE_LIMIT_PER_MIN", str(DEFAULT_RATE_LIMIT_PER_MIN)).strip()
    try:
        parsed = int(raw)
        return parsed if parsed >= 1 else DEFAULT_RATE_LIMIT_PER_MIN
    except ValueError:
        return DEFAULT_RATE_LIMIT_PER_MIN


def is_llm_enabled() -> bool:
    """LLM calls are gated behind LOGGUARD_ENABLE_LLM=true and a configured GEMINI_API_KEY."""
    flag = os.environ.get("LOGGUARD_ENABLE_LLM", "false").strip().lower() == "true"
    has_key = bool(os.environ.get("GEMINI_API_KEY", "").strip())
    return flag and has_key


def enforce_rate_limit(request: Request) -> None:
    """FastAPI dependency enforcing per-IP sliding-window rate limiting."""
    client_ip = request.client.host if request.client else "unknown"
    limit = get_rate_limit_per_min()
    allowed, retry_after = rate_limiter.check_and_record(client_ip, limit=limit)
    if not allowed:
        raise HTTPException(
            status_code=429,
            detail=f"Rate limit exceeded ({limit} requests/min). Try again in {retry_after}s.",
            headers={"Retry-After": str(retry_after)},
        )


class HealthResponse(BaseModel):
    status: str


class ParseSummaryResponse(BaseModel):
    total_lines: int
    parsed_count: int
    skipped_count: int
    skipped_reasons: dict[str, int]


class TopIPStat(BaseModel):
    ip_address: str
    alert_count: int
    event_count: int


class SummaryCardsResponse(BaseModel):
    total_events: int
    total_alerts: int
    severity_counts: dict[str, int]
    top_attacking_ips: list[TopIPStat]


class MitreModel(BaseModel):
    technique_id: str
    technique_name: str
    tactic: str


class EvidenceModel(BaseModel):
    event_count: int
    start_time: str
    end_time: str
    source_ips: list[str]
    usernames: list[str]
    services: list[str]
    details: dict[str, Any] = Field(default_factory=dict)


class AlertModel(BaseModel):
    alert_id: str
    rule_name: str
    severity: str
    mitre_attack: MitreModel
    evidence: EvidenceModel
    summary: str


class TriageModel(BaseModel):
    verdict: str
    confidence: float
    explanation: str
    recommended_action: str
    triage_source: str
    fallback_reason: str | None = None


class BlockRecommendationModel(BaseModel):
    ip_address: str
    iptables_command: str
    fail2ban_command: str | None = None
    note: str
    auto_executed: bool = False


class TriagedAlertItemModel(BaseModel):
    alert: AlertModel
    triage: TriageModel
    block_recommendations: list[BlockRecommendationModel]


class AnalyzeResponse(BaseModel):
    llm_enabled: bool
    parse_summary: ParseSummaryResponse
    summary_cards: SummaryCardsResponse
    alert_count: int
    alerts: list[TriagedAlertItemModel]


class RuleMetricsModel(BaseModel):
    rule_name: str
    alert_count: int
    tp: int
    fp: int
    fn: int
    tn: int
    precision: float
    recall: float
    fpr: float


class EvalPresetModel(BaseModel):
    preset_name: str
    total_events: int
    total_alerts: int
    macro_precision: float
    macro_recall: float
    macro_fpr: float
    per_rule: list[RuleMetricsModel]


class EvalSummaryResponse(BaseModel):
    seed: int
    presets: list[EvalPresetModel]


app = FastAPI(
    title="LogGuard API",
    version="0.3.0",
    description="Stateless deterministic authentication log detection with gated Gemini triage.",
)


@app.middleware("http")
async def add_security_headers(request: Request, call_next: Any) -> Response:
    """Attach strict CSP and content-sniffing protections to all responses."""
    response = await call_next(request)
    response.headers["Content-Security-Policy"] = CSP_POLICY
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


def _validate_upload_metadata(filename: str | None, content_type: str | None) -> None:
    if filename:
        suffix = Path(filename).suffix.lower()
        if suffix and suffix not in ALLOWED_EXTENSIONS:
            raise HTTPException(
                status_code=400,
                detail=(
                    f"Unsupported file extension '{suffix}'. "
                    f"Allowed: {', '.join(sorted(ALLOWED_EXTENSIONS))}"
                ),
            )

    normalized_ct = (content_type or "").split(";", 1)[0].strip().lower()
    if normalized_ct not in ALLOWED_CONTENT_TYPES:
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported content type '{normalized_ct}'. Upload plain text, CSV, or JSON logs.",
        )


def _build_analyze_response(report: AnalysisReport, *, llm_enabled: bool) -> AnalyzeResponse:
    raw = report.to_dict()
    sev_counts: dict[str, int] = {
        sev.value: 0 for sev in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW)
    }
    ip_alerts: Counter[str] = Counter()
    ip_events: Counter[str] = Counter()

    for item in report.items:
        alert = item.triage.alert
        sev_counts[alert.severity.value] = sev_counts.get(alert.severity.value, 0) + 1
        for ip in alert.evidence.source_ips:
            ip_alerts[ip] += 1
            ip_events[ip] += alert.evidence.event_count

    top_ips = [
        TopIPStat(ip_address=ip, alert_count=count, event_count=ip_events[ip])
        for ip, count in sorted(ip_alerts.items(), key=lambda kv: (-kv[1], -ip_events[kv[0]], kv[0]))[:5]
    ]

    summary_cards = SummaryCardsResponse(
        total_events=report.parse_result.parsed_count,
        total_alerts=len(report.items),
        severity_counts=sev_counts,
        top_attacking_ips=top_ips,
    )

    return AnalyzeResponse(
        llm_enabled=llm_enabled,
        parse_summary=ParseSummaryResponse(**raw["parse_summary"]),
        summary_cards=summary_cards,
        alert_count=raw["alert_count"],
        alerts=[TriagedAlertItemModel(**item) for item in raw["alerts"]],
    )


@app.get("/health", response_model=HealthResponse)
def health() -> HealthResponse:
    """Liveness check endpoint."""
    return HealthResponse(status="ok")


@app.post(
    "/analyze",
    response_model=AnalyzeResponse,
    dependencies=[Depends(enforce_rate_limit)],
)
async def analyze_upload(
    file: UploadFile = File(...),
    log_format: LogFormat = Form("auto"),
    use_llm: bool = Form(True),
    brute_force_max_failures: int = Form(5, ge=1, le=1000),
    brute_force_window_minutes: int = Form(5, ge=1, le=1440),
    stuffing_min_distinct_users: int = Form(5, ge=2, le=1000),
) -> AnalyzeResponse:
    """Upload a Linux auth.log or Windows 4624/4625 CSV/JSON file and return triaged alerts."""
    _validate_upload_metadata(file.filename, file.content_type)

    raw_bytes = await file.read(MAX_UPLOAD_BYTES + 1)
    if len(raw_bytes) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="Uploaded log file exceeds 10 MB limit")
    if not raw_bytes:
        raise HTTPException(status_code=400, detail="Uploaded log file is empty")

    content = raw_bytes.decode("utf-8", errors="replace")
    cfg = DetectorConfig(
        brute_force_max_failures=brute_force_max_failures,
        brute_force_window_minutes=brute_force_window_minutes,
        stuffing_min_distinct_users=stuffing_min_distinct_users,
    )
    effective_use_llm = bool(use_llm) and is_llm_enabled()
    report = analyze_log_text(
        content,
        log_format=log_format,
        filename=file.filename,
        detector_config=cfg,
        use_llm=effective_use_llm,
    )
    return _build_analyze_response(report, llm_enabled=effective_use_llm)


@app.post(
    "/analyze/sample",
    response_model=AnalyzeResponse,
    dependencies=[Depends(enforce_rate_limit)],
)
def analyze_sample(
    use_llm: bool = Form(False),
    brute_force_max_failures: int = Form(5, ge=1, le=1000),
    brute_force_window_minutes: int = Form(5, ge=1, le=1440),
    stuffing_min_distinct_users: int = Form(5, ge=2, le=1000),
) -> AnalyzeResponse:
    """Analyze the built-in synthetic evaluation log sample."""
    dataset = generate_synthetic_dataset(seed=42)
    content = "\n".join(item.event.raw_line for item in dataset) + "\n"
    cfg = DetectorConfig(
        brute_force_max_failures=brute_force_max_failures,
        brute_force_window_minutes=brute_force_window_minutes,
        stuffing_min_distinct_users=stuffing_min_distinct_users,
    )
    effective_use_llm = bool(use_llm) and is_llm_enabled()
    report = analyze_log_text(
        content,
        log_format="linux",
        filename="synthetic_auth.log",
        default_year=2026,
        detector_config=cfg,
        use_llm=effective_use_llm,
    )
    return _build_analyze_response(report, llm_enabled=effective_use_llm)


@app.get(
    "/eval",
    response_model=EvalSummaryResponse,
    dependencies=[Depends(enforce_rate_limit)],
)
def get_evaluation_summary(seed: int = Query(default=42, ge=0, le=10000)) -> EvalSummaryResponse:
    """Run deterministic threshold sweep evaluation and return precision/recall/FPR tables."""
    dataset = generate_synthetic_dataset(seed=seed)
    reports = run_threshold_sweep(dataset)
    presets = [
        EvalPresetModel(
            preset_name=rep.preset_name,
            total_events=rep.total_events,
            total_alerts=sum(m.alert_count for m in rep.per_rule),
            macro_precision=round(rep.macro_precision, 4),
            macro_recall=round(rep.macro_recall, 4),
            macro_fpr=round(rep.macro_fpr, 4),
            per_rule=[
                RuleMetricsModel(
                    rule_name=m.rule_name,
                    alert_count=m.alert_count,
                    tp=m.tp,
                    fp=m.fp,
                    fn=m.fn,
                    tn=m.tn,
                    precision=round(m.precision, 4),
                    recall=round(m.recall, 4),
                    fpr=round(m.fpr, 4),
                )
                for m in rep.per_rule
            ],
        )
        for rep in reports
    ]
    return EvalSummaryResponse(seed=seed, presets=presets)


# Mount static web UI at "/" after API routes so API endpoints always take precedence.
app.mount("/", StaticFiles(directory=str(WEB_STATIC_DIR), html=True), name="static")
