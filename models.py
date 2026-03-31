"""Pydantic models for Subdomain Reaper API."""

from __future__ import annotations

import uuid
from datetime import datetime
from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field, field_validator


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------

class EnumStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"


class TakeoverConfidence(str, Enum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"
    NONE = "none"


class RecordType(str, Enum):
    A = "A"
    AAAA = "AAAA"
    CNAME = "CNAME"
    MX = "MX"
    TXT = "TXT"
    NS = "NS"
    SOA = "SOA"


# ---------------------------------------------------------------------------
# Request models
# ---------------------------------------------------------------------------

class EnumerateRequest(BaseModel):
    domain: str = Field(..., description="Target domain to enumerate subdomains for")
    wordlist_brute: bool = Field(True, description="Enable wordlist brute-force enumeration")
    ct_logs: bool = Field(True, description="Query Certificate Transparency logs (crt.sh)")
    zone_transfer: bool = Field(True, description="Attempt DNS zone transfer")
    recursive: bool = Field(False, description="Enable recursive subdomain enumeration")
    recursive_depth: int = Field(2, ge=1, le=5, description="Max recursion depth for sub-sub domains")
    http_probe: bool = Field(True, description="Probe discovered subdomains over HTTP/HTTPS")
    collect_records: bool = Field(True, description="Collect DNS records (A, AAAA, CNAME, MX, TXT)")

    @field_validator("domain")
    @classmethod
    def validate_domain(cls, v: str) -> str:
        v = v.strip().lower().rstrip(".")
        if not v or ".." in v or v.startswith(".") or " " in v:
            raise ValueError("Invalid domain format")
        return v


class TakeoverCheckRequest(BaseModel):
    enum_id: Optional[str] = Field(None, description="Enumeration ID whose results to check")
    subdomains: Optional[list[str]] = Field(None, description="Explicit list of subdomains to check")
    domain: Optional[str] = Field(None, description="Parent domain (used when subdomains list provided)")

    @field_validator("subdomains")
    @classmethod
    def validate_subdomains(cls, v: Optional[list[str]]) -> Optional[list[str]]:
        if v is not None:
            return [s.strip().lower().rstrip(".") for s in v if s.strip()]
        return v


# ---------------------------------------------------------------------------
# DNS / HTTP result models
# ---------------------------------------------------------------------------

class DNSRecord(BaseModel):
    type: RecordType
    value: str
    ttl: Optional[int] = None


class HTTPProbeResult(BaseModel):
    url: str
    status_code: int
    title: Optional[str] = None
    server: Optional[str] = None
    content_length: Optional[int] = None
    redirect_url: Optional[str] = None
    technologies: list[str] = Field(default_factory=list)
    response_time_ms: Optional[float] = None


class SubdomainResult(BaseModel):
    subdomain: str
    ip_addresses: list[str] = Field(default_factory=list)
    dns_records: list[DNSRecord] = Field(default_factory=list)
    cname_chain: list[str] = Field(default_factory=list)
    sources: list[str] = Field(default_factory=list)
    http: Optional[HTTPProbeResult] = None
    https: Optional[HTTPProbeResult] = None
    is_wildcard: bool = False


# ---------------------------------------------------------------------------
# Takeover models
# ---------------------------------------------------------------------------

class TakeoverFinding(BaseModel):
    subdomain: str
    service: str
    cname: Optional[str] = None
    evidence: str
    confidence: TakeoverConfidence
    documentation_url: Optional[str] = None
    type: str = Field("cname", description="Takeover vector: cname, ns, mx, dangling")


class TakeoverReport(BaseModel):
    domain: str
    checked_at: datetime = Field(default_factory=datetime.utcnow)
    total_checked: int = 0
    vulnerable: list[TakeoverFinding] = Field(default_factory=list)
    potential: list[TakeoverFinding] = Field(default_factory=list)
    not_vulnerable: int = 0


# ---------------------------------------------------------------------------
# Enumeration report
# ---------------------------------------------------------------------------

class EnumerationReport(BaseModel):
    enum_id: str = Field(default_factory=lambda: uuid.uuid4().hex[:12])
    domain: str
    status: EnumStatus = EnumStatus.PENDING
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    total_found: int = 0
    unique_ips: int = 0
    wildcard_detected: bool = False
    subdomains: list[SubdomainResult] = Field(default_factory=list)
    takeover: Optional[TakeoverReport] = None
    errors: list[str] = Field(default_factory=list)
    duration_seconds: Optional[float] = None


# ---------------------------------------------------------------------------
# API response wrappers
# ---------------------------------------------------------------------------

class EnumerateResponse(BaseModel):
    enum_id: str
    status: EnumStatus
    message: str


class HealthResponse(BaseModel):
    status: str = "healthy"
    version: str = "1.0.0"
    uptime_seconds: float
    enumerations_in_memory: int
