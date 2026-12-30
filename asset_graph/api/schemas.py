"""Pydantic request schemas for the asset_graph REST API."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

from ..models import NodeLifecycle, TriageStatus


class LoginReq(BaseModel):
    username: str
    password: str


class ChangePasswordReq(BaseModel):
    current_password: str
    new_password: str
    confirm_password: str | None = None


class ProjectCreateReq(BaseModel):
    name: str
    description: str = ""
    allowed_hosts: list[str] = Field(default_factory=lambda: ["*"])
    allowed_cidrs: list[str] = Field(default_factory=list)
    denied_hosts: list[str] = Field(default_factory=list)
    allowed_ports: list[int] | None = None
    allow_private_ips: bool = False
    verify_tls: bool = True
    schedule_cron: str | None = None
    quiet_hours_utc: str | None = None
    max_qps: int = 5
    max_requests_per_service: int = 40
    max_daily_requests: int = 8000
    max_depth: int = 2
    raw_retention_days: int = 30
    policy_json: dict[str, Any] = Field(default_factory=dict)


class NodePatchReq(BaseModel):
    triage_status: TriageStatus | None = None
    tags: list[str] | None = None
    starred: bool | None = None
    user_note: str | None = None
    lifecycle: NodeLifecycle | None = None


class ClusterSplitReq(BaseModel):
    node_ids: list[str]


class ClusterMergeReq(BaseModel):
    cluster_ids: list[str]
    representative_node_id: str | None = None


class PivotReq(BaseModel):
    plugin_key: str = "mapping_fofa"
    query: str
    auto_enqueue: bool = True


class MultiMappingReq(BaseModel):
    plugins: list[str] = Field(default_factory=list)
    intent_type: str = "domain"
    value: str = ""
    auto_enqueue: bool = True


class RunTriggerReq(BaseModel):
    mode: str = "incremental"
    domain: str | None = None
    plugin_key: str | None = None
    auto_enqueue: bool = False


class ImportTextReq(BaseModel):
    fmt: str = "auto"
    content: str
    source_name: str = "paste"
    auto_run: bool = False


class SuppressionReq(BaseModel):
    project_id: str | None = None
    name: str
    enabled: bool = True
    match_json: dict[str, Any]
    action: str = "hide_in_default"


class BlacklistReq(BaseModel):
    project_id: str | None = None
    sig_type: str
    sig_value: str
    label: str


class CliToolRunReq(BaseModel):
    tool: str
    target: str = ""
    ports: str = "top-100"
    depth: int = 2
    auto_enqueue: bool = True


class FreeIntelRunReq(BaseModel):
    source: str
    target: str = ""
    auto_enqueue: bool = True


class RulesUpdateReq(BaseModel):
    yaml_text: str


class EdgePromoteReq(BaseModel):
    node_ids: list[str]
    run_scan: bool = True


class LlmProbeReq(BaseModel):
    api_base: str = ""
    api_key: str = ""
    model: str = ""


class PivotRunReq(BaseModel):
    candidates: list[dict[str, str]]
    plugins: list[str] | None = None


class WebhookTestReq(BaseModel):
    webhook_url: str = ""
    project_name: str = "global"


class VerificationFeedbackReq(BaseModel):
    verdict: Literal["confirmed_vuln", "false_positive", "needs_recheck"]
    vuln_class: str = ""
    evidence_ref: str = ""
    source: str = "manual"
    note: str = ""


class BatchFeedbackItem(VerificationFeedbackReq):
    node_id: str


class BatchVerificationFeedbackReq(BaseModel):
    items: list[BatchFeedbackItem] = Field(min_length=1, max_length=100)


class AiChainReq(BaseModel):
    mode: Literal["auto", "manual"] = "auto"
    node_ids: list[str] = Field(default_factory=list, max_length=6)
    max_groups: int = Field(default=5, ge=1, le=10)
