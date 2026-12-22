from typing import Any, Literal

from pydantic import BaseModel, Field, model_validator

Group = Literal["custom", "public"]
LogFormat = Literal[".evtx", ".json", ".jsonl"]
LOG_FORMATS = {".evtx", ".json", ".jsonl"}


class InputItem(BaseModel):
    sample_id: str = Field(min_length=1, max_length=250)
    file: str | None = None
    log: str | None = None
    label: Literal["malicious", "benign"] | None = None

    @model_validator(mode="after")
    def has_input(self):
        if not (self.file or self.log):
            raise ValueError("Provide a file or log")
        return self


class BatchRequest(BaseModel):
    items: list[InputItem] = Field(min_length=1, max_length=5000)
    groups: list[Group] = Field(default_factory=lambda: ["custom"], min_length=1, max_length=2)

    @model_validator(mode="after")
    def unique_items(self):
        if len({item.sample_id for item in self.items}) != len(self.items):
            raise ValueError("Sample IDs must be unique")
        return self


class DirectoryRequest(BaseModel):
    directory: str = "."
    kind: Literal["file", "log"] = "file"
    label: Literal["malicious", "benign"] | None = None
    groups: list[Group] = Field(default_factory=lambda: ["custom"], min_length=1, max_length=2)


class StaticHit(BaseModel):
    rule: str
    group: Group
    source: str
    tags: list[str]
    meta: dict[str, Any]
    strings: list[dict[str, Any]]


class BehaviorHit(BaseModel):
    rule: str
    title: str
    group: Group
    source: str
    tags: list[str]
    event_index: int
    event: dict[str, Any]


class SampleResult(BaseModel):
    sample_id: str
    label: Literal["malicious", "benign"] | None
    detected: bool | None
    static: dict[str, Any] | None
    behavior: dict[str, Any] | None
    errors: dict[str, str]
    partial: bool
    verdict: Literal["clean", "suspicious", "malicious"] = "clean"
    score: int = 0
    detection_mode: Literal["static_only", "dynamic_only", "static_dynamic"] = "static_only"
    score_signals: list[dict[str, Any]] = Field(default_factory=list)


class Metrics(BaseModel):
    tp: int
    fp: int
    tn: int
    fn: int
    accuracy: float | None
    recall: float | None
    tpr: float | None
    fpr: float | None
    precision: float | None
    f1: float | None
    fnr: float | None = None
    by_file_type: dict[str, dict[str, Any]] = Field(default_factory=dict)
    rule_groups: dict[str, Any] = Field(default_factory=dict)
    misses: list[dict[str, Any]] = Field(default_factory=list)
    errors: list[dict[str, Any]] = Field(default_factory=list)
    rule_compile_errors: list[dict[str, Any]] = Field(default_factory=list)
    total: int
    scored: int
    exclusions: dict[str, int]


class TaskAccepted(BaseModel):
    id: str
    state: Literal["queued"]
    total: int


class TaskSummary(BaseModel):
    id: str
    state: Literal["queued", "running", "completed", "failed", "interrupted"]
    total: int
    completed: int
    created: str


class HashMatch(BaseModel):
    task_id: str
    sample_id: str
    state: Literal["queued", "running", "completed", "failed", "interrupted"]
    created: str
    detected: bool | None
    partial: bool
    yara_hits: int
    sigma_hits: int


class HashLookup(BaseModel):
    sha256: str
    matches: list[HashMatch]
    truncated: bool


class TaskDetail(TaskSummary):
    groups: list[Group]
    rules: dict[str, dict[str, Any]] | None
    results: list[SampleResult]
    metrics: Metrics | None
    error: str | None
