#!/usr/bin/env python3
"""Validate ndjson traces against the strict event schema.

Written from the API description; p3pyutil/trace_events.py is authoritative.
"""
import sys
from typing import Annotated, Literal, Optional, Union

from pydantic import BaseModel, ConfigDict, Field, TypeAdapter, model_validator


class Strict(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")


class Target(Strict):
    kind: Literal["raw", "module"]
    raw: Optional[int] = None
    module: Optional[str] = None
    offset: Optional[int] = None

    @model_validator(mode="after")
    def invariants(self):
        present = (self.raw is not None, self.module is not None, self.offset is not None)
        assert present == ((True, False, False) if self.kind == "raw" else (False, True, True))
        return self


class Event(Strict):
    timestamp: str
    pid: int


class Exec(Event):
    kind: Literal["EXEC"]
    binary: str


class Child(Event):
    kind: Literal["FORK", "CLONE", "VFORK"]
    parent_pid: int
    child_pid: int
    detached: bool = False


class Exit(Event):
    kind: Literal["EXIT"]
    code: int


class Stopped(Event):
    kind: Literal["STOPPED"]
    signal: str
    rip: int


class BpHit(Event):
    kind: Literal["BP_HIT"]
    target: Target


class Call(Event):
    kind: Literal["CALL"]
    target: Target
    dest: Optional[Target]


class CallInd(Event):
    kind: Literal["CALL_IND"]
    target: Target
    via: str
    dest: Optional[Target]


class Ret(Event):
    kind: Literal["RET"]
    target: int


class Phase(Event):
    kind: Literal["PHASE"]
    phase_number: int
    mode: Literal["CONT", "SINGLE_STEP"]
    anchor: int
    stop_addr: int
    steps: int = 0


class Mmap(Event):
    kind: Literal["MMAP"]
    base: int
    size: int
    module: Optional[str] = None
    offset: int = 0


class Munmap(Event):
    kind: Literal["MUNMAP"]
    base: int
    size: int


class Log(Event):
    kind: Literal["LOG"]
    level: Literal["TRACE", "DEBUG", "INFO", "WARN", "ERROR"]
    target: str
    message: str


class RangeStatus(Strict):
    start: Optional[str]
    end: Optional[str]
    state: Literal["WAITING", "TRACING", "COMPLETED", "INCOMPLETE"]


class TargetStatus(Strict):
    pid: Optional[int]
    state: Literal["NOT_FOUND", "RUNNING", "EXITED", "SIGNALED", "DETACHED", "KILLED"]
    exit_code: Optional[int]
    signal: Optional[str]


class Status(Strict):
    outcome: Literal["SUCCESS", "INCOMPLETE", "BP_NEVER_FIRED", "TIMEOUT_ABORT", "TARGET_KILLED", "SIGNAL_LOOP",
                     "INTERRUPTED", "EXEC_FAILED", "PTRACE_DENIED", "INVALID_ARGUMENTS", "INTERNAL"]
    message: Optional[str]
    tracer_pid: int
    requested: int
    completed: int
    ranges: list[RangeStatus]
    target: TargetStatus
    left_out: Optional[int]


class Outcome(Event):
    kind: Literal["OUTCOME"]
    status: Status


ANY = TypeAdapter(Annotated[
    Union[Exec, Child, Exit, Stopped, BpHit, Call, CallInd, Ret, Phase, Mmap, Munmap, Log, Outcome],
    Field(discriminator="kind"),
])

for path in sys.argv[1:]:
    with open(path) as f:
        for line in f:
            ANY.validate_json(line)
