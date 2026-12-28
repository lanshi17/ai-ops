"""Machine hardware resource snapshots and daily network attack statistics."""

from __future__ import annotations

from datetime import date, datetime
from typing import Any

from sqlalchemy import (
    JSON,
    BigInteger,
    Date,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column

from aiops.infrastructure.persistence.db import Base
from aiops.infrastructure.security import utcnow


class MachineResourceSnapshot(Base):
    __tablename__ = "machine_resource_snapshots"
    __table_args__ = (
        UniqueConstraint(
            "machine_id",
            "collected_at",
            name="uq_machine_resource_snapshots_machine_collected",
        ),
        Index(
            "ix_machine_resource_snapshots_machine_collected",
            "machine_id",
            "collected_at",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    machine_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("machines.machine_id", ondelete="CASCADE"),
        nullable=False,
    )
    collected_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )
    received_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )
    source: Mapped[str] = mapped_column(String(32), nullable=False, default="ssh")
    collected_by: Mapped[str] = mapped_column(
        String(128), nullable=False, default="system"
    )
    hostname: Mapped[str | None] = mapped_column(String(256), nullable=True)
    os: Mapped[str | None] = mapped_column(String(256), nullable=True)
    kernel: Mapped[str | None] = mapped_column(String(256), nullable=True)
    cpu_usage_percent: Mapped[float | None] = mapped_column(Float, nullable=True)
    cpu_cores: Mapped[int | None] = mapped_column(Integer, nullable=True)
    cpu_load_1: Mapped[float | None] = mapped_column(Float, nullable=True)
    cpu_load_5: Mapped[float | None] = mapped_column(Float, nullable=True)
    cpu_load_15: Mapped[float | None] = mapped_column(Float, nullable=True)
    memory_total_bytes: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    memory_used_bytes: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    memory_usage_percent: Mapped[float | None] = mapped_column(Float, nullable=True)
    swap_total_bytes: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    swap_used_bytes: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    disk_total_bytes: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    disk_used_bytes: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    disk_usage_percent: Mapped[float | None] = mapped_column(Float, nullable=True)
    gpu_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    gpu_avg_utilization_percent: Mapped[float | None] = mapped_column(
        Float, nullable=True
    )
    gpu_avg_memory_usage_percent: Mapped[float | None] = mapped_column(
        Float, nullable=True
    )
    network_rx_bytes: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    network_tx_bytes: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    uptime_seconds: Mapped[float | None] = mapped_column(Float, nullable=True)
    metrics: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )


class NetworkAttackDailyStat(Base):
    __tablename__ = "network_attack_daily_stats"
    __table_args__ = (
        UniqueConstraint(
            "machine_id",
            "day",
            name="uq_network_attack_daily_stats_machine_day",
        ),
        Index("ix_network_attack_daily_stats_machine", "machine_id"),
        Index("ix_network_attack_daily_stats_day", "day"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    machine_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("machines.machine_id", ondelete="CASCADE"),
        nullable=False,
    )
    day: Mapped[date] = mapped_column(Date, nullable=False)
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    blocked: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    unique_sources: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    unique_blocked_sources: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0
    )
    top_sources: Mapped[list[Any]] = mapped_column(JSON, nullable=False, default=list)
    source_ips: Mapped[list[Any]] = mapped_column(JSON, nullable=False, default=list)
    by_type: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    by_sensor: Mapped[dict[str, Any]] = mapped_column(
        JSON, nullable=False, default=dict
    )
    by_action: Mapped[dict[str, Any]] = mapped_column(
        JSON, nullable=False, default=dict
    )
    source: Mapped[str] = mapped_column(String(32), nullable=False, default="ssh")
    collected_by: Mapped[str] = mapped_column(
        String(128), nullable=False, default="system"
    )
    collected_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )
