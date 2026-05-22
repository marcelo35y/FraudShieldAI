"""Base agent class for all FraudShieldAI agents."""

from __future__ import annotations

import logging
import uuid
from abc import ABC, abstractmethod
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, Field


class AgentStatus(str, Enum):
    """Agent lifecycle statuses."""

    IDLE = "idle"
    RUNNING = "running"
    PROCESSING = "processing"
    PAUSED = "paused"
    ERROR = "error"
    STOPPED = "stopped"


class AgentMessage(BaseModel):
    """Message passed between agents."""

    message_id: str = Field(
        default_factory=lambda: str(uuid.uuid4()), description="Message ID"
    )
    sender: str = Field(..., description="Sending agent name")
    recipient: str = Field(..., description="Receiving agent name")
    action: str = Field(..., description="Action/command to perform")
    payload: dict[str, Any] = Field(
        default_factory=dict, description="Message payload"
    )
    priority: int = Field(
        default=5, ge=1, le=10, description="Message priority (1=highest)"
    )
    timestamp: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="Message timestamp",
    )
    correlation_id: Optional[str] = Field(
        default=None, description="Correlation ID for request tracking"
    )
    requires_response: bool = Field(
        default=False, description="Whether a response is expected"
    )

    def to_dict(self) -> dict[str, Any]:
        """Serialize to dictionary."""
        return self.model_dump(mode="json")


class AgentMetrics(BaseModel):
    """Performance metrics for an agent."""

    messages_processed: int = Field(default=0, description="Total messages processed")
    items_analyzed: int = Field(default=0, description="Total items analyzed")
    errors_count: int = Field(default=0, description="Total errors encountered")
    alerts_generated: int = Field(default=0, description="Alerts generated")
    last_activity: Optional[datetime] = Field(
        default=None, description="Last activity timestamp"
    )
    avg_processing_time_ms: float = Field(
        default=0.0, description="Average processing time in ms"
    )
    uptime_seconds: float = Field(default=0.0, description="Total uptime in seconds")

    def to_dict(self) -> dict[str, Any]:
        """Serialize to dictionary."""
        return self.model_dump(mode="json")


class BaseAgent(ABC):
    """Abstract base class for all FraudShieldAI agents.

    Each agent is a specialized processing unit that handles a specific aspect
    of blockchain fraud detection. Agents communicate via messages and maintain
    their own state and metrics.
    """

    def __init__(self, name: str, description: str = "", config: Optional[dict[str, Any]] = None):
        """Initialize the base agent.

        Args:
            name: Agent name/identifier
            description: Human-readable description
            config: Optional configuration dictionary
        """
        self.name = name
        self.description = description
        self.config = config or {}
        self.status = AgentStatus.IDLE
        self.metrics = AgentMetrics()
        self.message_queue: list[AgentMessage] = []
        self.logger = logging.getLogger(f"fraudshield.agent.{name}")
        self._started_at: Optional[datetime] = None
        self._handlers: dict[str, Any] = {}
        self._register_handlers()

    def _register_handlers(self) -> None:
        """Register message handlers. Override in subclasses."""
        pass

    async def start(self) -> None:
        """Start the agent."""
        self.status = AgentStatus.RUNNING
        self._started_at = datetime.now(timezone.utc)
        self.logger.info(f"Agent {self.name} started")

    async def stop(self) -> None:
        """Stop the agent."""
        self.status = AgentStatus.STOPPED
        self.logger.info(f"Agent {self.name} stopped")

    async def pause(self) -> None:
        """Pause the agent."""
        self.status = AgentStatus.PAUSED
        self.logger.info(f"Agent {self.name} paused")

    async def resume(self) -> None:
        """Resume the agent."""
        self.status = AgentStatus.RUNNING
        self.logger.info(f"Agent {self.name} resumed")

    async def send_message(
        self,
        recipient: str,
        action: str,
        payload: Optional[dict[str, Any]] = None,
        priority: int = 5,
        correlation_id: Optional[str] = None,
    ) -> AgentMessage:
        """Create and return an outgoing message.

        Args:
            recipient: Target agent name
            action: Action/command
            payload: Message payload
            priority: Priority level (1=highest)
            correlation_id: Request correlation ID

        Returns:
            The created message
        """
        message = AgentMessage(
            sender=self.name,
            recipient=recipient,
            action=action,
            payload=payload or {},
            priority=priority,
            correlation_id=correlation_id,
        )
        self.logger.debug(f"Sending message to {recipient}: {action}")
        return message

    async def receive_message(self, message: AgentMessage) -> Optional[dict[str, Any]]:
        """Process an incoming message.

        Args:
            message: The incoming message

        Returns:
            Optional response payload
        """
        self.message_queue.append(message)
        self.metrics.messages_processed += 1
        self.metrics.last_activity = datetime.now(timezone.utc)

        handler = self._handlers.get(message.action)
        if handler:
            try:
                return await handler(message)
            except Exception as e:
                self.metrics.errors_count += 1
                self.logger.error(f"Error handling message {message.action}: {e}")
                raise
        else:
            self.logger.warning(f"No handler for action: {message.action}")
            return None

    @abstractmethod
    async def process(self, data: dict[str, Any]) -> dict[str, Any]:
        """Process data and return results.

        Args:
            data: Input data to process

        Returns:
            Processing results
        """
        ...

    async def health_check(self) -> dict[str, Any]:
        """Return agent health status.

        Returns:
            Health status dictionary
        """
        uptime = 0.0
        if self._started_at:
            delta = datetime.now(timezone.utc) - self._started_at
            uptime = delta.total_seconds()

        return {
            "agent": self.name,
            "status": self.status.value,
            "uptime_seconds": uptime,
            "messages_processed": self.metrics.messages_processed,
            "errors_count": self.metrics.errors_count,
            "queue_size": len(self.message_queue),
            "last_activity": (
                self.metrics.last_activity.isoformat()
                if self.metrics.last_activity
                else None
            ),
        }

    def update_config(self, config: dict[str, Any]) -> None:
        """Update agent configuration.

        Args:
            config: New configuration values
        """
        self.config.update(config)
        self.logger.info(f"Configuration updated: {list(config.keys())}")

    def reset_metrics(self) -> None:
        """Reset agent metrics."""
        self.metrics = AgentMetrics()
        self.logger.info("Metrics reset")

    def __repr__(self) -> str:
        return f"<{self.__class__.__name__}(name='{self.name}', status='{self.status.value}')>"
