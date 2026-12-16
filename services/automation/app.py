import os
from datetime import datetime, timezone
from typing import Any
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

app = FastAPI(title="Automation Execution Service", version="1.0.0")

class ExecutionRequest(BaseModel):
    execution_id: str
    integration_id: str
    kind: str = Field(min_length=2, max_length=50)
    payload: dict[str, Any] = Field(default_factory=dict)

@app.get("/health")
def health():
    return {"status": "ok", "service": "automation", "timestamp": datetime.now(timezone.utc).isoformat()}

@app.post("/execute")
def execute(request: ExecutionRequest, x_service_token: str | None = Header(default=None)):
    expected = os.getenv("SERVICE_TOKEN", "")
    if not expected or x_service_token != expected:
        raise HTTPException(status_code=401, detail="Invalid service token")
    # Generic safe baseline executor: records a normalized event summary.
    # Add provider-specific adapters here; never execute arbitrary payload code.
    return {
        "execution_id": request.execution_id,
        "integration_id": request.integration_id,
        "kind": request.kind,
        "accepted": True,
        "payload_keys": sorted(request.payload.keys()),
        "processed_at": datetime.now(timezone.utc).isoformat()
    }
