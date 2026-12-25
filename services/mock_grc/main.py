"""Stand-in for the CNC 419 GRC platform, so this project works alone. Same API as the real one."""
import json

from fastapi import Depends, FastAPI
from pydantic import BaseModel, Field

from services.common.db import service_only

app = FastAPI(title="Mock GRC", dependencies=[Depends(service_only)])
ASSETS = json.load(open("services/mock_grc/assets.json"))
received = {}


class Incident(BaseModel):
    incident_id: str = Field(min_length=3)
    exercise_run_id: str | None
    target_asset: str
    mitre_technique_id: str = Field(pattern=r"^T\d{4}(\.\d{3})?$")
    mttd_sec: float | None = Field(ge=0)
    mttc_sec: float | None = Field(ge=0)
    mttr_sec: float | None = Field(ge=0)
    containment_action: str
    residual_status: str
    model_config = {"extra": "allow"}


@app.get("/api/v1/assets/profile")
def assets():
    return ASSETS


@app.post("/api/v1/incidents")
def incident(i: Incident):
    new = i.incident_id not in received
    received[i.incident_id] = i.model_dump()            # sending the same incident again updates it
    return {"status": "created" if new else "updated"}


@app.get("/api/v1/incidents")
def incidents():
    return list(received.values())
