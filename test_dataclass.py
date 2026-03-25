import asyncio
from compliance_brain import ComplianceVerdict
import dataclasses

def safe_dump(model):
    if hasattr(model, 'model_dump'):
        return model.model_dump()
    if dataclasses.is_dataclass(model):
        return dataclasses.asdict(model)
    return dict(model)

v = ComplianceVerdict(
    control="A",
    resource="B",
    raw_status="FAIL",
    drift_detected=True,
    severity="HIGH",
    framework_citation="C",
    explanation="D"
)

try:
    print("Is dataclass?", dataclasses.is_dataclass(v))
    print("safe_dump:", safe_dump(v))
except Exception as e:
    print("Exception:", str(e))
