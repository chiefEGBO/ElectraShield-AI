from typing import Any

from backend.app.services.detection.rules import (
    DetectionFinding,
)

from backend.app.ml.anomaly_detector import (
    detect_availability_anomaly,
)


def evaluate_ml_event(event) -> list[DetectionFinding]:
    """
    Evaluate a security event using the trained ML model.

    Currently supports availability telemetry only.
    """

    result = detect_availability_anomaly(event)

    if result is None:
        return []

    if not result["is_anomaly"]:
        return []

    return [
        DetectionFinding(
            rule_id="ML-AVAIL-001",

            title="Machine Learning Availability Anomaly Detected",

            description=(
                "The Isolation Forest model identified an unusual "
                "combination of electoral infrastructure availability "
                "metrics. This observation requires analyst investigation."
            ),

            severity="high",

            confidence_score=0.90,

            evidence={
                "algorithm": result["algorithm"],
                "prediction": result["prediction"],
                "anomaly_score": result["anomaly_score"],
                "decision_score": result["decision_score"],
                "features": result["features"],
                "model_version": result["model_version"],
                "simulation": result["simulation"],
                "detection_source": "machine_learning",
            },
        )
    ]