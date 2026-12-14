import joblib
import numpy as np

from functools import lru_cache

from backend.app.ml.training import MODEL_PATH
from backend.app.ml.features import (
    FEATURE_NAMES,
    extract_availability_features,
)


@lru_cache(maxsize=1)
def load_model():
    """
    Load the trained Isolation Forest model.

    The model is cached to avoid repeatedly loading it
    from disk during event processing.
    """

    if not MODEL_PATH.exists():
        raise FileNotFoundError(
            "Trained ML model not found. "
            "Run python -m backend.app.ml.training first."
        )

    model_data = joblib.load(MODEL_PATH)

    if model_data.get("feature_names") != FEATURE_NAMES:
        raise ValueError(
            "Model feature configuration does not match "
            "the current feature extraction configuration."
        )

    return model_data["model"]


def detect_availability_anomaly(event):
    """
    Analyse an availability security event using Isolation Forest.

    Returns None for unsupported event types.

    Returns a dictionary containing the prediction,
    anomaly score and extracted features.
    """

    features = extract_availability_features(event)

    if features is None:
        return None

    model = load_model()

    feature_vector = np.array(
        [[features[name] for name in FEATURE_NAMES]],
        dtype=float,
    )

    prediction = int(model.predict(feature_vector)[0])

    decision_score = float(
        model.decision_function(feature_vector)[0]
    )

    is_anomaly = prediction == -1

    return {
        "algorithm": "IsolationForest",

        "prediction": (
            "anomalous" if is_anomaly else "normal"
        ),

        "is_anomaly": is_anomaly,

        "anomaly_score": round(
            -decision_score,
            6,
        ),

        "decision_score": round(
            decision_score,
            6,
        ),

        "features": features,

        "feature_names": FEATURE_NAMES,

        "model_version": "1.0",

        "simulation": (
            event.raw_data or {}
        ).get("simulation", False),
    }