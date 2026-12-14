from pathlib import Path

import joblib
import numpy as np

from sklearn.ensemble import IsolationForest

from backend.app.ml.features import (
    FEATURE_NAMES,
)


MODEL_DIRECTORY = (
    Path(__file__).resolve().parent / "models"
)

MODEL_PATH = MODEL_DIRECTORY / "isolation_forest.joblib"


def generate_normal_training_data(
    samples: int = 5000,
    random_state: int = 42,
):
    """
    Generate synthetic normal electoral infrastructure telemetry.

    The model learns normal operational patterns from this dataset.
    """

    rng = np.random.default_rng(random_state)

    request_rate_ratio = rng.uniform(
        0.5,
        1.5,
        samples,
    )

    connection_utilization = rng.uniform(
        0.1,
        0.75,
        samples,
    )

    latency_ratio = rng.uniform(
        0.5,
        1.8,
        samples,
    )

    http_5xx_rate = rng.uniform(
        0.0,
        0.08,
        samples,
    )

    failed_transmissions = rng.integers(
        0,
        3,
        samples,
    )

    upload_queue_depth = rng.integers(
        0,
        20,
        samples,
    )

    heartbeat_age_seconds = rng.uniform(
        0,
        90,
        samples,
    )

    data = np.column_stack([
        request_rate_ratio,
        connection_utilization,
        latency_ratio,
        http_5xx_rate,
        failed_transmissions,
        upload_queue_depth,
        heartbeat_age_seconds,
    ])

    return data


def train_model(
    samples: int = 5000,
    random_state: int = 42,
):
    """
    Train and save the Isolation Forest anomaly detector.
    """

    training_data = generate_normal_training_data(
        samples=samples,
        random_state=random_state,
    )

    model = IsolationForest(
        n_estimators=200,
        contamination=0.03,
        random_state=random_state,
    )

    model.fit(training_data)

    MODEL_DIRECTORY.mkdir(
        parents=True,
        exist_ok=True,
    )

    joblib.dump(
        {
            "model": model,
            "feature_names": FEATURE_NAMES,
            "training_samples": samples,
            "algorithm": "IsolationForest",
        },
        MODEL_PATH,
    )

    return {
        "model_path": str(MODEL_PATH),
        "algorithm": "IsolationForest",
        "training_samples": samples,
        "features": FEATURE_NAMES,
    }


if __name__ == "__main__":
    result = train_model()

    print("ML MODEL TRAINING COMPLETED")
    print("---------------------------")
    print(f"Algorithm: {result['algorithm']}")
    print(f"Training samples: {result['training_samples']}")
    print(f"Features: {len(result['features'])}")
    print(f"Model saved to: {result['model_path']}")