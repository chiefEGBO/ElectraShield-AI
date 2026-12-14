import numpy as np

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    classification_report,
)

from backend.app.ml.training import (
    generate_normal_training_data,
)

from backend.app.ml.anomaly_detector import load_model


def generate_evaluation_data(
    normal_samples=1000,
    anomaly_samples=300,
    random_state=42,
):
    """
    Generate synthetic normal and anomalous observations.

    Labels:
        1  = normal
        -1 = anomalous
    """

    rng = np.random.default_rng(random_state)

    normal_data = generate_normal_training_data(
        samples=normal_samples,
        random_state=random_state,
    )

    anomaly_data = np.column_stack([

        rng.uniform(4.0, 15.0, anomaly_samples),

        rng.uniform(0.90, 1.0, anomaly_samples),

        rng.uniform(4.0, 15.0, anomaly_samples),

        rng.uniform(0.20, 0.80, anomaly_samples),

        rng.integers(5, 30, anomaly_samples),

        rng.integers(30, 200, anomaly_samples),

        rng.uniform(120, 600, anomaly_samples),

    ])

    X = np.vstack([
        normal_data,
        anomaly_data,
    ])

    y = np.concatenate([
        np.ones(normal_samples),
        -np.ones(anomaly_samples),
    ])

    indices = rng.permutation(len(X))

    return X[indices], y[indices]


def evaluate_model():

    model = load_model()

    X, y_true = generate_evaluation_data()

    predictions = model.predict(X)

    accuracy = accuracy_score(
        y_true,
        predictions,
    )

    precision = precision_score(
        y_true,
        predictions,
        pos_label=-1,
        zero_division=0,
    )

    recall = recall_score(
        y_true,
        predictions,
        pos_label=-1,
        zero_division=0,
    )

    f1 = f1_score(
        y_true,
        predictions,
        pos_label=-1,
        zero_division=0,
    )

    matrix = confusion_matrix(
        y_true,
        predictions,
        labels=[1, -1],
    )

    report = classification_report(
        y_true,
        predictions,
        labels=[1, -1],
        target_names=[
            "Normal",
            "Anomalous",
        ],
        zero_division=0,
    )

    true_negative, false_positive, false_negative, true_positive = (
        matrix.ravel()
    )

    false_positive_rate = (
        false_positive / (false_positive + true_negative)
        if (false_positive + true_negative) > 0
        else 0
    )

    return {
        "algorithm": "IsolationForest",

        "evaluation_samples": len(X),

        "normal_samples": int(np.sum(y_true == 1)),

        "anomalous_samples": int(np.sum(y_true == -1)),

        "accuracy": round(float(accuracy), 4),

        "precision": round(float(precision), 4),

        "recall": round(float(recall), 4),

        "f1_score": round(float(f1), 4),

        "false_positive_rate": round(
            float(false_positive_rate),
            4,
        ),

        "confusion_matrix": {
            "true_normal": int(true_negative),
            "false_anomaly": int(false_positive),
            "missed_anomaly": int(false_negative),
            "detected_anomaly": int(true_positive),
        },

        "classification_report": report,
    }


if __name__ == "__main__":

    results = evaluate_model()

    print("\nISOLATION FOREST EVALUATION")
    print("=" * 40)

    for key, value in results.items():

        if key != "classification_report":
            print(f"{key}: {value}")

    print("\nCLASSIFICATION REPORT")
    print(results["classification_report"])