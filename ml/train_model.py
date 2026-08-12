"""
AI/ML SQL Injection Detection Model Training

Model:
    TF-IDF character n-grams + Logistic Regression

The model learns to classify:
    0 = Normal input
    1 = SQL Injection
"""

import csv
import json
from pathlib import Path

import joblib

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, classification_report
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline


# ============================================================
# PROJECT PATHS
# ============================================================

# Project root directory
BASE_DIR = Path(__file__).resolve().parents[1]

# Dataset
DATASET = BASE_DIR / "data" / "sqli_dataset.csv"

# Trained ML model
MODEL_PATH = BASE_DIR / "ml" / "sqli_model.joblib"

# Model information
METADATA_PATH = BASE_DIR / "ml" / "model_metadata.json"


# ============================================================
# TRAIN MODEL
# ============================================================

def main():

    print()
    print("=" * 60)
    print("SQL INJECTION AI/ML MODEL TRAINING")
    print("=" * 60)

    # --------------------------------------------------------
    # Check dataset
    # --------------------------------------------------------

    if not DATASET.exists():
        print()
        print("ERROR: Dataset not found!")
        print(f"Expected location:")
        print(DATASET)
        print()
        return

    print()
    print("Dataset:")
    print(DATASET)

    # --------------------------------------------------------
    # Read CSV without pandas
    # --------------------------------------------------------

    with open(DATASET, "r", encoding="utf-8") as file:
        rows = list(csv.DictReader(file))

    if not rows:
        print("ERROR: Dataset is empty.")
        return

    # Extract text and labels
    texts = [row["text"] for row in rows]
    labels = [int(row["label"]) for row in rows]

    print()
    print(f"Total samples: {len(texts)}")
    print(f"Normal samples: {labels.count(0)}")
    print(f"SQL injection samples: {labels.count(1)}")

    # --------------------------------------------------------
    # Split dataset
    # --------------------------------------------------------

    X_train, X_test, y_train, y_test = train_test_split(
        texts,
        labels,
        test_size=0.25,
        random_state=42,
        stratify=labels
    )

    print()
    print(f"Training samples: {len(X_train)}")
    print(f"Testing samples : {len(X_test)}")

    # --------------------------------------------------------
    # Create ML pipeline
    # --------------------------------------------------------

    model = Pipeline([
        (
            "tfidf",
            TfidfVectorizer(
                analyzer="char",
                ngram_range=(2, 5),
                min_df=1,
                sublinear_tf=True
            )
        ),

        (
            "classifier",
            LogisticRegression(
                max_iter=2000,
                class_weight="balanced",
                random_state=42
            )
        )
    ])

    # --------------------------------------------------------
    # Train
    # --------------------------------------------------------

    print()
    print("Training model...")

    model.fit(X_train, y_train)

    print("Training completed.")

    # --------------------------------------------------------
    # Test model
    # --------------------------------------------------------

    print()
    print("Testing model...")

    predictions = model.predict(X_test)

    accuracy = accuracy_score(
        y_test,
        predictions
    )

    print()
    print("=" * 60)
    print("MODEL PERFORMANCE")
    print("=" * 60)

    print(f"Accuracy: {accuracy * 100:.2f}%")

    print()
    print("Classification Report:")

    print(
        classification_report(
            y_test,
            predictions,
            target_names=[
                "Normal",
                "SQL Injection"
            ],
            zero_division=0
        )
    )

    # --------------------------------------------------------
    # Save model
    # --------------------------------------------------------

    print("Saving ML model...")

    MODEL_PATH.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    joblib.dump(
        model,
        MODEL_PATH
    )

    # --------------------------------------------------------
    # Save model metadata
    # --------------------------------------------------------

    report = classification_report(
        y_test,
        predictions,
        output_dict=True,
        zero_division=0
    )

    metadata = {
        "model": "TF-IDF character n-grams + Logistic Regression",

        "accuracy": float(accuracy),

        "samples": len(texts),

        "training_samples": len(X_train),

        "testing_samples": len(X_test),

        "normal_samples": labels.count(0),

        "sql_injection_samples": labels.count(1),

        "labels": sorted(set(labels)),

        "classification_report": report
    }

    METADATA_PATH.write_text(
        json.dumps(
            metadata,
            indent=2
        ),
        encoding="utf-8"
    )

    # --------------------------------------------------------
    # Finished
    # --------------------------------------------------------

    print()
    print("=" * 60)
    print("MODEL TRAINING COMPLETED SUCCESSFULLY")
    print("=" * 60)

    print()
    print("ML Model:")
    print(MODEL_PATH)

    print()
    print("Model Metadata:")
    print(METADATA_PATH)

    print()
    print(f"Final Accuracy: {accuracy * 100:.2f}%")

    print()
    print("=" * 60)


# ============================================================
# PROGRAM ENTRY POINT
# ============================================================

if __name__ == "__main__":
    main()