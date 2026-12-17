from pathlib import Path
import json
import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix
from sklearn.preprocessing import LabelEncoder

TARGET_CANDIDATES = ["Label", "label", "class", "Class", "target", "Target"]

def _target_column(df):
    for col in TARGET_CANDIDATES:
        if col in df.columns:
            return col
    raise ValueError("No label column found. Rename your target column to 'Label' or 'class'.")

def _prepare(df, feature_columns=None):
    data = df.copy()
    data = data.replace([float("inf"), float("-inf")], pd.NA)
    data = data.dropna(axis=1, how="all")
    for col in data.columns:
        if pd.api.types.is_numeric_dtype(data[col]):
            data[col] = data[col].fillna(data[col].median())
        else:
            data[col] = data[col].fillna("Unknown").astype(str)
    data = pd.get_dummies(data, dummy_na=False)
    if feature_columns is not None:
        data = data.reindex(columns=feature_columns, fill_value=0)
    return data

def train_model(csv_path, model_dir):
    model_dir = Path(model_dir); model_dir.mkdir(parents=True, exist_ok=True)
    df = pd.read_csv(csv_path)
    target = _target_column(df)
    y_raw = df[target].astype(str).str.strip()
    X_raw = df.drop(columns=[target])
    if len(df) < 10:
        raise ValueError("At least 10 labelled rows are recommended for training.")
    X = _prepare(X_raw)
    encoder = LabelEncoder()
    y = encoder.fit_transform(y_raw)
    if len(encoder.classes_) < 2:
        raise ValueError("Training dataset must contain at least two classes (for example BENIGN and ATTACK).")
    stratify = y if min(pd.Series(y).value_counts()) >= 2 else None
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.25, random_state=42, stratify=stratify
    )
    model = RandomForestClassifier(n_estimators=120, random_state=42, class_weight="balanced", n_jobs=-1)
    model.fit(X_train, y_train)
    pred = model.predict(X_test)
    bundle = {"model": model, "features": list(X.columns), "encoder": encoder}
    joblib.dump(bundle, model_dir / "nids_model.joblib")
    metrics = {
        "accuracy": round(float(accuracy_score(y_test, pred))*100, 2),
        "precision": round(float(precision_score(y_test, pred, average="weighted", zero_division=0))*100, 2),
        "recall": round(float(recall_score(y_test, pred, average="weighted", zero_division=0))*100, 2),
        "f1_score": round(float(f1_score(y_test, pred, average="weighted", zero_division=0))*100, 2),
        "confusion_matrix": confusion_matrix(y_test, pred).tolist(),
        "classes": encoder.classes_.tolist(),
        "training_rows": int(len(X_train)), "testing_rows": int(len(X_test))
    }
    (model_dir / "metrics.json").write_text(json.dumps(metrics, indent=2))
    return {"message": "Model training completed.", "metrics": metrics}

def predict_dataframe(df, model_dir):
    path = Path(model_dir) / "nids_model.joblib"
    if not path.exists():
        raise ValueError("No trained model found. Upload a labelled dataset and train the model first.")
    bundle = joblib.load(path)
    X = _prepare(df, bundle["features"])
    pred = bundle["model"].predict(X)
    labels = bundle["encoder"].inverse_transform(pred)
    output = []
    for i, label in enumerate(labels):
        normal = str(label).lower() in ("normal", "benign", "0", "false")
        score = 5 if normal else 85
        row = df.iloc[i].to_dict()
        output.append({
            "prediction": str(label),
            "severity": "Info" if normal else ("Critical" if score >= 90 else "High"),
            "risk_score": score,
            "src_ip": row.get("Source IP", row.get("src_ip", row.get("Src IP", "Unknown"))),
            "dst_ip": row.get("Destination IP", row.get("dst_ip", row.get("Dst IP", "Unknown"))),
            "protocol": row.get("Protocol", row.get("protocol", "Unknown"))
        })
    return output

def evaluate_model(model_dir):
    path = Path(model_dir) / "metrics.json"
    if not path.exists():
        return {"available": False, "message": "Train a model to view evaluation metrics."}
    return {"available": True, **json.loads(path.read_text())}

def model_status():
    return {"trained": (Path(__file__).resolve().parent / "models" / "nids_model.joblib").exists()}
