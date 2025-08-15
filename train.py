# train.py
# Train a CVE severity model compatible with the dashboard's /api/score

import os
import joblib
import pandas as pd
from typing import Optional
from sklearn.model_selection import train_test_split
from sklearn.compose import ColumnTransformer
from sklearn.pipeline import Pipeline
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.preprocessing import OneHotEncoder, StandardScaler
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix, accuracy_score

CSV_PATH   = os.getenv("TRAIN_CSV", "nvd_cves.csv")   # change if you prefer
MODEL_PATH = os.getenv("MODEL_PATH", "model.joblib")

# --- Helpers ---

def normalize_severity(s: Optional[str]) -> str:
    if not isinstance(s, str):
        return "UNKNOWN"
    s = s.strip().upper()
    # smooth variants
    mapping = {
        "MODERATE": "MEDIUM",
        "NONE": "LOW",
        "CRIT": "CRITICAL",
        "UNK": "UNKNOWN",
    }
    return mapping.get(s, s)

def extract_av_label(vector_str: Optional[str]) -> str:
    """
    Turn a CVSS vector string into one of:
    NETWORK, ADJACENT_NETWORK, LOCAL, PHYSICAL, UNKNOWN
    If the column already holds one of those labels, we keep it.
    """
    if not isinstance(vector_str, str):
        return "UNKNOWN"
    vs = vector_str.strip().upper()
    # Already normalized?
    if vs in {"NETWORK", "ADJACENT_NETWORK", "LOCAL", "PHYSICAL"}:
        return vs
    # Parse CVSS:3.x/AV:N/...
    for part in vs.split("/"):
        if part.startswith("AV:"):
            code = part.split(":")[1]
            return {
                "N": "NETWORK",
                "A": "ADJACENT_NETWORK",
                "L": "LOCAL",
                "P": "PHYSICAL",
            }.get(code, "UNKNOWN")
    return "UNKNOWN"

def load_and_clean(path: str) -> pd.DataFrame:
    df = pd.read_csv(path)

    # Try to be flexible with common NVD field names
    rename_map = {
        "v31severity": "severity",
        "v31score": "score",
        "v31vector": "vector",
        "published": "published_date",
    }
    existing = {k: v for k, v in rename_map.items() if k in df.columns}
    if existing:
        df = df.rename(columns=existing)

    # ensure essential columns exist
    for col in ["description", "score", "severity"]:
        if col not in df.columns:
            raise ValueError(f"Missing required column: '{col}' in {path}")

    # year column (from date if not already present)
    if "year" not in df.columns:
        if "published_date" in df.columns:
            df["published_date"] = pd.to_datetime(df["published_date"], errors="coerce", utc=True)
            df["year"] = df["published_date"].dt.year
        else:
            df["year"] = pd.NA

    # Normalize/clean
    df["severity"] = df["severity"].apply(normalize_severity)
    df["score"]    = pd.to_numeric(df["score"], errors="coerce")
    df["year"]     = pd.to_numeric(df["year"],  errors="coerce")
    if "vector" not in df.columns:
        df["vector"] = ""

    # Vector label
    df["vector_label"] = df["vector"].apply(extract_av_label)

    # Minimal row filtering
    df = df.dropna(subset=["description", "score"])
    # year can be NaN—fill with mode to keep it informative
    if df["year"].isna().any():
        if df["year"].dropna().empty:
            df["year"] = 2025
        else:
            df["year"] = df["year"].fillna(df["year"].mode().iloc[0])

    # Collapse UNKNOWN to LOW if it’s extremely rare (helps stratify)
    counts = df["severity"].value_counts()
    if "UNKNOWN" in counts and counts["UNKNOWN"] < 5:
        df.loc[df["severity"] == "UNKNOWN", "severity"] = "LOW"

    # Drop classes with < 2 rows to avoid stratify errors
    counts = df["severity"].value_counts()
    rare = counts[counts < 2].index
    if len(rare) > 0:
        df = df[~df["severity"].isin(rare)]

    # Final sanity
    df = df.dropna(subset=["severity"])
    return df

def build_pipeline():
    text_col = "description"
    num_cols  = ["score", "year"]
    cat_cols  = ["vector_label"]

    preprocess = ColumnTransformer(
        transformers=[
            ("text", TfidfVectorizer(max_features=4000, ngram_range=(1,2)), text_col),
            ("num",  Pipeline(steps=[("scaler", StandardScaler())]), num_cols),
            ("cat",  OneHotEncoder(handle_unknown="ignore"), cat_cols),
        ],
        remainder="drop"
    )

    # A solid default; class_weight helps a bit with imbalance
    model = RandomForestClassifier(
        n_estimators=400,
        random_state=42,
        class_weight="balanced",
        n_jobs=-1
    )

    pipe = Pipeline(steps=[
        ("prep", preprocess),
        ("model", model)
    ])
    return pipe

def main():
    print(f"Loading {CSV_PATH} …")
    df = load_and_clean(CSV_PATH)
    print("Label distribution:", df["severity"].value_counts().to_dict())

    X = df[["description", "score", "year", "vector_label"]]
    y = df["severity"]

    # Stratify if possible
    strat = y if y.value_counts().min() >= 2 else None

    Xtr, Xte, ytr, yte = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=strat
    )

    clf = build_pipeline()
    print("Training…")
    clf.fit(Xtr, ytr)

    print("Evaluating…")
    yp = clf.predict(Xte)
    acc = accuracy_score(yte, yp)
    print(f"Accuracy: {acc:.4f}")
    print(classification_report(yte, yp))
    print("Confusion matrix:")
    print(confusion_matrix(yte, yp, labels=sorted(y.unique())))

    joblib.dump(clf, MODEL_PATH)
    print(f"✅ Saved model to {MODEL_PATH}")

if __name__ == "__main__":
    main()
