# app.py
from flask import Flask, jsonify, render_template, request, make_response
from nvd import fetch_cves, summarize
from config import settings
import joblib, os, pandas as pd
import numpy as np
import io
import csv

app = Flask(__name__)

MODEL_PATH = os.getenv("MODEL_PATH", "model.joblib")
clf = joblib.load(MODEL_PATH) if os.path.exists(MODEL_PATH) else None


@app.route("/")
def dashboard():
    return render_template("dashboard.html")

@app.route("/api/summary")
def api_summary():
    days = min(max(1, int(request.args.get("days", 30))), settings.MAX_DAYS)
    keyword = request.args.get("q")

    # Choose resample frequency
    freq = "W-MON" if days > 60 else "D"  # weekly buckets starting Monday, else daily

    df = fetch_cves(days=days, keyword=keyword)
    charts = summarize(df, top_n=10, freq=freq)
    return jsonify({
        "days": days,
        "keyword": keyword,
        "totals": {
            "rows": int(len(df)),
            "unique_cves": int(df["id"].nunique()) if not df.empty else 0
        },
        "charts": charts
    })


@app.route("/api/score")
def api_score():
    if clf is None:
        return jsonify({"error": "Model not loaded. Train & save model.joblib first."}), 503

    days = int(request.args.get("days", 30))
    keyword = request.args.get("q")
    df = fetch_cves(days=days, keyword=keyword)
    if df.empty:
        return jsonify({"days": days, "keyword": keyword, "rows": 0,
                        "compare": {"nvd": {}, "model": {}}, "scored": []})

    # Parse CVSS vector → vector_label expected by the model
    def extract_av_label(vector_str: str) -> str:
        if not isinstance(vector_str, str):
            return "NETWORK"
        # If it already looks normalized, keep it
        vs = vector_str.strip().upper()
        if vs in {"NETWORK", "ADJACENT_NETWORK", "LOCAL", "PHYSICAL"}:
            return vs
        for part in vs.split("/"):
            if part.startswith("AV:"):
                code = part.split(":")[1]
                return {"N": "NETWORK", "A": "ADJACENT_NETWORK", "L": "LOCAL", "P": "PHYSICAL"}.get(code, "NETWORK")
        return "NETWORK"

    # Build model inputs matching train.py
    model_df = pd.DataFrame({
        "description": df["description"],
        "score": pd.to_numeric(df["score"], errors="coerce").fillna(0.0),
        "year": pd.to_datetime(df["published_date"], errors="coerce").dt.year.fillna(df["year"]).fillna(2025).astype(int),
        "vector_label": df["vector"].map(extract_av_label)
    })

    # Predict
    try:
        preds = clf.predict(model_df)
    except Exception as e:
        return jsonify({"error": f"Prediction failed: {e}"}), 500

    # Optional confidence
    confidences = []
    if hasattr(clf.named_steps.get("model", None), "predict_proba"):
        try:
            proba = clf.predict_proba(model_df)
            confidences = np.max(proba, axis=1).tolist()
        except Exception:
            confidences = [None] * len(df)
    else:
        confidences = [None] * len(df)

    # Build rows for the table (limit displayed later in JS)
    rows = []
    for i in range(len(df)):
        rows.append({
            "id": str(df.iloc[i]["id"]),
            "published_date": str(pd.to_datetime(df.iloc[i]["published_date"], errors="coerce").date())
                               if pd.notna(df.iloc[i]["published_date"]) else "",
            "vector": model_df.iloc[i]["vector_label"],
            "nvd_severity": str(df.iloc[i]["severity"]),
            "nvd_score": float(df.iloc[i]["score"]) if pd.notna(df.iloc[i]["score"]) else None,
            "predicted": str(preds[i]),
            "confidence": float(confidences[i]) if confidences[i] is not None else None,
        })

    # Build compare counts for the chart
    from collections import Counter
    nvd_counts = Counter([r["nvd_severity"] for r in rows])
    model_counts = Counter([r["predicted"] for r in rows])

    return jsonify({
        "days": days,
        "keyword": keyword,
        "rows": len(rows),
        "compare": {
            "nvd": dict(nvd_counts),
            "model": dict(model_counts)
        },
        "scored": rows[:200]  # API returns up to 200 for preview; CSV endpoint returns all
    })


@app.route("/api/score.csv")
def api_score_csv():
    # require trained model
    if clf is None:
        return make_response("Model not loaded. Train & save model.joblib first.", 503)

    # inputs
    days = int(request.args.get("days", 30))
    keyword = request.args.get("q")

    # fetch live CVEs
    df = fetch_cves(days=days, keyword=keyword)
    if df.empty:
        # return an empty CSV with headers for consistency
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(["id","published_date","vector","nvd_severity","nvd_score","predicted","confidence"])
        resp = make_response(output.getvalue())
        resp.headers["Content-Type"] = "text/csv"
        resp.headers["Content-Disposition"] = 'attachment; filename="scored_cves.csv"'
        return resp

    # build model inputs (must match train.py pipeline)
    def extract_av_label(vector_str: str) -> str:
        if not isinstance(vector_str, str): return "NETWORK"
        for part in vector_str.split("/"):
            if part.startswith("AV:"):
                code = part.split(":")[1]
                return {"N":"NETWORK","A":"ADJACENT_NETWORK","L":"LOCAL","P":"PHYSICAL"}.get(code, "NETWORK")
        # if already normalized or unknown
        vs = vector_str.strip().upper()
        return vs if vs in {"NETWORK","ADJACENT_NETWORK","LOCAL","PHYSICAL"} else "NETWORK"

    model_df = pd.DataFrame({
        "description": df["description"],
        "score": pd.to_numeric(df["score"], errors="coerce").fillna(0.0),
        "year": pd.to_datetime(df["published_date"], errors="coerce").dt.year.fillna(df["year"]).fillna(2025).astype(int),
        "vector_label": df["vector"].map(extract_av_label)
    })

    # predict
    preds = clf.predict(model_df)

    # probabilities (top1 confidence if available)
    confs = []
    if hasattr(clf.named_steps["model"], "predict_proba"):
        try:
            proba = clf.predict_proba(model_df)
            confs = np.max(proba, axis=1).tolist()
        except Exception:
            confs = [None] * len(df)
    else:
        confs = [None] * len(df)

    # assemble CSV rows
    out_df = pd.DataFrame({
        "id": df["id"].astype(str),
        "published_date": pd.to_datetime(df["published_date"], errors="coerce").dt.strftime("%Y-%m-%d"),
        "vector": model_df["vector_label"],
        "nvd_severity": df["severity"].astype(str),
        "nvd_score": pd.to_numeric(df["score"], errors="coerce"),
        "predicted": preds.astype(str),
        "confidence": confs
    })

    # to CSV response
    csv_buffer = io.StringIO()
    out_df.to_csv(csv_buffer, index=False)
    resp = make_response(csv_buffer.getvalue())
    resp.headers["Content-Type"] = "text/csv"
    # include query context in filename
    suffix = f"{days}d" + (f"-{keyword}" if keyword else "")
    resp.headers["Content-Disposition"] = f'attachment; filename="scored_cves_{suffix}.csv"'
    return resp


if __name__ == "__main__":
    app.run()
