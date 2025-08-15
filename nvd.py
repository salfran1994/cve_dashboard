# nvd.py
# Live CVE fetching + summarization for the dashboard

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Dict, List, Tuple, Optional
import os
import time
import logging
import requests
import pandas as pd


try:
    import requests_cache
    _cache_min = int(os.getenv("CACHE_MIN", "10"))
    requests_cache.install_cache("nvd_cache", expire_after=timedelta(minutes=_cache_min))
except Exception:
    pass

log = logging.getLogger("nvd")
logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"))


NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
API_KEY = os.getenv("NVD_API_KEY", "").strip()


# ---------- Helpers ----------

def _fmt_z(dt: datetime) -> str:
    """Extended ISO-8601 UTC with trailing Z and milliseconds, as NVD expects."""
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _extract_cvss(metrics_list: Optional[List[dict]]) -> Tuple[Optional[float], Optional[str], Optional[str]]:
    """
    Extract (score, severity, vectorString) from a CVSS metrics list.
    Works for cvssMetricV31/cvssMetricV30/cvssMetricV2 shapes.
    """
    if not metrics_list:
        return None, None, None
    for m in metrics_list:
        data = m.get("cvssData") or {}
        vstr = data.get("vectorString")
        score = data.get("baseScore")
        sev = data.get("baseSeverity")
        if score is not None or sev is not None or vstr:
            return score, (str(sev).upper().strip() if sev else None), vstr
    return None, None, None


def _vendor_product_from_cpe(cpe: str) -> Tuple[Optional[str], Optional[str]]:
    """
    CPE 2.3 format: cpe:2.3:<part>:<vendor>:<product>:<version>:...
    Returns (VENDOR, PRODUCT) uppercased if parsable.
    """
    if not isinstance(cpe, str):
        return None, None
    parts = cpe.split(":")
    if len(parts) >= 5 and parts[0] == "cpe" and parts[1] == "2.3":
        return parts[3].upper(), parts[4].upper()
    return None, None


def _walk_nodes(nodes, vendors_set, products_set):
    if not isinstance(nodes, list):
        return
    for n in nodes:
        if not isinstance(n, dict):
            continue
        for m in n.get("cpeMatch", []) or []:
            crit = (m.get("criteria") or m.get("cpe23Uri") or "")
            v, p = _vendor_product_from_cpe(crit)
            if v: vendors_set.add(v)
            if v and p: products_set.add((v, p))
        kids = n.get("children", []) or []
        if isinstance(kids, list) and kids:
            _walk_nodes(kids, vendors_set, products_set)



def _attack_vector_from_vector_string(vs: str) -> str:
    """
    Parse CVSS vectorString like 'CVSS:3.1/AV:N/AC:L/...' into human label.
    Returns one of: NETWORK, ADJACENT, LOCAL, PHYSICAL, UNKNOWN
    """
    if not isinstance(vs, str):
        return "UNKNOWN"
    for part in vs.split("/"):
        if part.startswith("AV:"):
            code = part.split(":")[1]
            return {"N": "NETWORK", "A": "ADJACENT", "L": "LOCAL", "P": "PHYSICAL"}.get(code, "UNKNOWN")
    return "UNKNOWN"


# ---------- Fetch ----------

def fetch_cves(
    days: int = 30,
    keyword: Optional[str] = None,
    max_pages: int | None = None,
    results_per_page: int = 2000,
    sleep_no_key: int = 6,
    max_total: int = 20000,
) -> pd.DataFrame:
    """
    Pull recent CVEs from the NVD v2 API and return a DataFrame with:
    id, published_date, score, severity, vector, description, year, vendors, products
    """
    # NVD enforces small windows; keep within 120 days
    days = min(int(days), 120)

    end = datetime.now(timezone.utc).replace(microsecond=0)
    start = end - timedelta(days=days)

    params = {
        "pubStartDate": _fmt_z(start),
        "pubEndDate": _fmt_z(end),
        "startIndex": 0,
        "resultsPerPage": results_per_page,
    }
    if keyword:
        params["keywordSearch"] = keyword

    headers = {"apiKey": API_KEY} if API_KEY else {}

    rows: List[Dict] = []
    pulled = 0
    with requests.Session() as s:
        page = 0
        while True:
            r = s.get(NVD_API, params=params, headers=headers, timeout=30)
            if r.status_code >= 400:
                # Raise a clearer error including the URL used
                raise RuntimeError(f"NVD HTTP {r.status_code} for URL: {r.url}")
            data = r.json()

            vulns = data.get("vulnerabilities", [])
            if not vulns:
                break

            for item in vulns:
                cve = item.get("cve", {})

                # ---- description (prefer English) ----
                desc_list = cve.get("descriptions", [])
                description = ""
                if desc_list:
                    en = [d.get("value") for d in desc_list if d.get("lang") == "en"]
                    description = en[0] if en else desc_list[0].get("value", "")

                # ---- CVSS v3.1 -> v3.0 -> v2 ----
                metrics = cve.get("metrics", {}) or {}
                score, severity, vector = _extract_cvss(metrics.get("cvssMetricV31"))
                if score is None and severity is None and vector is None:
                    score, severity, vector = _extract_cvss(metrics.get("cvssMetricV30"))
                if score is None and severity is None and vector is None:
                    score, severity, vector = _extract_cvss(metrics.get("cvssMetricV2"))

                # ---- vendors/products via CPEs in configurations ----
                vendors_set, products_set = set(), set()
                                # configurations can be:
                #  - a dict with {"nodes": [...]}
                #  - a list of dicts (each may have "nodes" or already be a node)
                conf = cve.get("configurations", None)
                
                nodes = []
                if isinstance(conf, dict):
                    maybe = conf.get("nodes", [])
                    if isinstance(maybe, list):
                        nodes.extend(maybe)
                elif isinstance(conf, list):
                    for entry in conf:
                        if isinstance(entry, dict):
                            if "nodes" in entry and isinstance(entry["nodes"], list):
                                nodes.extend(entry["nodes"])
                            else:
                                # some feeds put node-like dicts directly in the list
                                nodes.append(entry)
                
                # walk whatever we collected (safe if empty)
                _walk_nodes(nodes, vendors_set, products_set)
                

                # ---- published date ----
                published_date = pd.to_datetime(cve.get("published"), errors="coerce", utc=True)

                rows.append({
                    "id": cve.get("id"),
                    "published_date": published_date,
                    "score": score,
                    "severity": (severity if severity else None),
                    "vector": (vector or ""),
                    "description": description,
                    "vendors": sorted(vendors_set),                                  # list[str]
                    "products": sorted([f"{v}::{p}" for v, p in products_set]),      # list[str]
                })

         
            total = int(data.get("totalResults", 0))
            pulled += len(vulns)

            # stop conditions
            if pulled >= total:                      # got them all
                break
            if pulled >= max_total:                  # safety cap
                break
            if max_pages is not None and page + 1 >= max_pages:
                break

            # next page
            params["startIndex"] = params.get("startIndex", 0) + results_per_page
            page += 1
            if not API_KEY:
                time.sleep(sleep_no_key)

    df = pd.DataFrame(rows)
    if df.empty:
        return df

    # ---- cleaning/enrichment ----
    df["score"] = pd.to_numeric(df["score"], errors="coerce")
    df["published_date"] = pd.to_datetime(df["published_date"], errors="coerce", utc=True)
    df["year"] = df["published_date"].dt.year
    df["severity"] = (
        df["severity"]
        .fillna("UNKNOWN")
        .astype(str)
        .str.upper()
        .str.strip()
        .replace({"MODERATE": "MEDIUM", "NONE": "LOW"})
    )
    df["vector"] = df["vector"].fillna("")

    return df[["id", "published_date", "score", "severity", "vector", "description", "year", "vendors", "products"]]


# ---------- Summaries for charts ----------

def summarize(df: pd.DataFrame, top_n: int = 10, freq: str = "D") -> Dict[str, List[Dict]]:
    """
    Build summary data for charts:
      - by_day: date -> count
      - by_severity: severity -> count
      - by_vector: attack_vector (parsed from vectorString) -> count
      - top_vendors: vendor -> count
      - top_products: (vendor, product) -> count
    Returns dict of records for easy JSON serialization.
    """
    if df.empty:
        return {
            "by_day": [],
            "by_severity": [],
            "by_vector": [],
            "top_vendors": [],
            "top_products": [],
        }

    # Per-day counts for the selected window
    by_day = (
        df.set_index("published_date")
          .resample(freq)
          .size()
          .rename("count")
          .reset_index()
    )
        # Format label
    if freq.startswith("W"):  # weekly buckets: label as the week start date
        by_day["published_date"] = by_day["published_date"].dt.strftime("%G-W%V")  # ISO week like 2025-W33
        granularity = "weekly"
    else:
        by_day["published_date"] = by_day["published_date"].dt.strftime("%Y-%m-%d")
        granularity = "daily"

    # Severity distribution
    by_sev = (
        df["severity"]
        .value_counts()
        .rename_axis("severity")
        .reset_index(name="count")
    )

    # Attack vector distribution (AV from vectorString)
    av_series = df["vector"].map(_attack_vector_from_vector_string)
    by_vec = (
        av_series
        .value_counts()
        .rename_axis("attack_vector")
        .reset_index(name="count")
    )

    # Top vendors/products (defensive if columns missing/empty)
    top_vendors: List[Dict] = []
    top_products: List[Dict] = []

    if "vendors" in df.columns:
        vendors = df.explode("vendors", ignore_index=True).dropna(subset=["vendors"])
        if not vendors.empty:
            top_vendors = (
                vendors["vendors"]
                .value_counts()
                .head(top_n)
                .rename_axis("vendor")
                .reset_index(name="count")
                .to_dict(orient="records")
            )

    if "products" in df.columns:
        products = df.explode("products", ignore_index=True).dropna(subset=["products"])
        if not products.empty:
            vp = products["products"].str.split("::", n=1, expand=True)
            products["vendor"] = vp[0]
            products["product"] = vp[1]
            top_products = (
                products.groupby(["vendor", "product"])
                .size()
                .sort_values(ascending=False)
                .head(top_n)
                .rename("count")
                .reset_index()
                .to_dict(orient="records")
            )

    return {
        "by_day": by_day.to_dict(orient="records"),
        "by_severity": by_sev.to_dict(orient="records"),
        "by_vector": by_vec.to_dict(orient="records"),
        "top_vendors": top_vendors,
        "top_products": top_products,
        "granularity": granularity,
    }
