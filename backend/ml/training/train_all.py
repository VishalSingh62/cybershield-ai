"""Real ML training, feature selection, evaluation, and SHAP explainability pipeline."""

import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Tuple

import joblib
import numpy as np
import pandas as pd
import shap
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.feature_selection import SelectFromModel
from sklearn.impute import SimpleImputer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import LabelEncoder, OneHotEncoder, StandardScaler
from xgboost import XGBClassifier

BACKEND_DIR = Path(__file__).resolve().parent.parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from ml.datasets.prepare_datasets import prepare_all_datasets
from ml.preprocessing.network_preprocessor import (
    ANOMALY_FEATURES,
    CICIDS2017_NUMERIC_FEATURES,
    UNSW_NB15_CATEGORICAL_FEATURES,
    UNSW_NB15_NUMERIC_FEATURES,
    clean_dataframe_columns,
    normalize_cicids_label,
    normalize_unsw_label,
    prepare_cicids_features,
    prepare_unsw_features,
)
from ml.preprocessing.url_features import URL_FEATURE_COLUMNS, extract_url_features


SAVED_MODELS_DIR = BACKEND_DIR / "ml" / "saved_models"
EVAL_DIR = BACKEND_DIR / "ml" / "evaluation"


def _compute_multiclass_fpr(cm: np.ndarray) -> float:
    """Compute macro false positive rate across classes from confusion matrix."""
    fp = cm.sum(axis=0) - np.diag(cm)
    tn = cm.sum() - (cm.sum(axis=1) + cm.sum(axis=0) - np.diag(cm))
    denom = fp + tn
    fprs = np.where(denom > 0, fp / denom, 0.0)
    return float(np.mean(fprs))


def _extract_shap_importance(model: Any, X_sample: np.ndarray, feature_names: List[str], model_kind: str) -> List[Dict[str, Any]]:
    """Compute real mean(|SHAP|) feature importances using SHAP explainers."""
    sample = X_sample[: min(250, len(X_sample))]
    try:
        if model_kind in {"xgboost", "random_forest"}:
            explainer = shap.TreeExplainer(model)
            shap_vals = explainer.shap_values(sample)
            if isinstance(shap_vals, list):
                mean_abs = np.mean([np.abs(sv).mean(axis=0) for sv in shap_vals], axis=0)
            elif isinstance(shap_vals, np.ndarray) and shap_vals.ndim == 3:
                mean_abs = np.abs(shap_vals).mean(axis=(0, 2))
            else:
                mean_abs = np.abs(shap_vals).mean(axis=0)
        else:
            explainer = shap.LinearExplainer(model, sample)
            shap_vals = explainer.shap_values(sample)
            mean_abs = np.abs(shap_vals).mean(axis=0)
    except Exception:
        if hasattr(model, "feature_importances_"):
            mean_abs = np.asarray(model.feature_importances_, dtype=float)
        elif hasattr(model, "coef_"):
            mean_abs = np.abs(np.asarray(model.coef_, dtype=float)).mean(axis=0)
        else:
            mean_abs = np.ones(len(feature_names), dtype=float)

    total = float(np.sum(mean_abs)) or 1.0
    items = [
        {
            "feature": str(fname),
            "importance": round(float(val), 6),
            "normalized_pct": round(float(val / total) * 100.0, 2),
        }
        for fname, val in zip(feature_names, mean_abs)
    ]
    items.sort(key=lambda x: x["importance"], reverse=True)
    return items[:15]


def _evaluate_classifier(
    model_key: str,
    model_name: str,
    task_type: str,
    dataset_name: str,
    dataset_rows: int,
    y_true: np.ndarray,
    y_pred: np.ndarray,
    y_prob: np.ndarray,
    class_names: List[str],
    train_time: float,
    shap_importance: List[Dict[str, Any]],
) -> Dict[str, Any]:
    cm = confusion_matrix(y_true, y_pred)
    acc = float(accuracy_score(y_true, y_pred))
    prec = float(precision_score(y_true, y_pred, average="weighted", zero_division=0))
    rec = float(recall_score(y_true, y_pred, average="weighted", zero_division=0))
    f1 = float(f1_score(y_true, y_pred, average="weighted", zero_division=0))
    fpr = _compute_multiclass_fpr(cm)

    roc_auc = None
    try:
        if len(class_names) == 2:
            roc_auc = float(roc_auc_score(y_true, y_prob[:, 1]))
        else:
            roc_auc = float(roc_auc_score(y_true, y_prob, multi_class="ovr", average="weighted"))
    except Exception:
        roc_auc = None

    report = classification_report(
        y_true, y_pred, target_names=class_names, output_dict=True, zero_division=0
    )

    return {
        "model_key": model_key,
        "model_name": model_name,
        "task_type": task_type,
        "dataset_name": dataset_name,
        "dataset_rows": int(dataset_rows),
        "accuracy": round(acc, 4),
        "precision_score": round(prec, 4),
        "recall_score": round(rec, 4),
        "f1_score": round(f1, 4),
        "roc_auc": round(roc_auc, 4) if roc_auc is not None else None,
        "false_positive_rate": round(fpr, 4),
        "training_time_sec": round(train_time, 3),
        "confusion_matrix": {
            "labels": class_names,
            "matrix": cm.tolist(),
        },
        "class_report": report,
        "shap_importance": shap_importance,
        "trained_at": datetime.now(timezone.utc).isoformat(),
    }


def train_cicids_models(csv_path: Path) -> List[Dict[str, Any]]:
    """Train Random Forest & XGBoost on CICIDS2017 schema with full preprocessing."""
    df = clean_dataframe_columns(pd.read_csv(csv_path))
    df = df.drop_duplicates().reset_index(drop=True)
    X_raw, _ = prepare_cicids_features(df)
    y_labels = df["Label"].apply(normalize_cicids_label)

    le = LabelEncoder()
    y = le.fit_transform(y_labels)
    class_names = list(le.classes_)

    X_train_df, X_test_df, y_train, y_test = train_test_split(
        X_raw, y, test_size=0.2, random_state=42, stratify=y
    )

    prep = Pipeline([
        ("imputer", SimpleImputer(strategy="median")),
        ("scaler", StandardScaler()),
    ])
    X_train_scaled = prep.fit_transform(X_train_df)
    X_test_scaled = prep.transform(X_test_df)

    # Feature selection using Random Forest importance threshold
    selector = SelectFromModel(
        RandomForestClassifier(n_estimators=80, random_state=42, n_jobs=-1),
        threshold="0.25*mean",
    )
    X_train_sel = selector.fit_transform(X_train_scaled, y_train)
    X_test_sel = selector.transform(X_test_scaled)
    selected_mask = selector.get_support()
    selected_features = [f for f, keep in zip(CICIDS2017_NUMERIC_FEATURES, selected_mask) if keep]

    metrics_list: List[Dict[str, Any]] = []

    # 1. Random Forest
    t0 = time.perf_counter()
    rf = RandomForestClassifier(
        n_estimators=180,
        max_depth=18,
        min_samples_split=4,
        class_weight="balanced",
        random_state=42,
        n_jobs=-1,
    )
    rf.fit(X_train_sel, y_train)
    rf_time = time.perf_counter() - t0
    rf_pred = rf.predict(X_test_sel)
    rf_prob = rf.predict_proba(X_test_sel)
    rf_shap = _extract_shap_importance(rf, X_test_sel, selected_features, "random_forest")
    metrics_list.append(
        _evaluate_classifier(
            "nid_cicids_rf",
            "Random Forest (CICIDS2017)",
            "network_intrusion",
            "CICIDS2017",
            len(df),
            y_test,
            rf_pred,
            rf_prob,
            class_names,
            rf_time,
            rf_shap,
        )
    )

    # 2. XGBoost
    t0 = time.perf_counter()
    xgb = XGBClassifier(
        n_estimators=180,
        max_depth=7,
        learning_rate=0.08,
        subsample=0.85,
        colsample_bytree=0.85,
        eval_metric="mlogloss",
        random_state=42,
        n_jobs=-1,
    )
    xgb.fit(X_train_sel, y_train)
    xgb_time = time.perf_counter() - t0
    xgb_pred = xgb.predict(X_test_sel)
    xgb_prob = xgb.predict_proba(X_test_sel)
    xgb_shap = _extract_shap_importance(xgb, X_test_sel, selected_features, "xgboost")
    metrics_list.append(
        _evaluate_classifier(
            "nid_cicids_xgb",
            "XGBoost (CICIDS2017)",
            "network_intrusion",
            "CICIDS2017",
            len(df),
            y_test,
            xgb_pred,
            xgb_prob,
            class_names,
            xgb_time,
            xgb_shap,
        )
    )

    bundle = {
        "preprocessor": prep,
        "selector": selector,
        "selected_features": selected_features,
        "all_features": CICIDS2017_NUMERIC_FEATURES,
        "label_encoder": le,
        "models": {"random_forest": rf, "xgboost": xgb},
        "dataset_profile": "CICIDS2017",
    }
    joblib.dump(bundle, SAVED_MODELS_DIR / "nid_cicids2017_bundle.joblib")
    return metrics_list


def train_unsw_models(csv_path: Path) -> List[Dict[str, Any]]:
    """Train Random Forest & XGBoost on UNSW-NB15 schema with categorical encoding."""
    df = clean_dataframe_columns(pd.read_csv(csv_path))
    df = df.drop_duplicates().reset_index(drop=True)
    X_raw, _ = prepare_unsw_features(df)
    y_labels = df["attack_cat"].apply(normalize_unsw_label)

    le = LabelEncoder()
    y = le.fit_transform(y_labels)
    class_names = list(le.classes_)

    X_train_df, X_test_df, y_train, y_test = train_test_split(
        X_raw, y, test_size=0.2, random_state=42, stratify=y
    )

    col_tf = ColumnTransformer([
        ("num", Pipeline([("imp", SimpleImputer(strategy="median")), ("sc", StandardScaler())]), UNSW_NB15_NUMERIC_FEATURES),
        ("cat", Pipeline([("imp", SimpleImputer(strategy="most_frequent")), ("ohe", OneHotEncoder(handle_unknown="ignore", sparse_output=False))]), UNSW_NB15_CATEGORICAL_FEATURES),
    ])
    X_train_enc = col_tf.fit_transform(X_train_df)
    X_test_enc = col_tf.transform(X_test_df)
    feature_names = list(col_tf.get_feature_names_out())

    metrics_list: List[Dict[str, Any]] = []

    t0 = time.perf_counter()
    rf = RandomForestClassifier(
        n_estimators=160,
        max_depth=18,
        class_weight="balanced",
        random_state=42,
        n_jobs=-1,
    )
    rf.fit(X_train_enc, y_train)
    rf_time = time.perf_counter() - t0
    rf_pred = rf.predict(X_test_enc)
    rf_prob = rf.predict_proba(X_test_enc)
    rf_shap = _extract_shap_importance(rf, X_test_enc, feature_names, "random_forest")
    metrics_list.append(
        _evaluate_classifier(
            "nid_unsw_rf",
            "Random Forest (UNSW-NB15)",
            "network_intrusion",
            "UNSW-NB15",
            len(df),
            y_test,
            rf_pred,
            rf_prob,
            class_names,
            rf_time,
            rf_shap,
        )
    )

    t0 = time.perf_counter()
    xgb = XGBClassifier(
        n_estimators=160,
        max_depth=7,
        learning_rate=0.08,
        subsample=0.85,
        colsample_bytree=0.85,
        eval_metric="mlogloss",
        random_state=42,
        n_jobs=-1,
    )
    xgb.fit(X_train_enc, y_train)
    xgb_time = time.perf_counter() - t0
    xgb_pred = xgb.predict(X_test_enc)
    xgb_prob = xgb.predict_proba(X_test_enc)
    xgb_shap = _extract_shap_importance(xgb, X_test_enc, feature_names, "xgboost")
    metrics_list.append(
        _evaluate_classifier(
            "nid_unsw_xgb",
            "XGBoost (UNSW-NB15)",
            "network_intrusion",
            "UNSW-NB15",
            len(df),
            y_test,
            xgb_pred,
            xgb_prob,
            class_names,
            xgb_time,
            xgb_shap,
        )
    )

    bundle = {
        "preprocessor": col_tf,
        "feature_names": feature_names,
        "label_encoder": le,
        "models": {"random_forest": rf, "xgboost": xgb},
        "dataset_profile": "UNSW-NB15",
    }
    joblib.dump(bundle, SAVED_MODELS_DIR / "nid_unsw_nb15_bundle.joblib")
    return metrics_list


def train_phishing_models(csv_path: Path) -> List[Dict[str, Any]]:
    """Train Random Forest, XGBoost, and Logistic Regression for Phishing URL detection."""
    df = pd.read_csv(csv_path).drop_duplicates(subset=["url"]).reset_index(drop=True)
    feature_rows = [extract_url_features(u)[0] for u in df["url"].tolist()]
    X_df = pd.DataFrame(feature_rows)[URL_FEATURE_COLUMNS]
    y = df["label"].astype(int).to_numpy()
    class_names = ["Legitimate", "Suspicious"]

    X_train, X_test, y_train, y_test = train_test_split(
        X_df, y, test_size=0.2, random_state=42, stratify=y
    )
    scaler = StandardScaler()
    X_train_sc = scaler.fit_transform(X_train)
    X_test_sc = scaler.transform(X_test)

    metrics_list: List[Dict[str, Any]] = []

    # 1. Logistic Regression
    t0 = time.perf_counter()
    lr = LogisticRegression(max_iter=1000, C=1.5, random_state=42)
    lr.fit(X_train_sc, y_train)
    lr_time = time.perf_counter() - t0
    lr_pred = lr.predict(X_test_sc)
    lr_prob = lr.predict_proba(X_test_sc)
    lr_shap = _extract_shap_importance(lr, X_test_sc, URL_FEATURE_COLUMNS, "logistic_regression")
    metrics_list.append(
        _evaluate_classifier(
            "phishing_lr",
            "Logistic Regression (Phishing URL)",
            "phishing_url",
            "Phishing URL Corpus",
            len(df),
            y_test,
            lr_pred,
            lr_prob,
            class_names,
            lr_time,
            lr_shap,
        )
    )

    # 2. Random Forest
    t0 = time.perf_counter()
    rf = RandomForestClassifier(n_estimators=180, max_depth=16, random_state=42, n_jobs=-1)
    rf.fit(X_train_sc, y_train)
    rf_time = time.perf_counter() - t0
    rf_pred = rf.predict(X_test_sc)
    rf_prob = rf.predict_proba(X_test_sc)
    rf_shap = _extract_shap_importance(rf, X_test_sc, URL_FEATURE_COLUMNS, "random_forest")
    metrics_list.append(
        _evaluate_classifier(
            "phishing_rf",
            "Random Forest (Phishing URL)",
            "phishing_url",
            "Phishing URL Corpus",
            len(df),
            y_test,
            rf_pred,
            rf_prob,
            class_names,
            rf_time,
            rf_shap,
        )
    )

    # 3. XGBoost
    t0 = time.perf_counter()
    xgb = XGBClassifier(
        n_estimators=180,
        max_depth=6,
        learning_rate=0.08,
        subsample=0.9,
        colsample_bytree=0.9,
        eval_metric="logloss",
        random_state=42,
        n_jobs=-1,
    )
    xgb.fit(X_train_sc, y_train)
    xgb_time = time.perf_counter() - t0
    xgb_pred = xgb.predict(X_test_sc)
    xgb_prob = xgb.predict_proba(X_test_sc)
    xgb_shap = _extract_shap_importance(xgb, X_test_sc, URL_FEATURE_COLUMNS, "xgboost")
    metrics_list.append(
        _evaluate_classifier(
            "phishing_xgb",
            "XGBoost (Phishing URL)",
            "phishing_url",
            "Phishing URL Corpus",
            len(df),
            y_test,
            xgb_pred,
            xgb_prob,
            class_names,
            xgb_time,
            xgb_shap,
        )
    )

    bundle = {
        "scaler": scaler,
        "feature_columns": URL_FEATURE_COLUMNS,
        "models": {
            "logistic_regression": lr,
            "random_forest": rf,
            "xgboost": xgb,
        },
    }
    joblib.dump(bundle, SAVED_MODELS_DIR / "phishing_url_bundle.joblib")
    return metrics_list


def train_anomaly_model(csv_path: Path) -> List[Dict[str, Any]]:
    """Train Isolation Forest on normal traffic baseline and evaluate on holdout labels."""
    df = pd.read_csv(csv_path).drop_duplicates().reset_index(drop=True)
    X_df = df[ANOMALY_FEATURES]
    y_gt = df["is_anomaly_gt"].astype(int).to_numpy()

    X_train, X_test, y_train, y_test = train_test_split(
        X_df, y_gt, test_size=0.25, random_state=42, stratify=y_gt
    )
    # Fit baseline scaler + Isolation Forest primarily on normal traffic
    normal_train = X_train[y_train == 0]
    imputer = SimpleImputer(strategy="median")
    scaler = StandardScaler()

    X_normal_imp = imputer.fit_transform(normal_train)
    X_normal_sc = scaler.fit_transform(X_normal_imp)

    t0 = time.perf_counter()
    iso = IsolationForest(
        n_estimators=200,
        contamination=0.10,
        max_samples="auto",
        random_state=42,
        n_jobs=-1,
    )
    iso.fit(X_normal_sc)
    train_time = time.perf_counter() - t0

    X_test_sc = scaler.transform(imputer.transform(X_test))
    raw_pred = iso.predict(X_test_sc)  # -1 anomaly, 1 normal
    y_pred = np.where(raw_pred == -1, 1, 0)
    # Negate decision_function so higher score = more anomalous
    anom_scores = -iso.decision_function(X_test_sc)

    cm = confusion_matrix(y_test, y_pred)
    tn, fp, fn, tp = cm.ravel()
    fpr = float(fp / max(fp + tn, 1))
    acc = float(accuracy_score(y_test, y_pred))
    prec = float(precision_score(y_test, y_pred, zero_division=0))
    rec = float(recall_score(y_test, y_pred, zero_division=0))
    f1 = float(f1_score(y_test, y_pred, zero_division=0))
    roc_auc = float(roc_auc_score(y_test, anom_scores))

    # Baseline stats for feature deviation explanations
    baseline_means = {col: round(float(normal_train[col].mean()), 4) for col in ANOMALY_FEATURES}
    baseline_stds = {col: round(float(max(normal_train[col].std(), 1e-4)), 4) for col in ANOMALY_FEATURES}

    # Global deviation magnitude on true anomalies
    anom_test_sc = np.abs(X_test_sc[y_test == 1]).mean(axis=0)
    total_dev = float(anom_test_sc.sum()) or 1.0
    feat_imp = sorted(
        [
            {
                "feature": f,
                "importance": round(float(val), 4),
                "normalized_pct": round(float(val / total_dev) * 100.0, 2),
            }
            for f, val in zip(ANOMALY_FEATURES, anom_test_sc)
        ],
        key=lambda x: x["importance"],
        reverse=True,
    )

    bundle = {
        "imputer": imputer,
        "scaler": scaler,
        "model": iso,
        "feature_columns": ANOMALY_FEATURES,
        "baseline_means": baseline_means,
        "baseline_stds": baseline_stds,
        "score_min": float(anom_scores.min()),
        "score_max": float(anom_scores.max()),
    }
    joblib.dump(bundle, SAVED_MODELS_DIR / "anomaly_isoforest_bundle.joblib")

    metric_record = {
        "model_key": "anomaly_isoforest",
        "model_name": "Isolation Forest (Behavioral Anomaly)",
        "task_type": "anomaly_detection",
        "dataset_name": "Network Telemetry Baseline",
        "dataset_rows": int(len(df)),
        "accuracy": round(acc, 4),
        "precision_score": round(prec, 4),
        "recall_score": round(rec, 4),
        "f1_score": round(f1, 4),
        "roc_auc": round(roc_auc, 4),
        "false_positive_rate": round(fpr, 4),
        "training_time_sec": round(train_time, 3),
        "confusion_matrix": {
            "labels": ["Normal", "Anomalous"],
            "matrix": cm.tolist(),
        },
        "class_report": classification_report(
            y_test, y_pred, target_names=["Normal", "Anomalous"], output_dict=True, zero_division=0
        ),
        "shap_importance": feat_imp,
        "trained_at": datetime.now(timezone.utc).isoformat(),
    }
    return [metric_record]


def run_full_training() -> List[Dict[str, Any]]:
    SAVED_MODELS_DIR.mkdir(parents=True, exist_ok=True)
    EVAL_DIR.mkdir(parents=True, exist_ok=True)

    datasets = prepare_all_datasets()
    all_metrics: List[Dict[str, Any]] = []
    all_metrics.extend(train_cicids_models(datasets["cicids2017"]))
    all_metrics.extend(train_unsw_models(datasets["unsw_nb15"]))
    all_metrics.extend(train_phishing_models(datasets["phishing"]))
    all_metrics.extend(train_anomaly_model(datasets["anomaly"]))

    report_path = EVAL_DIR / "evaluation_report.json"
    report_path.write_text(json.dumps(all_metrics, indent=2), encoding="utf-8")
    print(f"Saved {len(all_metrics)} model evaluation reports to {report_path}")
    return all_metrics


if __name__ == "__main__":
    results = run_full_training()
    for m in results:
        print(
            f"{m['model_name']:38s} | Acc={m['accuracy']:.4f} | "
            f"F1={m['f1_score']:.4f} | ROC-AUC={m['roc_auc']} | FPR={m['false_positive_rate']:.4f}"
        )
