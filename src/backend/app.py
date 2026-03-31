from __future__ import annotations

import csv
from pathlib import Path
from typing import Dict, List

import pandas as pd
from sklearn.ensemble import IsolationForest

try:
    import joblib
except ImportError:
    joblib = None
    import pickle

WINDOW_SECONDS = 10
MODEL_OUTPUT = "isolation_forest_wifi.pkl"
BASE_COLUMNS = ["No.", "Time", "Source", "Destination", "Protocol", "Length", "Info"]
PROJECT_ROOT = Path(__file__).resolve().parents[2]
DATA_INPUT_DIR = PROJECT_ROOT / "data" / "input"
MODEL_DIR = PROJECT_ROOT / "models"


def read_packet_csv(path: Path) -> pd.DataFrame:
    def looks_valid(df: pd.DataFrame) -> bool:
        time_columns = ["Time", "frame.time_relative"]
        for col in time_columns:
            if col in df.columns:
                sample = pd.to_numeric(df[col].head(20), errors="coerce")
                return sample.notna().any()
        return False

    try:
        parsed = pd.read_csv(path)
        if looks_valid(parsed):
            return parsed
    except Exception:
        pass

    csv.field_size_limit(int(10000000.0))
    return pd.read_csv(path, engine="python", escapechar="\\", on_bad_lines="skip")


def load_csv_files() -> Dict[str, pd.DataFrame]:
    historical_path = DATA_INPUT_DIR / "packet.csv"
    live_path = DATA_INPUT_DIR / "live_capture.csv"

    if not (historical_path.exists() and live_path.exists()):
        missing_files = [
            str(path.name)
            for path in (historical_path, live_path)
            if not path.exists()
        ]
        raise FileNotFoundError(f"Missing required files: {', '.join(missing_files)}")

    return {
        "packet": read_packet_csv(historical_path),
        "live_capture": read_packet_csv(live_path),
    }


def normalize_schema(df: pd.DataFrame) -> pd.DataFrame:
    aliases = {
        "frame.time_relative": "Time",
        "wlan.sa": "Source",
        "wlan.da": "Destination",
        "_ws.col.protocol": "Protocol",
        "frame.len": "Length",
        "_ws.col.info": "Info",
    }
    normalized = df.rename(columns=aliases).copy()
    for column in BASE_COLUMNS:
        if column not in normalized.columns:
            normalized[column] = pd.NA
    return normalized[BASE_COLUMNS]


def clean_data(df: pd.DataFrame) -> pd.DataFrame:
    cleaned = normalize_schema(df)
    cleaned["Time"] = pd.to_numeric(cleaned["Time"], errors="coerce")
    cleaned["Length"] = pd.to_numeric(cleaned["Length"], errors="coerce")
    cleaned = cleaned.dropna(subset=["Time"]).copy()
    cleaned["Source"] = cleaned["Source"].fillna("Unknown").astype(str)
    cleaned["Destination"] = cleaned["Destination"].fillna("Unknown").astype(str)
    cleaned["Info"] = cleaned["Info"].fillna("").astype(str)
    cleaned["Length"] = cleaned["Length"].fillna(0.0)
    return cleaned


def extract_frame_type(info_text: str) -> str:
    text = info_text.lower()
    if "beacon frame" in text:
        return "beacon_frame"
    if "request-to-send" in text:
        return "request_to_send"
    if "acknowledgement" in text:
        return "acknowledgement"
    if "block ack" in text:
        return "block_ack"
    if "deauthentication" in text:
        return "deauthentication"
    if "clear-to-send" in text:
        return "clear_to_send"
    if "data" in text:
        return "data"
    return "other"


def build_window_features(df: pd.DataFrame, window_seconds: int = WINDOW_SECONDS) -> pd.DataFrame:
    enriched = df.copy()
    enriched["frame_type"] = enriched["Info"].apply(extract_frame_type)
    enriched["window_start"] = (enriched["Time"] // window_seconds).astype(int) * window_seconds

    base_features = enriched.groupby("window_start", as_index=False).agg(
        unique_source_mac_count=("Source", "nunique"),
        unique_destination_mac_count=("Destination", "nunique"),
        average_frame_length=("Length", "mean"),
    )

    frame_counts = (
        enriched.pivot_table(
            index="window_start",
            columns="frame_type",
            values="Time",
            aggfunc="count",
            fill_value=0,
        )
        .reset_index()
        .rename_axis(None, axis=1)
    )

    features = base_features.merge(frame_counts, on="window_start", how="left")
    features = features.fillna(0)
    return features.sort_values("window_start").reset_index(drop=True)


def align_feature_columns(feature_frames: List[pd.DataFrame]) -> List[pd.DataFrame]:
    all_columns = set()
    for frame in feature_frames:
        all_columns.update(frame.columns)

    all_columns.discard("window_start")
    ordered_columns = ["window_start"] + sorted(all_columns)

    aligned_frames = []
    for frame in feature_frames:
        aligned = frame.copy()
        for column in ordered_columns:
            if column not in aligned.columns:
                aligned[column] = 0
        aligned = aligned[ordered_columns]
        aligned_frames.append(aligned)

    return aligned_frames


def train_isolation_forest(features_df: pd.DataFrame) -> IsolationForest:
    model_features = features_df.drop(columns=["window_start"], errors="ignore")
    if model_features.empty:
        raise ValueError("No model features were generated from the provided CSV files.")

    model = IsolationForest(
        n_estimators=300,
        contamination=0.05,
        random_state=42,
    )
    model.fit(model_features)
    return model


def save_model(model: IsolationForest, output_path: Path) -> None:
    if joblib is not None:
        joblib.dump(model, output_path)
    else:
        with output_path.open("wb") as model_file:
            pickle.dump(model, model_file)


def main() -> None:
    datasets = load_csv_files()

    cleaned_packet = clean_data(datasets["packet"])
    cleaned_live = clean_data(datasets["live_capture"])

    packet_features = build_window_features(cleaned_packet)
    live_features = build_window_features(cleaned_live)
    packet_features, live_features = align_feature_columns([packet_features, live_features])

    combined_features = pd.concat([packet_features, live_features], axis=0, ignore_index=True)
    model = train_isolation_forest(combined_features)

    model_path = MODEL_DIR / MODEL_OUTPUT
    model_path.parent.mkdir(parents=True, exist_ok=True)
    save_model(model, model_path)

    print(f"Model trained on {len(combined_features)} windows and saved to: {model_path}")


if __name__ == "__main__":
    main()
