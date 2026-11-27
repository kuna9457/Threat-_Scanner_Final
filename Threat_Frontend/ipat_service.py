import os
import json
import shutil
import io
from datetime import datetime
import pandas as pd
import openpyxl

FRONTEND_DIR = os.path.dirname(os.path.abspath(__file__))
PARENT_DIR = os.path.dirname(FRONTEND_DIR)

# Prefer IPAT_Data in parent directory if present, otherwise inside Threat_Frontend
if os.path.isdir(os.path.join(PARENT_DIR, "IPAT_Data")):
    IPAT_DATA_DIR = os.path.join(PARENT_DIR, "IPAT_Data")
else:
    IPAT_DATA_DIR = os.path.join(FRONTEND_DIR, "IPAT_Data")

INDEX_FILE = os.path.join(IPAT_DATA_DIR, "datasets_index.json")

def ensure_storage_dir():
    os.makedirs(IPAT_DATA_DIR, exist_ok=True)
    # Ensure baseline file exists if not already
    baseline = os.path.join(IPAT_DATA_DIR, "IPAT_Exception_Baseline.xlsx")
    if not os.path.exists(baseline):
        candidates = [
            os.path.join(PARENT_DIR, "IPAT Exception.xlsx"),
            os.path.join(FRONTEND_DIR, "IPAT Exception.xlsx"),
            os.path.join(FRONTEND_DIR, "IPAT_Data", "IPAT_Exception_Baseline.xlsx")
        ]
        for c in candidates:
            if os.path.exists(c) and os.path.abspath(c) != os.path.abspath(baseline):
                try:
                    shutil.copyfile(c, baseline)
                    break
                except Exception:
                    pass
    return IPAT_DATA_DIR

def clean_can_id(val):
    if pd.isna(val) or val is None or str(val).strip() == "":
        return ""
    try:
        f = float(val)
        if f.is_integer():
            return str(int(f))
        return str(val).strip()
    except Exception:
        return str(val).strip()

def get_datasets_index():
    ensure_storage_dir()
    if os.path.exists(INDEX_FILE):
        try:
            with open(INDEX_FILE, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            pass
    return {}

def save_datasets_index(index_dict):
    ensure_storage_dir()
    try:
        with open(INDEX_FILE, "w", encoding="utf-8") as f:
            json.dump(index_dict, f, indent=2)
    except Exception as e:
        print(f"[WARN] Failed to write index file: {e}")

def list_available_datasets():
    ensure_storage_dir()
    index_data = get_datasets_index()
    
    files = [f for f in os.listdir(IPAT_DATA_DIR) if f.lower().endswith((".xlsx", ".xls")) and not f.startswith("~$")]
    
    datasets = []
    for f in files:
        full_path = os.path.join(IPAT_DATA_DIR, f)
        mtime = os.path.getmtime(full_path)
        mtime_dt = datetime.fromtimestamp(mtime)
        
        info = index_data.get(f, {})
        upload_time_str = info.get("upload_time", mtime_dt.strftime("%d %b %Y, %I:%M %p"))
        row_count = info.get("row_count")
        can_count = info.get("can_count")
        original_name = info.get("original_name", f)
        
        # Friendly label
        if "baseline" in f.lower():
            label = f"📁 Baseline Initial Dataset ({upload_time_str})"
        else:
            label = f"📅 Monthly Upload: {upload_time_str} ({original_name})"
        
        if row_count is not None:
            label += f" — {row_count} records"

        datasets.append({
            "id": f,
            "filename": f,
            "path": full_path,
            "label": label,
            "mtime": mtime,
            "upload_time": upload_time_str,
            "row_count": row_count,
            "can_count": can_count,
            "original_name": original_name
        })

    # Sort newest first, with baseline at end or chronologically
    datasets.sort(key=lambda x: x["mtime"], reverse=True)
    return datasets

def load_ipat_dataframe(filepath_or_name=None):
    ensure_storage_dir()
    
    target_path = None
    if filepath_or_name:
        if os.path.isabs(filepath_or_name) and os.path.exists(filepath_or_name):
            target_path = filepath_or_name
        else:
            cand = os.path.join(IPAT_DATA_DIR, filepath_or_name)
            if os.path.exists(cand):
                target_path = cand
                
    if not target_path:
        datasets = list_available_datasets()
        if datasets:
            target_path = datasets[0]["path"]
        else:
            return pd.DataFrame(), None

    try:
        df = pd.read_excel(target_path)
    except Exception as e:
        print(f"[ERROR] Failed to read excel: {e}")
        return pd.DataFrame(), None

    # Clean columns
    df.columns = [str(c).strip() for c in df.columns]

    # Clean CAN ID
    if "CAN ID" in df.columns:
        df["CAN ID"] = df["CAN ID"].apply(clean_can_id)
    
    # Fill NAs in text columns with "—" or "None" for cleaner display
    for col in df.columns:
        if df[col].dtype == object:
            df[col] = df[col].fillna("—")

    metadata = {
        "filename": os.path.basename(target_path),
        "path": target_path,
        "total_rows": len(df),
        "total_cans": df["CAN ID"].nunique() if "CAN ID" in df.columns else 0
    }
    return df, metadata

def save_new_monthly_sheet(file_bytes, original_filename):
    ensure_storage_dir()
    
    # Validate it can be parsed as Excel
    try:
        df = pd.read_excel(io.BytesIO(file_bytes))
    except Exception as e:
        raise ValueError(f"Uploaded file is not a valid Excel spreadsheet: {e}")
    
    df.columns = [str(c).strip() for c in df.columns]
    
    # Verify core columns exist
    required_cols = ["CAN ID", "APPLICATION NAME", "SERVER IP"]
    missing = [c for c in required_cols if c not in df.columns]
    if missing:
        # Check if case-insensitive match
        col_map = {c.lower(): c for c in df.columns}
        for m in missing:
            if m.lower() not in col_map:
                raise ValueError(f"Missing required IPAT column: '{m}'. Please check the Excel format.")
    
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    clean_orig = os.path.splitext(original_filename)[0].replace(" ", "_")
    new_filename = f"IPAT_Exception_{timestamp}_{clean_orig}.xlsx"
    target_path = os.path.join(IPAT_DATA_DIR, new_filename)
    
    with open(target_path, "wb") as f:
        f.write(file_bytes)
    
    # Clean CAN ID for stats
    if "CAN ID" in df.columns:
        df["CAN ID"] = df["CAN ID"].apply(clean_can_id)
    
    can_count = int(df["CAN ID"].nunique()) if "CAN ID" in df.columns else 0
    row_count = int(len(df))
    upload_time_str = datetime.now().strftime("%d %b %Y, %I:%M %p")
    
    # Update index
    index_data = get_datasets_index()
    index_data[new_filename] = {
        "original_name": original_filename,
        "upload_time": upload_time_str,
        "row_count": row_count,
        "can_count": can_count,
        "saved_filename": new_filename
    }
    save_datasets_index(index_data)
    
    return {
        "filename": new_filename,
        "path": target_path,
        "row_count": row_count,
        "can_count": can_count,
        "upload_time": upload_time_str
    }

def clean_val_list(series):
    vals = []
    for x in series:
        if pd.isna(x) or x is None:
            continue
        s = str(x).strip()
        if s.lower() in ["nan", "none", "<na>", "—", ""]:
            continue
        if s not in vals:
            vals.append(s)
    return sorted(vals) or ["—"]

def get_can_mapped_data(df, can_id_str):
    if "CAN ID" not in df.columns:
        return None
    
    sub_df = df[df["CAN ID"] == str(can_id_str).strip()]
    if sub_df.empty:
        return None
    
    first_row = sub_df.iloc[0]
    app_name = first_row.get("APPLICATION NAME", "—")
    user_id = first_row.get("User ID", "—")
    if pd.isna(user_id) or str(user_id).lower() in ["nan", "none"]:
        user_id = "—"
    
    envs = clean_val_list(sub_df.get("ENVIRONMENT", []))
    zones = clean_val_list(sub_df.get("HOST ZONE", []))
    cloud_vals = clean_val_list(sub_df.get("CLOUD", []))
    os_types = clean_val_list(sub_df.get("OS_TYPE", []))
    
    server_ips = clean_val_list(sub_df.get("SERVER IP", []))
    host_names = clean_val_list(sub_df.get("HOST NAME", []))
    
    # Controls summary
    av_types = clean_val_list(sub_df.get("AV.Antivirus Type", []))
    av_updates = clean_val_list(sub_df.get("AV.Security Update Status (N-5)", []))
    av_last_comm = clean_val_list(sub_df.get("AV.Last Communication", []))
    av_date = clean_val_list(sub_df.get("AV.Date of data", []))
    
    arcos_avail = clean_val_list(sub_df.get("Available in ARCOS", []))
    arcos_pass = clean_val_list(sub_df.get("Password changed", []))
    
    edr_enabled = clean_val_list(sub_df.get("Is EDR Enabled", []))
    prevention_policy = clean_val_list(sub_df.get("Assigned Prevention Policy", []))
    
    backup_time = clean_val_list(sub_df.get("BACKUP.End Time", []))

    return {
        "can_id": can_id_str,
        "app_name": app_name,
        "user_id": user_id,
        "total_servers": len(sub_df),
        "server_ips": server_ips,
        "host_names": host_names,
        "environments": envs,
        "zones": zones,
        "cloud_vals": cloud_vals,
        "os_types": os_types,
        "controls": {
            "av_types": av_types,
            "av_updates": av_updates,
            "av_last_comm": av_last_comm,
            "av_date": av_date,
            "arcos_avail": arcos_avail,
            "arcos_pass": arcos_pass,
            "edr_enabled": edr_enabled,
            "prevention_policy": prevention_policy,
            "backup_time": backup_time,
        },
        "records": sub_df
    }

def export_to_excel(df):
    output = io.BytesIO()
    with pd.ExcelWriter(output, engine="openpyxl") as writer:
        df.to_excel(writer, index=False, sheet_name="IPAT_Exceptions")
    return output.getvalue()

def export_to_csv(df):
    return df.to_csv(index=False).encode("utf-8")
