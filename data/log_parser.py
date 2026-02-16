import os
import glob
import json
import argparse
from datetime import datetime
from typing import List, Dict, Any
try:
    from pygrok import Grok
except ImportError:
    print("pygrok not installed. Please run 'pip install pygrok'")
    import sys
    sys.exit(1)

# Path to the pre-parsed JSON file
DEFAULT_JSON_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "logs", "parsed_logs.json")

def parse_logs(log_dir: str) -> List[Dict[str, Any]]:
    """
    Parses Apache access, error, and other logs into a normalized format using pygrok.
    Returns list of dicts: {timestamp, ip, user, action, raw, source, log_type}
    """
    normalized_logs = []
    
    if not os.path.exists(log_dir):
        print(f"Log directory not found: {log_dir}")
        return []

    # --- Deifne Grok Patterns ---
    # Standard Apache Combined Log
    pattern_access = "%{COMBINEDAPACHELOG}"
    
    # Apache Error Log (Simple approximation for standard format)
    # [Sat Feb 14 15:16:08.667687 2026] [mpm_event:notice] [pid 765:tid 139686271593408] AH00489: ...
    # We use a custom pattern for this specific format
    # timestamp format in error log: Sat Feb 14 15:16:08.667687 2026
    pattern_error = r"^\[%{DAY} %{MONTH} %{MONTHDAY} %{TIME} %{YEAR}\] \[%{DATA:module}:%{LOGLEVEL:loglevel}\] \[pid %{NUMBER:pid}(:tid %{NUMBER:tid})?\] %{GREEDYDATA:message}"

    # Apache VHost/Other Log (starts with vhost:port then standard combined)
    # 172.25.0.10:80 172.25.0.1 ...
    pattern_other = r"%{IPORHOST:vhost}:%{NUMBER:vhost_port} %{COMBINEDAPACHELOG}"

    grok_access = Grok(pattern_access)
    grok_error = Grok(pattern_error)
    grok_other = Grok(pattern_other)

    log_files = glob.glob(os.path.join(log_dir, "apache_*.log"))
    
    print(f"Parsing logs from {log_dir}...")
    
    for log_file in log_files:
        filename = os.path.basename(log_file)
        
        # Determine log type and grok parser
        if "access" in filename:
            parser = grok_access
            log_type = "access"
        elif "error" in filename:
            parser = grok_error
            log_type = "error"
        else:
            parser = grok_other
            log_type = "other"

        try:
            with open(log_file, 'r', encoding='utf-8', errors='ignore') as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    
                    match = parser.match(line)
                    
                    if match:
                        # Normalize common fields
                        entry = {
                            "raw": line,
                            "source": filename,
                            "log_type": log_type,
                            "timestamp": "unknown",
                            "ip": match.get("clientip") or match.get("client", "unknown"),
                            "user": match.get("auth") or match.get("ident") or None,
                            "action": "unknown"
                        }
                        
                        # Handle Timestamp Normalization
                        # Access/Other: 14/Feb/2026:15:28:41 +0000
                        ts_raw = match.get("timestamp")
                        if ts_raw:
                            try:
                                # Apache default: 14/Feb/2026:15:28:41 +0000
                                ts_dt = datetime.strptime(ts_raw.split()[0], "%d/%b/%Y:%H:%M:%S")
                                entry["timestamp"] = ts_dt.isoformat()
                            except:
                                entry["timestamp"] = ts_raw
                        # Error log timestamp logic (if captured differently) happens implicitly if regex matches
                        
                        # Handle Action
                        if "verb" in match and "request" in match:
                             entry["action"] = f"{match['verb']} {match['request']}"
                        elif "message" in match:
                             entry["action"] = match["message"] # For error logs
                        
                        normalized_logs.append(entry)
                    else:
                        # Fallback for non-matching lines
                         normalized_logs.append({
                            "timestamp": "unknown",
                            "ip": "unknown",
                            "user": None,
                            "action": "unknown",
                            "raw": line,
                            "source": filename,
                            "log_type": log_type
                        })

        except Exception as e:
            print(f"Error reading {log_file}: {e}")
                    
    return normalized_logs

def save_parsed_logs(logs: List[Dict[str, Any]], output_file: str = DEFAULT_JSON_PATH):
    """Saves parsed logs to a JSON file."""
    os.makedirs(os.path.dirname(output_file), exist_ok=True)
    try:
        with open(output_file, 'w', encoding='utf-8') as f:
            json.dump(logs, f, indent=2)
        print(f"Saved {len(logs)} parsed logs to {output_file}")
    except Exception as e:
        print(f"Error saving JSON: {e}")

def load_parsed_logs(input_file: str = DEFAULT_JSON_PATH) -> List[Dict[str, Any]]:
    """Loads parsed logs from JSON file."""
    if not os.path.exists(input_file):
        # Fail silently or return empty, caller handles fallback
        return []
    
    try:
        with open(input_file, 'r', encoding='utf-8') as f:
            return json.load(f)
    except Exception as e:
        print(f"Error loading JSON: {e}")
        return []

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Log Parser & JSON Exporter (PyGrok)")
    parser.add_argument("--log-dir", type=str, default="data/logs", help="Directory containing raw log files")
    parser.add_argument("--output", type=str, default=DEFAULT_JSON_PATH, help="Output JSON file path")
    args = parser.parse_args()

    # Determine absolute path for log dir if relative
    if not os.path.isabs(args.log_dir):
        base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        log_dir = os.path.join(base_dir, "data", "logs")
    else:
        log_dir = args.log_dir

    logs = parse_logs(log_dir)
    save_parsed_logs(logs, args.output)
