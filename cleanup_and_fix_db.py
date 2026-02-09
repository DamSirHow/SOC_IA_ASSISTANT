
import re

file_path = r'g:\soc-ia-orange-vet-2025-26\FileTransferLike\app.py'

with open(file_path, 'r', encoding='utf-8') as f:
    content = f.read()

# 1. Remove the monkey patch we added
# We'll look for the start and end markers or just the block
monkey_patch_marker = "# --- MONKEY PATCH SQLITE3 FOR CONCURRENCY ---"
end_marker = "# ---------------------------------------------"

if monkey_patch_marker in content:
    # Regex to remove the block
    pattern = re.compile(r"# --- MONKEY PATCH SQLITE3 FOR CONCURRENCY ---.*?# ---------------------------------------------", re.DOTALL)
    content = re.sub(pattern, "", content)
    print("Removed monkey patch.")

# 2. Add the helper function definition near the imports
# matches: from security_logger import SecurityEventLogger
helper_function = """from security_logger import SecurityEventLogger

def get_db_connection():
    try:
        conn = sqlite3.connect(DATABASE_FILE, timeout=60.0)
        # Enable WAL mode for concurrency
        conn.execute('PRAGMA journal_mode=WAL')
        return conn
    except Exception as e:
        # Fallback if WAL fails or other issue
        print(f"DB Connection Error: {e}")
        return sqlite3.connect(DATABASE_FILE, timeout=60.0)
"""

if "def get_db_connection():" not in content:
    content = content.replace("from security_logger import SecurityEventLogger", helper_function)
    print("Added get_db_connection helper.")

# 3. Replace all sqlite3.connect usage
# Patterns to match:
# conn = sqlite3.connect(DATABASE_FILE)
# conn = sqlite3.connect(DATABASE_FILE, timeout=...)

# We'll use a regex to capture 'sqlite3.connect(DATABASE_FILE...)' and replace with 'get_db_connection()'
# Regex: sqlite3\.connect\s*\(\s*DATABASE_FILE[^)]*\)
content = re.sub(r"sqlite3\.connect\s*\(\s*DATABASE_FILE[^)]*\)", "get_db_connection()", content)
print("Replaced sqlite3.connect calls.")

with open(file_path, 'w', encoding='utf-8') as f:
    f.write(content)
