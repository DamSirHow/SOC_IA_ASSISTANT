import os
import subprocess
import shutil
import json
from datetime import datetime

# Configuration
TIMESTAMP = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
LOGS_DIR = os.path.join(BASE_DIR, "logs") # Global logs dir
ARCH_LOGS_DIR = os.path.join(BASE_DIR, "Conteneur_Architecture", "logs")
OUTPUT_DIR = os.path.join(LOGS_DIR, f"capture_{TIMESTAMP}")

# Containers to capture
CONTAINERS = [
    "fw",
    "getmynote-server",
    "pc1",
    "pc2",
    "pc3",
    "soc-ai-assistant"
]

def ensure_dir(path):
    if not os.path.exists(path):
        os.makedirs(path)

def capture_docker_logs(container_name, output_path):
    print(f"Capturing standard Docker logs from {container_name}...")
    try:
        # Capture stderr and stdout
        result = subprocess.run(
            ["docker", "logs", container_name],
            capture_output=True,
            text=True
        )
        with open(output_path, "w") as f:
            f.write(result.stdout)
            if result.stderr:
                f.write("\n=== STDERR ===\n")
                f.write(result.stderr)
    except Exception as e:
        print(f"Error capturing {container_name}: {e}")

def capture_internal_logs(container_name, output_dir):
    print(f"Capturing internal logs from {container_name}...")
    
    # List of internal commands/files to try fetching
    commands = [
        ("dmesg", ["dmesg"]),
        ("process_list", ["ps", "aux"]),
        ("netstat", ["netstat", "-anp"]),
        # Tentative journalctl (peut ne pas fonctionner si systemd n'est pas PID 1)
        ("journalctl_all", ["journalctl", "--no-pager", "-n", "1000", "--no-hostname"]),
        ("journalctl_kernel", ["journalctl", "-k", "--no-pager", "-n", "500", "--no-hostname"]),
        ("journalctl_auth", ["journalctl", "-t", "sshd", "-t", "sudo", "--no-pager", "-n", "200", "--no-hostname"]),
        ("journalctl_apache", ["journalctl", "-t", "apache2", "--no-pager", "-n", "200", "--no-hostname"]),
        ("journalctl_mysql", ["journalctl", "-t", "mysql", "--no-pager", "-n", "200", "--no-hostname"]),
        ("journalctl_errors", ["journalctl", "-p", "err", "--no-pager", "-n", "300", "--no-hostname"]),
        # Logs traditionnels /var/log
        ("auth_log", ["cat", "/var/log/auth.log"]),
        ("syslog", ["cat", "/var/log/syslog"]),
        ("messages", ["cat", "/var/log/messages"]), # Alpine
        ("kern_log", ["cat", "/var/log/kern.log"]),
        ("audit_log", ["cat", "/var/log/audit/audit.log"]),
        ("filebeat_log", ["cat", "/home/user/app/logs/beats/filebeat"]),
        ("auditbeat_log", ["cat", "/home/user/app/logs/beats/auditbeat"]),
        ("filebeat_stdout", ["cat", "/home/user/app/logs/filebeat_stdout.log"]),
        ("auditbeat_stdout", ["cat", "/home/user/app/logs/auditbeat_stdout.log"]),
        # Apache logs
        ("apache_access", ["cat", "/var/log/apache2/access.log"]),
        ("apache_error", ["cat", "/var/log/apache2/error.log"]),
        ("apache_other", ["cat", "/var/log/apache2/other_vhosts_access.log"]),
        # MySQL logs
        ("mysql_error", ["cat", "/var/log/mysql/error.log"]),
        ("mysql_slow", ["cat", "/var/log/mysql/slow.log"]),
        # FTP logs
        ("vsftpd", ["cat", "/var/log/vsftpd.log"]),
        ("xferlog", ["cat", "/var/log/xferlog"]),
        # Flask/Gunicorn logs
        ("flask_app", ["cat", "/home/user/app/logs/flask.log"]),
        ("gunicorn_access", ["cat", "/home/user/app/logs/gunicorn_access.log"]),
        ("gunicorn_error", ["cat", "/home/user/app/logs/gunicorn_error.log"]),
    ]


    container_log_dir = os.path.join(output_dir, f"{container_name}_internal")
    ensure_dir(container_log_dir)

    for name, cmd in commands:
        try:
            full_cmd = ["docker", "exec", container_name] + cmd
            result = subprocess.run(
                full_cmd,
                capture_output=True,
                text=True
            )
            
            # Only save if we got output and no error indicating "not found"
            if result.returncode == 0 and result.stdout.strip():
                with open(os.path.join(container_log_dir, f"{name}.log"), "w") as f:
                    f.write(result.stdout)
            elif result.stderr:
                # Optional: debug output if needed, but skipping for cleanliness
                pass
                
        except Exception:
            pass

def capture_host_logs(output_dir):
    print("Capturing host system logs (dmesg, journalctl)...")
    host_dir = os.path.join(output_dir, "host_system")
    ensure_dir(host_dir)
    
    # Hosts commands
    commands = [
        ("dmesg", ["dmesg"]),
        ("journal_last_100", ["journalctl", "-n", "100", "--no-pager"]),
    ]
    
    for name, cmd in commands:
        try:
            result = subprocess.run(cmd, capture_output=True, text=True)
            if result.stdout.strip():
                with open(os.path.join(host_dir, f"{name}.log"), "w") as f:
                    f.write(result.stdout)
            if result.stderr:
                 with open(os.path.join(host_dir, f"{name}_error.log"), "w") as f:
                    f.write(result.stderr)
        except Exception as e:
            print(f"Could not capture host {name}: {e}")

def copy_app_logs():
    print("Copying application security logs...")
    src = os.path.join(ARCH_LOGS_DIR, "security.json")
    dst = os.path.join(OUTPUT_DIR, "app_security.json")
    if os.path.exists(src):
        shutil.copy2(src, dst)
        print(f"Copied {src} to {dst}")
    else:
        print(f"Warning: {src} not found")

def main():
    ensure_dir(OUTPUT_DIR)
    
    # Capture Docker logs
    for container in CONTAINERS:
        log_file = os.path.join(OUTPUT_DIR, f"{container}.log")
        capture_docker_logs(container, log_file)
        capture_internal_logs(container, OUTPUT_DIR)
    
    # Capture Host logs
    capture_host_logs(OUTPUT_DIR)
    
    # Copy App logs
    copy_app_logs()
    
    print(f"Logs captured in {OUTPUT_DIR}")

if __name__ == "__main__":
    main()
