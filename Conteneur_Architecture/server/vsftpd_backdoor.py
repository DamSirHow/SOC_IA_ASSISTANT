
import socket
import threading
import sys
import time

def handle_ftp(conn):
    try:
        conn.send(b"220 (vsFTPd 2.3.4)\r\n") # Signature Backdoor
        while True:
            data = conn.recv(1024)
            if not data:
                break
            cmd = data.decode('utf-8').strip()
            
            # Déclenchement Backdoor: User se finissant par :)
            if "USER" in cmd and ":)" in cmd:
                # Ouvre le port 6200 après 1 seconde
                threading.Thread(target=start_backdoor_shell).start()
            
            conn.send(b"331 Please specify the password.\r\n")
            
    except Exception:
        pass
    finally:
        conn.close()

def start_backdoor_shell():
    time.sleep(1)
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(('0.0.0.0', 6200))
        s.listen(1)
        conn, addr = s.accept()
        conn.send(b"vsFTPd 2.3.4 backdoor shell\n") # Fake shell
        conn.send(b"uid=0(root) gid=0(root)\n")
        conn.close()
    except Exception as e:
        print(e)
        pass

def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(('0.0.0.0', 2121)) # Port FTP personnalisé du lab
    s.listen(5)
    
    print("Fake vsFTPd 2.3.4 listening on 2121...")
    while True:
        conn, addr = s.accept()
        threading.Thread(target=handle_ftp, args=(conn,)).start()

if __name__ == "__main__":
    main()
