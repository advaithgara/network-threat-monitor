import tkinter as tk
from tkinter import messagebox, scrolledtext
import subprocess
import time
import threading
import sys
from collections import Counter, deque

# Hide console windows when running subprocess commands in .exe
if sys.platform == 'win32':
    startupinfo = subprocess.STARTUPINFO()
    startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    startupinfo.wShowWindow = subprocess.SW_HIDE
    CREATE_NO_WINDOW = 0x08000000
else:
    startupinfo = None
    CREATE_NO_WINDOW = 0

def get_subprocess_kwargs(**kwargs):
    """Returns subprocess kwargs with console window hidden on Windows"""
    if sys.platform == 'win32':
        kwargs.setdefault('startupinfo', startupinfo)
        kwargs.setdefault('creationflags', CREATE_NO_WINDOW)
    return kwargs


# ==============================================================
#                    DOS DETECTION ENGINE
# ==============================================================
class DOSDetector:
    def __init__(self, interval=2):
        self.interval = interval
        self.running = False

        self.connection_history = deque(maxlen=10)
        self.last_alert_time = 0
        self.alert_cooldown = 4  # seconds

    def get_connections(self):
        try:
            output = subprocess.check_output("netstat -n", shell=True, text=True, **get_subprocess_kwargs())
            return output.splitlines()
        except:
            return []

    def analyze(self, callback):
        self.running = True
        callback("[SYSTEM] DOS detection started...\n", "cyan")

        while self.running:
            lines = self.get_connections()

            active = [l for l in lines if "TCP" in l and "ESTABLISHED" in l]
            syns = [l for l in lines if "SYN" in l]

            src_ips = []
            for line in active:
                parts = line.split()
                if len(parts) >= 3:
                    src_ips.append(parts[2].split(":")[0])

            total_active = len(active)
            syn_count = len(syns)
            ip_counter = Counter(src_ips)

            self.connection_history.append(total_active)

            # ========================================================
            #                    DOS DETECTION RULES
            # ========================================================

            # █ SYN Flood Detection
            if syn_count > 20:
                msg = f"SYN Flood Detected!\nSYN Count: {syn_count}"
                callback(f"[ALERT] {msg}\n", "red")

            # █ Connection Spike Detection
            if len(self.connection_history) >= 5:
                avg_conn = sum(self.connection_history) / len(self.connection_history)
                if total_active > avg_conn * 2:
                    msg = f"Connection Spike Detected!\nActive: {total_active}"
                    callback(f"[ALERT] {msg}\n", "red")

            # █ Repeated IP Attack
            for ip, count in ip_counter.items():
                if count > 30:
                    msg = f"Repeated Source Hits Detected!\nIP: {ip}\nConnections: {count}"
                    callback(f"[WARNING] {msg}\n", "orange")

            # Normal log
            callback(f"[INFO] Active: {total_active} | SYN: {syn_count}\n", "lime")

            time.sleep(self.interval)

        callback("[SYSTEM] DOS detection stopped.\n", "cyan")

    def stop(self):
        self.running = False


# ==============================================================
#                           GUI
# ==============================================================
class DOSGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("Windows DOS Attack Detector")
        self.root.geometry("950x600")
        self.root.configure(bg="#1b1b1b")

        self.detector = DOSDetector()

        header = tk.Label(root, text="DOS Attack Detection System",
                          font=("Segoe UI", 22, "bold"), bg="#1b1b1b", fg="white")
        header.pack(pady=10)

        self.log_box = scrolledtext.ScrolledText(root, width=100, height=25,
                                                 bg="black", fg="lime", font=("Consolas", 12))
        self.log_box.pack(padx=20, pady=10)

        btn_frame = tk.Frame(root, bg="#1b1b1b")
        btn_frame.pack()

        self.start_btn = tk.Button(btn_frame, text="Start Detection", width=20,
                                   font=("Segoe UI", 12, "bold"), bg="#2d7d46",
                                   fg="white", command=self.start_detection)

        self.stop_btn = tk.Button(btn_frame, text="Stop Detection", width=20,
                                  font=("Segoe UI", 12, "bold"), bg="#9b2c2c",
                                  fg="white", command=self.stop_detection)

        self.start_btn.grid(row=0, column=0, padx=20, pady=10)
        self.stop_btn.grid(row=0, column=1, padx=20, pady=10)

    def log(self, msg, color="lime"):
        self.log_box.insert(tk.END, msg)
        self.log_box.tag_add(color, "end-2l", "end-1l")
        self.log_box.tag_config(color, foreground=color)
        self.log_box.see(tk.END)

    def start_detection(self):
        if not self.detector.running:
            threading.Thread(target=self.detector.analyze,
                             args=(self.log,), daemon=True).start()
            self.log("[SYSTEM] Detection thread activated...\n", "cyan")

    def stop_detection(self):
        self.detector.stop()
        self.log("[SYSTEM] Stopping detector...\n", "cyan")


# ==============================================================
#                       MAIN
# ==============================================================
if __name__ == "__main__":
    root = tk.Tk()
    app = DOSGUI(root)
    root.mainloop()
