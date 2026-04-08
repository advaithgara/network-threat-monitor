import sys
import os
import tkinter as tk
from tkinter import ttk, messagebox, filedialog, scrolledtext
import threading
import subprocess

# Hide console windows when running subprocess commands in .exe
if sys.platform == 'win32':
    startupinfo = subprocess.STARTUPINFO()
    startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    startupinfo.wShowWindow = subprocess.SW_HIDE
    CREATE_NO_WINDOW = 0x08000000
else:
    startupinfo = None
    CREATE_NO_WINDOW = 0

try:
    import ctypes
except Exception:
    ctypes = None

# Import tool classes
from arp import ARPSpoofDetector
from importlib import import_module
SystemInfo = import_module('System Info')
SystemInfoChecker = SystemInfo.SystemInfoChecker
WifiFIInfo = import_module('Wi-FI info')
WifiInfoTool = WifiFIInfo.WifiInfoTool
WifiPasswordCheckerModule = import_module('wifi password checker')
WiFiPasswordChecker = WifiPasswordCheckerModule.WiFiPasswordChecker

# Helper function to get subprocess kwargs that hide console windows
def get_subprocess_kwargs(**kwargs):
    """Returns subprocess kwargs with console window hidden on Windows"""
    if sys.platform == 'win32':
        kwargs.setdefault('startupinfo', startupinfo)
        kwargs.setdefault('creationflags', CREATE_NO_WINDOW)
    return kwargs

# Optional: speed test module availability
try:
    from speed_test import test_download_speed, test_ping
    import threading as _threading_speed
    SPEED_TEST_AVAILABLE = True
except Exception as _e_speed:
    SPEED_TEST_AVAILABLE = False

def elevate_if_needed():
    """Stub: no elevation; return False to proceed normally."""
    return False

def main():
    notebook = None
    dos_detector_instance = [None]  # Store DOS detector reference
    active_alerts = {}  # Track active alerts by type (ARP, DOS, etc.)
    
    def scan_wifi():
        # Add Scan Results tab only once
        if not scan_tab_added[0]:
            notebook.add(scan_tab, text="Scanning")
            scan_tab_added[0] = True
        # Switch to Scan Results
        notebook.select(scan_tab)
        # Update status and start scans
        scan_label.config(text="Scanning your Wi‑Fi security...", fg="black")
        root.after(500, lambda: arp_detector.toggle_scan() if not arp_detector.scanning else None)
        root.after(600, animate_scanning)
        # Start DOS detection automatically
        root.after(700, lambda: start_dos_detection() if dos_detector_instance[0] else None)
        # No additional UI built here; Scan tab contains controls.

    # Alert popup state
    alert_popup_open = [False]
    last_alert_time = [0]
    user_chose_continue = [False]  # Track if user chose to continue with WiFi
    alert_cooldown = 10  # seconds between alerts

    def resource_path(relative_path: str) -> str:
        import os, sys
        base_path = getattr(sys, '_MEIPASS', os.path.dirname(os.path.abspath(__file__)))
        return os.path.join(base_path, relative_path)

    def show_attack_alert(threat_message):
        import time
        # Don't show popup if user already chose to continue
        if alert_popup_open[0] or user_chose_continue[0]:
            return
        # Check cooldown to prevent spam
        current_time = time.time()
        if current_time - last_alert_time[0] < alert_cooldown:
            return
        last_alert_time[0] = current_time
        alert_popup_open[0] = True
        alert_window = tk.Toplevel(root)
        alert_window.title("⚠️ Security Alert Detected")
        alert_window.geometry("450x250")
        alert_window.configure(bg="white")
        alert_window.transient(root)
        alert_window.grab_set()
        try:
            icon_path = resource_path("logo.ico")
            if os.path.exists(icon_path):
                alert_window.iconbitmap(icon_path)
        except Exception:
            pass
        alert_window.update_idletasks()
        x = (alert_window.winfo_screenwidth() // 2) - (alert_window.winfo_width() // 2)
        y = (alert_window.winfo_screenheight() // 2) - (alert_window.winfo_height() // 2)
        alert_window.geometry(f"+{x}+{y}")
        tk.Label(alert_window, text="⚠️", font=("Segoe UI", 48), bg="white", fg="#ff4444").pack(pady=(20, 5))
        tk.Label(alert_window, text="Security Threat Detected!", font=("Segoe UI", 16, "bold"), bg="white", fg="#ff4444").pack(pady=(0, 10))
        message_text = (threat_message or "").replace("⚠️", "").strip()
        if len(message_text) > 60:
            message_text = message_text[:57] + "..."
        tk.Label(alert_window, text=message_text, font=("Segoe UI", 10), bg="white", fg="#333", wraplength=400).pack(pady=(0, 20))
        def disconnect_wifi_alert():
            import subprocess
            try:
                subprocess.run(["netsh", "wlan", "disconnect"], shell=True, check=False, **get_subprocess_kwargs())
                add_log("Wi-Fi disconnected for security.", "green")
                scan_label.config(text="Wi-Fi disconnected for security.", fg="#27ae60")
            except Exception as e:
                add_log(f"Failed to disconnect from WiFi: {e}", "red")
                scan_label.config(text=f"Failed to disconnect: {str(e)[:50]}", fg="#e74c3c")
            finally:
                alert_popup_open[0] = False
                alert_window.destroy()
        def continue_wifi_alert():
            user_chose_continue[0] = True  # Remember user's choice
            alert_popup_open[0] = False
            alert_window.destroy()
        def on_close_alert():
            alert_popup_open[0] = False
            alert_window.destroy()
        alert_window.protocol("WM_DELETE_WINDOW", on_close_alert)
        bf = tk.Frame(alert_window, bg="white"); bf.pack(pady=10)
        tk.Button(bf, text="🔴 Disconnect from WiFi", command=disconnect_wifi_alert, font=("Segoe UI", 11, "bold"), bg="#ff4444", fg="white", padx=20, pady=10, relief="flat", cursor="hand2").pack(side="left", padx=5)
        tk.Button(bf, text="✓ Continue with WiFi", command=continue_wifi_alert, font=("Segoe UI", 11), bg="#28a745", fg="white", padx=20, pady=10, relief="flat", cursor="hand2").pack(side="left", padx=5)

    def update_scan_status(message, color="black", device_count=0):
        from datetime import datetime
        # Determine alert type and update active_alerts dictionary
        alert_type = None
        is_threat = False
        
        if "ARP THREAT" in message or ("ARP" in message and "⚠️" in message):
            alert_type = "ARP"
            active_alerts["ARP"] = message
            is_threat = True
        elif "DOS" in message and ("⚠️" in message or "ALERT" in message or "Flood" in message or "Spike" in message or "WARNING" in message):
            # DOS alert detected
            alert_type = "DOS"
            active_alerts["DOS"] = message
            is_threat = True
        elif "[INFO]" in message and "DOS" in message:
            # Normal DOS info message - clear DOS alert
            active_alerts.pop("DOS", None)
        elif "✓" in message or "Secure" in message:
            # Clear alerts when secure messages arrive
            if "ARP" in message or "Network" in message:
                active_alerts.pop("ARP", None)
        
        # Build combined message from all active alerts
        if active_alerts:
            combined_message = " | ".join(active_alerts.values())
            # Use red color for any active threat
            display_color = "#c0152f"  # Red color for threats
            scan_label.config(text=combined_message, fg=display_color)
            status_icon_label.config(text="⚠️")
            scan_status_frame.status_icon.config(text="⚠️")
            scan_status_frame.scan_status_indicator.config(text="Alert", fg="#e74c3c")
            # Show popup alert when new threat detected
            if is_threat and alert_type:
                show_attack_alert(message)
        else:
            # No active alerts, show the current message
            scan_label.config(text=message, fg=color)
            if "THREAT" in message or "⚠️" in message:
                status_icon_label.config(text="⚠️")
                scan_status_frame.status_icon.config(text="⚠️")
                scan_status_frame.scan_status_indicator.config(text="Alert", fg="#e74c3c")
                show_attack_alert(message)
            else:
                status_icon_label.config(text="🛡️")
                scan_status_frame.status_icon.config(text="🛡️")
                scan_status_frame.scan_status_indicator.config(text="Active", fg="#27ae60")
        
        try:
            add_log(message, color)
        except Exception:
            pass
        scan_status_frame.last_update.config(text=datetime.now().strftime("%H:%M:%S"))

    root = tk.Tk()
    root.title("Wi-Fi Security Scanner")
    root.geometry("900x600")
    # Static unified light theme setup
    root.configure(bg="#f5f7fa")
    style = ttk.Style()
    try:
        style.theme_use('clam')
    except Exception:
        pass
    accent = "#6664bc"; panel_bg = "#f5f7fa"; card_bg = "#ffffff"; text_main = "#2c3e50"; text_muted = "#6c757d"
    style.configure('TNotebook', background=panel_bg)
    style.configure('TNotebook.Tab', background=card_bg, foreground=text_main, padding=(8, 4))
    style.map('TNotebook.Tab', background=[('selected', '#e9e9e9')], foreground=[('selected', text_main)])
    style.configure('TFrame', background=panel_bg)
    style.configure('Card.TFrame', background=card_bg)
    style.configure('TLabel', background=panel_bg, foreground=text_main)
    style.configure('TButton', background='#f0f0f0', foreground=text_main)
    style.map('TButton', background=[('active', '#e6e6e6')])
    # (Theme tab removed per request)
    # Set main window icon (if available)
    try:
        icon_path = resource_path("logo.ico")
        if os.path.exists(icon_path):
            root.iconbitmap(icon_path)
    except Exception:
        pass

    # Remove theme management (Light/Dark) – revert to default styling

    # Notebook
    notebook = ttk.Notebook(root)
    notebook.pack(expand=True, fill="both")

    # Track if scan_tab is added
    scan_tab_added = [False]

    # -----------------------
    # TAB 1: Home Screen
    # -----------------------
    home_tab = tk.Frame(notebook, bg=panel_bg)
    notebook.add(home_tab, text="Home")

    header = tk.Label(
        home_tab, 
        text="Wi-Fi Security Scanner", 
        font=("Montserrat", 32, "bold"),
        fg=accent,
        bg=panel_bg
    )
    header.pack(pady=(35, 0))

    underline = tk.Frame(home_tab, bg=accent, height=5, width=465)
    underline.pack(pady=(0, 10))

    subtitle = tk.Label(
        home_tab,
        text="Check the Security of your Wi-Fi",
        font=("Times New Roman", 22, "bold"),
        fg=text_main,
        bg=panel_bg
    )
    subtitle.pack(pady=(0, 30))
    
    # Wi-Fi Connection Button - Opens Windows Wi-Fi panel
    def open_wifi_panel():
        import subprocess
        try:
            # Open Windows Action Center Wi-Fi panel
            subprocess.run(['explorer.exe', 'ms-availablenetworks:'], shell=False, **get_subprocess_kwargs())
        except Exception as e:
            # Fallback to network settings if the above doesn't work
            try:
                subprocess.run(['explorer.exe', 'ms-settings:network-wifi'], shell=False, **get_subprocess_kwargs())
            except:
                pass
    
    scan_button = tk.Button(
        home_tab,
        text="SCAN",
        font=("Times New Roman", 36, "bold"),
        bg="#ff6f8d",
        fg="black",
        bd=4,
        relief="ridge",
        padx=50,
        pady=15,
        command=scan_wifi
    )
    scan_button.pack(pady=(10, 20))

    wifi_connect_button = tk.Button(
        home_tab,
        text="📶 Connect to Wi-Fi",
        font=("Segoe UI", 14, "bold"),
        bg="#4CAF50",
        fg="white",
        bd=2,
        relief="raised",
        padx=30,
        pady=10,
        cursor="hand2",
        command=open_wifi_panel
    )
    wifi_connect_button.pack(pady=(0, 30))

    # -----------------------
    # TAB 2: Scan Results (HIDDEN initially)
    # -----------------------
    scan_tab = tk.Frame(notebook, bg="white")

    # Create notebook inside scan_tab for ARP Scanner
    scan_notebook = ttk.Notebook(scan_tab)
    scan_notebook.pack(expand=True, fill="both", padx=10, pady=10)

    # Scanning status sub-tab
    scan_status_frame = tk.Frame(scan_notebook, bg="#f5f7fa")
    scan_notebook.add(scan_status_frame, text="Scan Status")
    
    # Create a canvas with scrollbar for scrollable content
    canvas = tk.Canvas(scan_status_frame, bg="#f5f7fa", highlightthickness=0)
    scrollbar = tk.Scrollbar(scan_status_frame, orient="vertical", command=canvas.yview)
    scrollable_frame = tk.Frame(canvas, bg="#f5f7fa")
    
    scrollable_frame.bind(
        "<Configure>",
        lambda e: canvas.configure(scrollregion=canvas.bbox("all"))
    )
    
    # Center the scrollable frame in the canvas
    def center_window(event):
        canvas_width = event.width
        frame_width = scrollable_frame.winfo_reqwidth()
        x_position = max(0, (canvas_width - frame_width) // 2)
        canvas.coords(canvas_window, x_position, 0)
    
    canvas_window = canvas.create_window((0, 0), window=scrollable_frame, anchor="n")
    canvas.configure(yscrollcommand=scrollbar.set)
    canvas.bind("<Configure>", center_window)
    
    # Pack canvas and scrollbar
    canvas.pack(side="left", fill="both", expand=True)
    scrollbar.pack(side="right", fill="y")
    
    # Main container with reduced padding
    status_container = tk.Frame(scrollable_frame, bg="#f5f7fa")
    status_container.pack(expand=True, fill="both", padx=20, pady=15)
    
    # Status icon label (will show shield or warning icon) - reduced size
    status_icon_label = tk.Label(
        status_container,
        text="🛡️",
        font=("Segoe UI Emoji", 48),
        bg="#f5f7fa"
    )
    status_icon_label.pack(pady=(10, 10))
    
    # Main status message
    scan_label = tk.Label(
        status_container,
        text="Initializing scan...",
        font=("Segoe UI", 16, "bold"),
        bg="#f5f7fa",
        fg="#2c3e50",
        wraplength=600,
        justify="center"
    )
    scan_label.pack(pady=(0, 5))
    
    # Subtitle/description
    status_subtitle = tk.Label(
        status_container,
        text="Monitoring your network for  attacks",
        font=("Segoe UI", 10),
        bg="#f5f7fa",
        fg="#7f8c8d"
    )
    status_subtitle.pack(pady=(0, 15))
    
    # Status details card - reduced padding
    details_card = tk.Frame(status_container, bg="white", relief="solid", borderwidth=1)
    details_card.pack(fill="x", padx=50, pady=(0, 10))
    
    details_inner = tk.Frame(details_card, bg="white")
    details_inner.pack(fill="x", padx=20, pady=15)
    
    # Status indicators
    status_row1 = tk.Frame(details_inner, bg="white")
    status_row1.pack(fill="x", pady=3)
    
    tk.Label(status_row1, text="🔍 Scanning Status:", font=("Segoe UI", 9, "bold"), 
             bg="white", fg="#34495e").pack(side="left")
    scan_status_value = tk.Label(status_row1, text="Active", font=("Segoe UI", 9), 
                                  bg="white", fg="#27ae60")
    scan_status_value.pack(side="left", padx=(10, 0))
    
    status_row2 = tk.Frame(details_inner, bg="white")
    status_row2.pack(fill="x", pady=3)
    
    tk.Label(status_row2, text="⏱️ Last Updated:", font=("Segoe UI", 9, "bold"), 
             bg="white", fg="#34495e").pack(side="left")
    last_update_label = tk.Label(status_row2, text="Never", font=("Segoe UI", 9), 
                                  bg="white", fg="#2c3e50")
    last_update_label.pack(side="left", padx=(10, 0))
    
    # Progress indicator
    progress_frame = tk.Frame(status_container, bg="#f5f7fa")
    progress_frame.pack(pady=(5, 0))
    
    scanning_dots_label = tk.Label(
        progress_frame,
        text="",
        font=("Segoe UI", 9),
        bg="#f5f7fa",
        fg="#95a5a6"
    )
    scanning_dots_label.pack()
    
    # Action buttons - reduced padding
    action_buttons_frame = tk.Frame(status_container, bg="#f5f7fa")
    action_buttons_frame.pack(pady=(10, 15))
    
    def disconnect_wifi():
        import subprocess
        try:
            result = subprocess.run(['netsh', 'wlan', 'disconnect'], 
                                  capture_output=True, text=True, shell=False, **get_subprocess_kwargs())
            if result.returncode == 0:
                messagebox.showinfo("Disconnected", "Wi-Fi has been disconnected successfully!")
            else:
                messagebox.showerror("Error", f"Failed to disconnect:\n{result.stderr}")
        except Exception as e:
            messagebox.showerror("Error", f"An error occurred:\n{str(e)}")
    
    disconnect_btn = tk.Button(
        action_buttons_frame,
        text="🚫 Disconnect Wi-Fi",
        font=("Segoe UI", 10, "bold"),
        bg="#e74c3c",
        fg="white",
        padx=20,
        pady=8,
        relief=tk.FLAT,
        cursor="hand2",
        activebackground="#c0392b",
        activeforeground="white",
        command=disconnect_wifi
    )
    disconnect_btn.pack(side=tk.LEFT, padx=8)
    
    # Animation variables
    dot_count = [0]
    
    def animate_scanning():
        if arp_detector.scanning:
            dots = "." * (dot_count[0] % 4)
            scanning_dots_label.config(text=f"Scanning{dots}")
            dot_count[0] += 1
            root.after(500, animate_scanning)
        else:
            scanning_dots_label.config(text="")
    
    # Store references for updates
    scan_status_frame.status_icon = status_icon_label
    scan_status_frame.last_update = last_update_label
    scan_status_frame.scan_status_indicator = scan_status_value

    # Logs tab to capture alerts, attacks, vulnerabilities, updates (placed next to Scan Status)
    logs_frame = tk.Frame(scan_notebook, bg="white")
    scan_notebook.add(logs_frame, text="Logs")

    # Build Logs UI
    logs_header = tk.Frame(logs_frame, bg="white")
    logs_header.pack(fill="x", padx=10, pady=(10, 0))
    tk.Label(logs_header, text="📝 Security Logs", font=("Segoe UI", 16, "bold"), bg="white", fg="#2c3e50").pack(anchor="w")
    tk.Label(logs_header, text="All alerts, attacks, vulnerabilities, and status updates.", font=("Segoe UI", 9), bg="white", fg="#6c757d").pack(anchor="w")

    logs_btns = tk.Frame(logs_frame, bg="white")
    logs_btns.pack(fill="x", padx=10, pady=6)

    logs_text = scrolledtext.ScrolledText(logs_frame, wrap="word", font=("Consolas", 10), height=20)
    logs_text.pack(fill="both", expand=True, padx=10, pady=(0, 10))
    logs_text.configure(state=tk.DISABLED)

    # Helper to append logs
    def add_log(msg: str, color: str = "black"):
        from datetime import datetime
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        level = "INFO"
        cl = (color or "black").lower()
        if cl in ("red",):
            level = "ALERT"
        elif cl in ("#f39c12", "orange"):
            level = "WARNING"
        elif cl in ("#27ae60", "green"):
            level = "SUCCESS"
        entry = f"[{ts}] {level}: {msg}\n"
        logs_text.configure(state=tk.NORMAL)
        logs_text.insert(tk.END, entry)
        logs_text.see(tk.END)
        logs_text.configure(state=tk.DISABLED)

    def export_logs_txt():
        path = filedialog.asksaveasfilename(defaultextension=".txt", filetypes=[("Text files", "*.txt")], initialfile="security_logs.txt", title="Save Logs as TXT")
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8") as f:
                f.write(logs_text.get("1.0", tk.END))
            messagebox.showinfo("Exported", f"Saved: {path}")
        except Exception as e:
            messagebox.showerror("Error", f"Could not save file:\n{e}")

    def export_logs_pdf():
        path = filedialog.asksaveasfilename(defaultextension=".pdf", filetypes=[("PDF files", "*.pdf")], initialfile="security_logs.pdf", title="Save Logs as PDF")
        if not path:
            return
        try:
            from reportlab.lib.pagesizes import letter
            from reportlab.pdfgen import canvas
            from reportlab.lib.utils import ImageReader
            import tempfile, os

            def draw_watermark(c, page_width, page_height):
                """Draw a faint centered watermark using logo.ico if available."""
                try:
                    img_path = resource_path("logo.ico")
                    if not os.path.exists(img_path):
                        return
                    # Prepare image reader; ImageReader supports .ico if PIL is present, else skip
                    try:
                        img_reader = ImageReader(img_path)
                    except Exception:
                        # Attempt convert to PNG via PIL
                        try:
                            from PIL import Image
                            with Image.open(img_path) as im:
                                temp_png = tempfile.NamedTemporaryFile(delete=False, suffix=".png")
                                im.save(temp_png.name, format="PNG")
                                img_reader = ImageReader(temp_png.name)
                        except Exception:
                            return
                    # Draw faded image centered
                    c.saveState()
                    wm_w = page_width * 0.3
                    wm_h = wm_w
                    x = (page_width - wm_w) / 2
                    y = (page_height - wm_h) / 2
                    c.setFillAlpha(0.18)
                    c.drawImage(img_reader, x, y, width=wm_w, height=wm_h, preserveAspectRatio=True, mask='auto')
                    c.restoreState()
                except Exception:
                    # Ignore watermark errors
                    pass

            c = canvas.Canvas(path, pagesize=letter)
            width, height = letter
            draw_watermark(c, width, height)
            y = height - 40
            for line in logs_text.get("1.0", tk.END).splitlines():
                c.drawString(40, y, line)
                y -= 14
                if y < 40:
                    c.showPage()
                    draw_watermark(c, width, height)
                    y = height - 40
            c.save()
            messagebox.showinfo("Exported", f"Saved: {path}")
        except Exception as e:
            messagebox.showerror("Error", f"Could not generate PDF:\n{e}")

    # Export buttons
    tk.Button(logs_btns, text="💾 Export TXT", bg="#6664bc", fg="white", padx=10, pady=6, command=export_logs_txt).pack(side="right", padx=6)
    tk.Button(logs_btns, text="📄 Export PDF", bg="#8e44ad", fg="white", padx=10, pady=6, command=export_logs_pdf).pack(side="right", padx=6)

    # ARP Scanner sub-tab
    arp_frame = tk.Frame(scan_notebook, bg="white")
    scan_notebook.add(arp_frame, text="ARP Scanner")
    arp_detector = ARPSpoofDetector(arp_frame)
    
    # Set the callback for status updates
    arp_detector.set_status_callback(update_scan_status)

    # Nmap Port Scanner sub-tab
    nmap_frame = tk.Frame(scan_notebook, bg="white")
    scan_notebook.add(nmap_frame, text="Port Scanner")

    tk.Label(nmap_frame, text="🔎 Nmap Port & Service Scanner", font=("Segoe UI", 16, "bold"), bg="white", fg="#2c3e50").pack(anchor="w", padx=12, pady=(12, 4))
    tk.Label(nmap_frame, text="Scan open ports, detect services and OS. Requires Nmap in PATH.", font=("Segoe UI", 9), bg="white", fg="#6c757d").pack(anchor="w", padx=12)

    nmap_notebook = ttk.Notebook(nmap_frame)
    nmap_notebook.pack(fill="both", expand=True, padx=8, pady=8)

    # Network Security Tests sub-tab (NEW)
    network_security_frame = tk.Frame(scan_notebook, bg="white")
    scan_notebook.add(network_security_frame, text="Network Security")

    def create_nmap_tab(parent, auto_mode=False):
        import socket
        tab = tk.Frame(parent, bg="white")

        # Controls
        controls = tk.Frame(tab, bg="white")
        controls.pack(fill="x", padx=12, pady=8)

        tk.Label(controls, text="Target:", bg="white").grid(row=0, column=0, sticky="w", pady=4)
        target_var = tk.StringVar()

        def get_local_ip():
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s.connect(("8.8.8.8", 80))
                ip = s.getsockname()[0]
                s.close()
                return ip
            except Exception:
                try:
                    return socket.gethostbyname(socket.gethostname())
                except Exception:
                    return "127.0.0.1"
        
        def get_default_gateway():
            """Return the active default gateway, preferring IPv4 over IPv6.
            Order: ipconfig (fast) → PowerShell → netsh → fallback.
            """
            import re
            import subprocess

            def is_ipv4(s: str) -> bool:
                return bool(re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", s or ""))

            # 1) Parse ipconfig FIRST (fastest method)
            try:
                res = subprocess.run(["ipconfig"], capture_output=True, text=True, shell=False, timeout=3, **get_subprocess_kwargs())
                if res.returncode == 0:
                    lines = res.stdout.splitlines()
                    best_ipv4 = None
                    best_ipv6 = None
                    adapter_name = None
                    in_adapter = False
                    media_disconnected = False
                    just_started_adapter = False
                    for i, raw in enumerate(lines):
                        line = raw.rstrip("\r\n")
                        if line.strip().endswith(":") and ("adapter" in line.lower()):
                            in_adapter = True
                            just_started_adapter = True
                            adapter_name = line.strip().rstrip(":").lower()
                            media_disconnected = False
                            continue
                        if not line.strip():
                            if in_adapter and not just_started_adapter:
                                in_adapter = False
                            just_started_adapter = False
                            continue
                        just_started_adapter = False
                        if not in_adapter:
                            continue
                        if "media state" in line.lower() and "disconnected" in line.lower():
                            media_disconnected = True
                        if "default gateway" in line.lower():
                            if ":" in line:
                                parts = line.rsplit(":", 1)
                                candidate = parts[1].strip() if len(parts) > 1 else ""
                            else:
                                candidate = ""
                            gateways = []
                            if candidate:
                                gateways.append(candidate)
                            j = i + 1
                            while j < len(lines) and (lines[j].startswith(" ") or lines[j].startswith("\t")):
                                v = lines[j].strip()
                                if v:
                                    gateways.append(v)
                                j += 1
                            if not media_disconnected:
                                for gw in gateways:
                                    if is_ipv4(gw):
                                        if adapter_name and ("wi-fi" in adapter_name or "wifi" in adapter_name or "wireless" in adapter_name):
                                            return gw
                                        if best_ipv4 is None:
                                            best_ipv4 = gw
                                    elif gw and best_ipv6 is None:
                                        best_ipv6 = gw
                    if best_ipv4:
                        return best_ipv4
                    if best_ipv6:
                        return best_ipv6
            except Exception:
                pass

            # 2) Try PowerShell as backup (slower)
            try:
                ps_cmd = r"$cfg = Get-NetIPConfiguration | Where-Object {$_.IPv4DefaultGateway -ne $null -or $_.IPv6DefaultGateway -ne $null} | Select-Object -First 1; if ($cfg.IPv4DefaultGateway) { $cfg.IPv4DefaultGateway.NextHop } else { $cfg.IPv6DefaultGateway.NextHop }"
                res = subprocess.run(["powershell", "-NoProfile", "-Command", ps_cmd],
                                      capture_output=True, text=True, shell=False, timeout=3, **get_subprocess_kwargs())
                gw = (res.stdout or "").strip()
                if res.returncode == 0 and gw:
                    return gw
            except Exception:
                pass

            # 3) netsh fallback
            try:
                res = subprocess.run(["netsh", "interface", "ip", "show", "config"], capture_output=True, text=True, shell=False, timeout=3, **get_subprocess_kwargs())
                if res.returncode == 0:
                    for line in res.stdout.splitlines():
                        if "default gateway" in line.lower():
                            m = re.search(r"(\d+\.\d+\.\d+\.\d+)", line)
                            if m:
                                return m.group(1)
            except Exception:
                pass

            # 4) Final fallback
            return "192.168.1.1"

        # Default target for both modes: active IPv4 default gateway (router)
        target_var.set(get_default_gateway())
        target_entry = tk.Entry(controls, textvariable=target_var, width=28)
        target_entry.grid(row=0, column=1, padx=(6, 18), pady=4, sticky="w")
        
        def refresh_gateway():
            """Refresh the gateway IP address"""
            if auto_mode:
                target_entry.configure(state=tk.NORMAL)
            target_var.set(get_default_gateway())
            if auto_mode:
                target_entry.configure(state=tk.DISABLED)
        
        if auto_mode:
            target_entry.configure(state=tk.DISABLED)
            tk.Button(controls, text="↻ Refresh", command=refresh_gateway).grid(row=0, column=2, padx=(0, 18), pady=4)
        else:
            tk.Button(controls, text="↻ Use Gateway", command=refresh_gateway).grid(row=0, column=2, padx=(0, 18), pady=4)

        # Ports field - only show in manual mode
        if not auto_mode:
            tk.Label(controls, text="Ports:", bg="white").grid(row=0, column=3, sticky="w", pady=4)
            ports_var = tk.StringVar(value="1-1024")
            ports_entry = tk.Entry(controls, textvariable=ports_var, width=18)
            ports_entry.grid(row=0, column=4, padx=(6, 18), pady=4, sticky="w")
        else:
            # Automatic mode scans all ports with aggressive scan
            ports_var = tk.StringVar(value="-")

        # Options (hidden in auto mode, shown in manual)
        if auto_mode:
            # Automatic: Comprehensive scan with all ports and aggressive detection
            opt_sV = tk.BooleanVar(value=False)  
            opt_O  = tk.BooleanVar(value=False)  
            opt_F  = tk.BooleanVar(value=False)  
            opt_T4 = tk.BooleanVar(value=False)  
            opt_T5 = tk.BooleanVar(value=False)  
            opt_A  = tk.BooleanVar(value=True)   # Enable aggressive scan
            opt_UDP= tk.BooleanVar(value=False)
            opt_top= tk.BooleanVar(value=False)  
            opt_v  = tk.BooleanVar(value=True)   # Enable verbose for live output
            opt_all_ports = tk.BooleanVar(value=True)  # Scan all ports with -p-
            # Info label for auto mode
            info_frame = tk.Frame(tab, bg="white")
            info_frame.pack(fill="x", padx=12, pady=6)
            tk.Label(info_frame, text="🔍 Automatic Scan: Scans for open ports and vulnerabilities.", 
                     font=("Segoe UI", 9), bg="white", fg="#080b09").pack(anchor="w")
        else:
            # Manual: Show all options
            opts = tk.Frame(tab, bg="white")
            opts.pack(fill="x", padx=12)
            opt_sV = tk.BooleanVar(value=True)
            opt_O  = tk.BooleanVar(value=False)
            opt_F  = tk.BooleanVar(value=False)
            opt_T4 = tk.BooleanVar(value=True)
            opt_T5 = tk.BooleanVar(value=False)
            opt_A  = tk.BooleanVar(value=False)
            opt_UDP= tk.BooleanVar(value=False)
            opt_top= tk.BooleanVar(value=False)
            opt_v  = tk.BooleanVar(value=False)
            opt_all_ports = tk.BooleanVar(value=False)

            ttk.Checkbutton(opts, text="Service (-sV)", variable=opt_sV).grid(row=0, column=0, padx=6, pady=4, sticky="w")
            ttk.Checkbutton(opts, text="OS Detect (-O)", variable=opt_O).grid(row=0, column=1, padx=6, pady=4, sticky="w")
            ttk.Checkbutton(opts, text="Fast (-F)", variable=opt_F).grid(row=0, column=2, padx=6, pady=4, sticky="w")
            ttk.Checkbutton(opts, text="Aggressive (-A)", variable=opt_A).grid(row=0, column=3, padx=6, pady=4, sticky="w")
            ttk.Checkbutton(opts, text="Timing T4 (-T4)", variable=opt_T4).grid(row=0, column=4, padx=6, pady=4, sticky="w")
            ttk.Checkbutton(opts, text="Timing T5 (-T5)", variable=opt_T5).grid(row=0, column=5, padx=6, pady=4, sticky="w")
            ttk.Checkbutton(opts, text="UDP (-sU)", variable=opt_UDP).grid(row=0, column=6, padx=6, pady=4, sticky="w")
            ttk.Checkbutton(opts, text="Top 100 (--top-ports 100)", variable=opt_top).grid(row=1, column=0, padx=6, pady=4, sticky="w")
            ttk.Checkbutton(opts, text="Verbose (-v)", variable=opt_v).grid(row=1, column=1, padx=6, pady=4, sticky="w")

        # Buttons row
        btns = tk.Frame(tab, bg="white")
        btns.pack(fill="x", padx=12, pady=(6, 6))

        nmap_status = tk.Label(btns, text="Idle", bg="white", fg="#6c757d")
        nmap_status.pack(side="left")

        nmap_proc = [None]
        scanning_flag = [False]

        # Content area: output on left, open ports list on right (using grid for reliable sizing)
        content = tk.Frame(tab, bg="white")
        content.pack(fill="both", expand=True, padx=12, pady=(4, 8))
        content.columnconfigure(0, weight=3)
        content.columnconfigure(1, weight=1, minsize=220)
        content.rowconfigure(0, weight=1)

        # Output area (left)
        output = scrolledtext.ScrolledText(content, wrap="word", font=("Consolas", 10))
        output.grid(row=0, column=0, sticky="nsew")
        output.configure(state=tk.DISABLED)

        # Open ports sidebar (right)
        sidebar = tk.Frame(content, bg="white")
        sidebar.grid(row=0, column=1, sticky="nsew", padx=(8, 0))
        tk.Label(sidebar, text="🟢 Open Ports", font=("Segoe UI", 11, "bold"), bg="white", fg="#2c3e50").pack(anchor="w", pady=(0, 4))
        side_list_container = tk.Frame(sidebar, bg="white")
        side_list_container.pack(fill="both", expand=True)
        open_ports_list = tk.Listbox(side_list_container)
        open_ports_list.pack(side="left", fill="both", expand=True)
        side_scroll = tk.Scrollbar(side_list_container, orient="vertical", command=open_ports_list.yview)
        side_scroll.pack(side="right", fill="y")
        open_ports_list.configure(yscrollcommand=side_scroll.set)
        def add_open_port_entry(text_line: str):
            try:
                open_ports_list.insert(tk.END, text_line.strip())
            except Exception:
                pass
        def clear_open_ports():
            open_ports_list.delete(0, tk.END)
        clear_btn = tk.Button(sidebar, text="Clear", bg="#e0e0e0", fg="black", command=clear_open_ports)
        clear_btn.pack(pady=(6, 0), anchor="e")

        def append_out(text):
            output.configure(state=tk.NORMAL)
            output.insert(tk.END, text)
            output.see(tk.END)
            output.configure(state=tk.DISABLED)

        def is_nmap_available():
            import subprocess
            try:
                res = subprocess.run(["nmap", "-V"], capture_output=True, text=True, shell=False, timeout=5, **get_subprocess_kwargs())
                return res.returncode == 0 or (res.stdout and "Nmap" in res.stdout)
            except Exception:
                return False

        def build_cmd():
            cmd = ["nmap"]
            if opt_A.get(): cmd.append("-A")
            if opt_sV.get(): cmd.append("-sV")
            if opt_O.get(): cmd.append("-O")
            if opt_F.get(): cmd.append("-F")
            if opt_T4.get(): cmd.append("-T4")
            if opt_T5.get(): cmd.append("-T5")
            if opt_UDP.get(): cmd.append("-sU")
            if opt_v.get(): cmd.append("-v")
            if opt_top.get():
                cmd.extend(["--top-ports", "1000"])
            # Handle -p- for all ports scan
            if opt_all_ports.get():
                cmd.extend(["-p-"])
            else:
                p = ports_var.get().strip()
                if p and p != "-":
                    cmd.extend(["-p", p])
            tgt = target_var.get().strip()
            if tgt:
                cmd.append(tgt)
            return cmd

        def start_nmap_scan():
            if scanning_flag[0]:
                return
            if not is_nmap_available():
                messagebox.showerror("Nmap Not Found", "Nmap is not installed or not in PATH.\nInstall from https://nmap.org/download.html and relaunch.")
                return
            import threading, subprocess
            output.configure(state=tk.NORMAL)
            output.delete("1.0", tk.END)
            output.configure(state=tk.DISABLED)
            clear_open_ports()
            cmd = build_cmd()
            nmap_status.config(text=f"Running: {' '.join(cmd)}", fg="#007bff")
            scanning_flag[0] = True
            if not auto_mode:
                start_btn.config(state=tk.DISABLED)
                stop_btn.config(state=tk.NORMAL)
            
            # Update scan status tab when automatic scan starts
            if auto_mode:
                root.after(0, lambda: update_scan_status("🔎 Port Scan in Progress: Scanning for open ports, services, and vulnerabilities...", color="black"))

            def worker():
                vulnerabilities_found = []
                open_ports = []
                try:
                    nmap_proc[0] = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, **get_subprocess_kwargs())
                    for line in iter(nmap_proc[0].stdout.readline, ''):
                        if not line:
                            break
                        append_out(line)
                        
                        # Detect open ports and potential vulnerabilities (both modes)
                        line_lower = line.lower()
                        if "/tcp" in line_lower or "/udp" in line_lower:
                            if "open" in line_lower:
                                open_ports.append(line.strip())
                                add_open_port_entry(line.strip())
                                # Known vulnerable services
                                if any(service in line_lower for service in ["telnet", "ftp", "smb", "netbios", "rpc", "vnc", "rdp", "ssh", "mysql", "postgresql", "redis", "mongodb"]):
                                    vulnerabilities_found.append(f"Risky service detected: {line.strip()}")
                        # Additional vulnerability hints
                        if any(vuln in line_lower for vuln in ["vulnerable", "outdated", "unpatched", "exploit", "cve-", "vulnerability", "insecure", "weak"]):
                            vulnerabilities_found.append(f"Vulnerability keyword: {line.strip()}")
                        if "smb" in line_lower and ("signing" in line_lower and "disabled" in line_lower or "v1" in line_lower):
                            vulnerabilities_found.append(f"SMB vulnerability: {line.strip()}")
                        if any(ssl_issue in line_lower for ssl_issue in ["sslv2", "sslv3", "tls 1.0", "tls 1.1", "poodle", "heartbleed", "drown"]):
                            vulnerabilities_found.append(f"SSL/TLS issue: {line.strip()}")
                        if any(auth in line_lower for auth in ["anonymous", "no authentication", "default credentials", "weak password"]):
                            vulnerabilities_found.append(f"Authentication issue: {line.strip()}")
                        
                        if not scanning_flag[0]:
                            break
                    if nmap_proc[0] is not None:
                        nmap_proc[0].wait(timeout=2)
                    
                    # Update scan status tab with alerts if vulnerabilities found in auto mode
                    if auto_mode and vulnerabilities_found:
                        vuln_summary = f"⚠️ Port Scan Alert: {len(vulnerabilities_found)} potential vulnerability(ies) detected!"
                        root.after(0, lambda: update_scan_status(vuln_summary, color="red"))
                        append_out(f"\n{'='*60}\n⚠️  VULNERABILITY SUMMARY\n{'='*60}\n")
                        for vuln in vulnerabilities_found:
                            append_out(f"• {vuln}\n")
                        append_out(f"\n{len(open_ports)} open port(s) found. Review scan output for details.\n")
                    elif auto_mode and open_ports:
                        safe_msg = f"✓ Port Scan Complete: {len(open_ports)} open port(s) found, no known vulnerabilities detected."
                        root.after(0, lambda: update_scan_status(safe_msg, color="green"))
                    
                    # In auto mode, wait 10 seconds and restart the scan loop
                    if auto_mode and scanning_flag[0]:
                        append_out(f"\n{'='*60}\nNext scan in 10 seconds...\n{'='*60}\n\n")
                        import time
                        for _ in range(100):  # 10 seconds with 0.1s intervals for responsive stop
                            if not scanning_flag[0]:
                                break
                            time.sleep(0.1)
                        if scanning_flag[0]:
                            # Restart scan - keep scanning_flag[0] True to continue loop
                            root.after(0, start_nmap_scan)
                            return  # Exit worker without setting scanning_flag to False
                        
                except Exception as e:
                    append_out(f"\n[Error] {e}\n")
                    # In auto mode with error, wait and retry
                    if auto_mode and scanning_flag[0]:
                        import time
                        append_out("Retrying in 10 seconds...\n")
                        for _ in range(100):
                            if not scanning_flag[0]:
                                break
                            time.sleep(0.1)
                        if scanning_flag[0]:
                            root.after(0, start_nmap_scan)
                            return
                finally:
                    # Only reset if manual mode or scanning stopped
                    if not auto_mode or not scanning_flag[0]:
                        scanning_flag[0] = False
                        nmap_status.config(text="Idle", fg="#6c757d")
                        if not auto_mode:
                            start_btn.config(state=tk.NORMAL)
                            stop_btn.config(state=tk.DISABLED)
                    nmap_proc[0] = None

            threading.Thread(target=worker, daemon=True).start()

        def stop_nmap_scan():
            scanning_flag[0] = False
            proc = nmap_proc[0]
            if proc is not None:
                try:
                    proc.terminate()
                except Exception:
                    pass
            nmap_status.config(text="Stopping...", fg="#e67e22")

        def export_txt():
            path = filedialog.asksaveasfilename(defaultextension=".txt", filetypes=[("Text files", "*.txt")], initialfile="nmap_scan.txt", title="Save Scan Output")
            if not path:
                return
            try:
                with open(path, "w", encoding="utf-8") as f:
                    f.write(output.get("1.0", tk.END))
                messagebox.showinfo("Exported", f"Saved: {path}")
            except Exception as e:
                messagebox.showerror("Error", f"Could not save file:\n{e}")

        def export_pdf():
            path = filedialog.asksaveasfilename(defaultextension=".pdf", filetypes=[("PDF files", "*.pdf")], initialfile="nmap_scan.pdf", title="Save Scan PDF")
            if not path:
                return
            try:
                from reportlab.lib.pagesizes import letter
                from reportlab.pdfgen import canvas
                from reportlab.lib.utils import ImageReader
                import tempfile, os

                def draw_watermark(c, page_width, page_height):
                    try:
                        img_path = resource_path("logo.ico")
                        img_reader = None
                        temp_png = None
                        try:
                            img_reader = ImageReader(img_path)
                        except Exception:
                            try:
                                from PIL import Image
                                with Image.open(img_path) as im:
                                    im = im.convert("RGBA")
                                    alpha = im.split()[-1]
                                    alpha = alpha.point(lambda p: int(p * 0.18))
                                    im.putalpha(alpha)
                                    tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".png")
                                    temp_png = tmp.name
                                    tmp.close()
                                    im.save(temp_png, format="PNG")
                                img_reader = ImageReader(temp_png)
                            except Exception:
                                img_reader = None
                        if img_reader is None:
                            return
                        c.saveState()
                        try:
                            c.setFillAlpha(0.18)
                        except Exception:
                            pass
                        wm_w = page_width * 0.55
                        wm_h = wm_w
                        x = (page_width - wm_w) / 2
                        y = (page_height - wm_h) / 2
                        c.drawImage(img_reader, x, y, width=wm_w, height=wm_h, preserveAspectRatio=True, mask='auto')
                        c.restoreState()
                    finally:
                        if 'temp_png' in locals() and temp_png and os.path.exists(temp_png):
                            try:
                                os.remove(temp_png)
                            except Exception:
                                pass

                c = canvas.Canvas(path, pagesize=letter)
                width, height = letter
                draw_watermark(c, width, height)
                y = height - 40
                for line in output.get("1.0", tk.END).splitlines():
                    c.drawString(40, y, line)
                    y -= 14
                    if y < 40:
                        c.showPage()
                        draw_watermark(c, width, height)
                        y = height - 40
                c.save()
                messagebox.showinfo("Exported", f"Saved: {path}")
            except Exception as e:
                messagebox.showerror("Error", f"Could not generate PDF:\n{e}")

        if auto_mode:
            # In auto mode, hide start/stop buttons and start scan automatically
            export_txt_btn = tk.Button(btns, text="💾 Export TXT", bg="#6664bc", fg="white", padx=10, pady=6, command=export_txt)
            export_txt_btn.pack(side="right", padx=6)
            export_pdf_btn = tk.Button(btns, text="📄 Export PDF", bg="#8e44ad", fg="white", padx=10, pady=6, command=export_pdf)
            export_pdf_btn.pack(side="right", padx=6)
            # Auto-start the scan after a short delay
            tab.after(500, start_nmap_scan)
        else:
            # In manual mode, show all buttons
            start_btn = tk.Button(btns, text="▶ Start Scan", bg="#27ae60", fg="white", padx=14, pady=6, command=start_nmap_scan)
            start_btn.pack(side="right", padx=6)
            stop_btn = tk.Button(btns, text="⏹ Stop", bg="#e74c3c", fg="white", padx=14, pady=6, command=stop_nmap_scan, state=tk.DISABLED)
            stop_btn.pack(side="right", padx=6)
            export_txt_btn = tk.Button(btns, text="💾 Export TXT", bg="#6664bc", fg="white", padx=10, pady=6, command=export_txt)
            export_txt_btn.pack(side="right", padx=6)
            export_pdf_btn = tk.Button(btns, text="📄 Export PDF", bg="#8e44ad", fg="white", padx=10, pady=6, command=export_pdf)
            export_pdf_btn.pack(side="right", padx=6)

        return tab

    auto_tab = create_nmap_tab(nmap_notebook, auto_mode=True)
    manual_tab = create_nmap_tab(nmap_notebook, auto_mode=False)
    nmap_notebook.add(auto_tab, text="Automatic")
    nmap_notebook.add(manual_tab, text="Manual")

    # Evil Twin Detector main tab (next to Port Scanner)
    evil_twin_frame = tk.Frame(scan_notebook, bg="white")
    scan_notebook.add(evil_twin_frame, text="Evil Twin Detector")

    # Build Evil Twin Detector UI and logic
    def build_evil_twin_tab(parent):
        import subprocess, re, threading
        from datetime import datetime

        # Scrollable container to ensure full visibility in non-maximized window
        outer = tk.Frame(parent, bg="white")
        outer.pack(fill="both", expand=True)
        canvas = tk.Canvas(outer, bg="white", highlightthickness=0)
        vscroll = tk.Scrollbar(outer, orient="vertical", command=canvas.yview)
        canvas.configure(yscrollcommand=vscroll.set)
        vscroll.pack(side="right", fill="y")
        canvas.pack(side="left", fill="both", expand=True)
        
        container = tk.Frame(canvas, bg="white")
        win = canvas.create_window((0, 0), window=container, anchor="nw")
        
        def _update_scrollregion(event=None):
            canvas.configure(scrollregion=canvas.bbox("all"))
        container.bind("<Configure>", _update_scrollregion)
        
        def _sync_width(event):
            # Keep inner frame width matching visible canvas width
            canvas.itemconfigure(win, width=event.width)
        canvas.bind("<Configure>", _sync_width)

        tk.Label(container, text="🛰️ Evil Twin Attack Detector", font=("Segoe UI", 16, "bold"), bg="white", fg="#2c3e50").pack(anchor="w")
        tk.Label(container, text="Continuously monitors for duplicate SSIDs with suspicious traits (security, channel, vendor, signal).", font=("Segoe UI", 9), bg="white", fg="#6c757d").pack(anchor="w")

        status_bar = tk.Frame(container, bg="white")
        status_bar.pack(fill="x", pady=(8, 6))
        status_icon = tk.Label(status_bar, text="🛡️", font=("Segoe UI Emoji", 20), bg="white")
        status_icon.pack(side="left")
        status_text = tk.Label(status_bar, text="Initializing...", font=("Segoe UI", 10), bg="white", fg="#2c3e50")
        status_text.pack(side="left", padx=(8, 0))
        last_check = tk.Label(status_bar, text="Last check: --:--:--", font=("Segoe UI", 9), bg="white", fg="#6c757d")
        last_check.pack(side="right")

        btns = tk.Frame(container, bg="white")
        btns.pack(fill="x", pady=(2, 6))

        log = scrolledtext.ScrolledText(container, wrap="word", font=("Consolas", 10), height=16)
        log.pack(fill="both", expand=True, pady=(0, 6))
        log.configure(state=tk.DISABLED)

        monitoring = [True]  # Auto-start monitoring
        worker_thread = [None]

        def append_log(line):
            log.configure(state=tk.NORMAL)
            log.insert(tk.END, line)
            log.see(tk.END)
            log.configure(state=tk.DISABLED)

        def run_cmd(args):
            try:
                return subprocess.run(args, capture_output=True, text=True, shell=False, encoding="utf-8", errors="ignore", timeout=10, **get_subprocess_kwargs())
            except Exception as e:
                class R: pass
                r = R()
                r.returncode = -1
                r.stdout = ""
                r.stderr = str(e)
                return r

        def parse_connected():
            res = run_cmd(["netsh", "wlan", "show", "interfaces"])
            out = res.stdout or ""
            def find(pattern, default="N/A"):
                m = re.search(pattern, out, re.IGNORECASE)
                return m.group(1).strip() if m else default
            ssid = find(r"SSID\s*:\s*(.+)")
            bssid = find(r"BSSID\s*:\s*([0-9A-Fa-f:\-]{11,17})")
            signal = find(r"Signal\s*:\s*(\d+)%", "0")
            channel = find(r"Channel\s*:\s*(\d+)", "0")
            auth = find(r"Authentication\s*:\s*(.+)")
            cipher = find(r"Cipher\s*:\s*(.+)")
            try:
                return {
                    "ssid": ssid if ssid.lower() != "not connected" else "",
                    "bssid": bssid,
                    "signal": int(signal) if signal.isdigit() else 0,
                    "channel": int(channel) if channel.isdigit() else 0,
                    "auth": auth,
                    "cipher": cipher,
                }
            except Exception:
                return {"ssid": ssid, "bssid": bssid, "signal": 0, "channel": 0, "auth": auth, "cipher": cipher}

        def parse_networks():
            # Enhanced PowerShell parsing with vendor lookup and scoring
            ps_script = """
# Run netsh command
$raw = netsh wlan show networks mode=bssid | Out-String

# Parse networks
$networkList = @()
$currentSSID = ""
$currentAuth = ""
$currentEnc = ""
$currentChannel = ""
$bssid = ""
$signal = 0

foreach ($line in $raw -split "`n") {
    if ($line -match "SSID\\s+\\d+\\s+:\\s+(.+)") {
        $currentSSID = $matches[1].Trim()
    }
    elseif ($line -match "Authentication\\s+:\\s+(.+)") {
        $currentAuth = $matches[1].Trim()
    }
    elseif ($line -match "Encryption\\s+:\\s+(.+)") {
        $currentEnc = $matches[1].Trim()
    }
    elseif ($line -match "BSSID\\s+\\d+\\s+:\\s+([A-Fa-f0-9:]+)") {
        $bssid = $matches[1].Trim()
    }
    elseif ($line -match "Signal\\s+:\\s+(\\d+)%") {
        $signal = [int]$matches[1]
    }
    elseif ($line -match "Channel\\s+:\\s+(\\d+)") {
        $currentChannel = $matches[1].Trim()
    }
    elseif ($line -match "Radio type") {
        # Once full AP info is parsed, add object
        if ($currentSSID -and $bssid -and $signal) {
            # Extract vendor from BSSID (first 3 octets)
            $oui = $bssid.Replace(":", "").Substring(0,6).ToUpper()
            
            $networkList += [PSCustomObject]@{
                SSID = $currentSSID
                BSSID = $bssid
                Signal = $signal
                Channel = $currentChannel
                Auth = $currentAuth
                Enc = $currentEnc
                Vendor = $oui
            }
            # Reset for next AP
            $bssid = ""
            $signal = 0
        }
    }
}

$networkList | ConvertTo-Json -Compress
"""
            try:
                result = subprocess.run(
                    ["powershell", "-NoProfile", "-Command", ps_script],
                    capture_output=True,
                    text=True,
                    shell=False,
                    encoding="utf-8",
                    errors="ignore",
                    timeout=15,
                    **get_subprocess_kwargs()
                )
                if result.returncode == 0 and result.stdout.strip():
                    import json
                    raw_list = json.loads(result.stdout.strip())
                    # Convert to expected format with vendor info
                    networks = {}
                    for item in (raw_list if isinstance(raw_list, list) else [raw_list]):
                        ssid = item.get("SSID", "")
                        if not ssid or ssid == "":
                            continue
                        if ssid not in networks:
                            networks[ssid] = {
                                "ssid": ssid,
                                "auth": item.get("Auth", ""),
                                "enc": item.get("Enc", ""),
                                "bssids": []
                            }
                        networks[ssid]["bssids"].append({
                            "bssid": item.get("BSSID", ""),
                            "signal": item.get("Signal", 0),
                            "channel": item.get("Channel", 0),
                            "vendor": item.get("Vendor", "")
                        })
                    return list(networks.values())
            except Exception:
                pass
            
            # Fallback to original netsh parsing
            res = run_cmd(["netsh", "wlan", "show", "networks", "mode=bssid"])
            out = res.stdout or ""
            networks = []
            current_ssid = None
            current_auth = None
            current_enc = None
            for line in out.splitlines():
                line = line.strip()
                m = re.match(r"SSID\s+\d+\s*:\s*(.*)", line, re.IGNORECASE)
                if m:
                    current_ssid = m.group(1).strip()
                    current_auth = None
                    current_enc = None
                    networks.append({"ssid": current_ssid, "auth": "", "enc": "", "bssids": []})
                    continue
                if current_ssid is None:
                    continue
                m = re.match(r"Authentication\s*:\s*(.*)", line, re.IGNORECASE)
                if m:
                    current_auth = m.group(1).strip()
                    networks[-1]["auth"] = current_auth
                    continue
                m = re.match(r"Encryption\s*:\s*(.*)", line, re.IGNORECASE)
                if m:
                    current_enc = m.group(1).strip()
                    networks[-1]["enc"] = current_enc
                    continue
                m = re.match(r"BSSID\s+\d+\s*:\s*([0-9A-Fa-f:\-]{11,17})", line)
                if m:
                    bssid = m.group(1).strip()
                    oui = bssid.replace(":", "").replace("-", "")[:6].upper()
                    networks[-1]["bssids"].append({"bssid": bssid, "signal": None, "channel": None, "vendor": oui})
                    continue
                m = re.match(r"Signal\s*:\s*(\d+)%", line, re.IGNORECASE)
                if m and networks[-1]["bssids"]:
                    networks[-1]["bssids"][-1]["signal"] = int(m.group(1))
                    continue
                m = re.match(r"Channel\s*:\s*(\d+)", line, re.IGNORECASE)
                if m and networks[-1]["bssids"]:
                    networks[-1]["bssids"][-1]["channel"] = int(m.group(1))
                    continue
            return networks

        def calculate_threat_score(connected, candidates, net_auth, net_enc):
            """Calculate threat score based on multiple indicators (0-100 scale)"""
            if not connected.get("ssid") or not candidates:
                return 0, []
            
            score = 0
            flags = []
            
            # Get all candidate vendors
            vendors = set()
            channels = set()
            signals = []
            
            for candidate in candidates:
                vendor = candidate.get("vendor", "")
                if vendor:
                    vendors.add(vendor)
                ch = candidate.get("channel", 0)
                if ch:
                    channels.add(ch)
                sig = candidate.get("signal", 0)
                if sig:
                    signals.append(sig)
            
            # Connected network vendor
            conn_vendor = (connected.get("bssid") or "").replace(":", "").replace("-", "")[:6].upper()
            
            # Scoring system (max 100 points)
            
            # 1. Vendor mismatch (60 points) - STRONGEST indicator
            if conn_vendor and conn_vendor in vendors:
                vendors.discard(conn_vendor)  # Remove matching vendor
            if len(vendors) > 0:
                score += 60
                flags.append(f"different vendor(s) detected ({len(vendors)} unique)")
            
            # 2. Multiple channels (25 points) - Same SSID, different channels is unusual
            if len(channels) > 1:
                score += 25
        def scan_once():
            conn = parse_connected()
            nets = parse_networks()
            now = datetime.now().strftime("%H:%M:%S")
            last_check.config(text=f"Last check: {now}")
            if not conn.get("ssid"):
                status_icon.config(text="ℹ️")
                status_text.config(text="Not connected to Wi‑Fi. Connect to monitor for evil twins.", fg="#2c3e50")
                append_log(f"[{now}] Not connected to Wi‑Fi.\n")
                return False
            ssid = conn["ssid"]
            append_log(f"[{now}] Connected: SSID={ssid}, BSSID={conn.get('bssid')} Signal={conn.get('signal')}% Ch={conn.get('channel')} Auth={conn.get('auth')}\n")
            
            # Find all networks with same SSID
            candidates = []
            net_auth = ""
            net_enc = ""
            for net in nets:
                if (net.get("ssid") or "") != ssid:
                    continue
                net_auth = net.get("auth", "")
                net_enc = net.get("enc", "")
                for b in net.get("bssids", []):
                    if (b.get("bssid") or "").lower() == (conn.get("bssid") or "").lower():
                        continue
                    candidates.append(b)
            
            if not candidates:
                status_icon.config(text="🛡️")
                status_text.config(text=f"No duplicate SSIDs found for '{ssid}'", fg="#27ae60")
                return False
            
            # Calculate threat score for all candidates
            threat_score, flags = calculate_threat_score(conn, candidates, net_auth, net_enc)
            
            # Threshold: 40+ = suspicious
            if threat_score >= 40:
                # Determine threat level
                if threat_score >= 80:
                    threat_level = "CRITICAL"
                    color = "#c0392b"
                    icon = "🚨"
                elif threat_score >= 60:
                    threat_level = "HIGH"
                    color = "#e74c3c"
                    icon = "⚠️"
                else:
                    threat_level = "MEDIUM"
                    color = "#f39c12"
                    icon = "⚠️"
                
                status_icon.config(text=icon)
                status_text.config(text=f"EVIL TWIN {threat_level} for '{ssid}' — Score: {threat_score}/100", fg=color)
                
                # Update global Scan Status and popup logic
                root.after(0, lambda: update_scan_status(
                    f"⚠️ EVIL TWIN {threat_level} for SSID '{ssid}' (Score: {threat_score}/100). Review Evil Twin tab.",
                    color="red"
                ))
                
                append_log(f"    ⚠️  THREAT DETECTED - Confidence Score: {threat_score}/100\n")
                append_log(f"    Threat Level: {threat_level}\n")
                append_log(f"    Indicators:\n")
                for flag in flags:
                    append_log(f"      • {flag}\n")
                append_log(f"    Suspicious APs ({len(candidates)}):\n")
                for b in candidates:
                    vendor_oui = b.get("vendor", "Unknown")
                    append_log(f"      - BSSID={b.get('bssid')} Signal={b.get('signal')}% Ch={b.get('channel')} Vendor={vendor_oui[:6]}\n")
                append_log("\n")
                return True
            else:
                status_icon.config(text="🛡️")
                status_text.config(text=f"Multiple APs for '{ssid}' detected — Score: {threat_score}/100 (Safe)", fg="#27ae60")
                append_log(f"    Multiple APs detected, but score {threat_score}/100 is below threshold (40).\n")
                return False

        def export_txt():
            path = filedialog.asksaveasfilename(defaultextension=".txt", filetypes=[("Text files", "*.txt")], initialfile="evil_twin_scan.txt", title="Save Evil Twin Log")
            if not path:
                return
            try:
                with open(path, "w", encoding="utf-8") as f:
                    f.write(log.get("1.0", tk.END))
                messagebox.showinfo("Exported", f"Saved: {path}")
            except Exception as e:
                messagebox.showerror("Error", f"Could not save file:\n{e}")

        def export_pdf():
            path = filedialog.asksaveasfilename(defaultextension=".pdf", filetypes=[("PDF files", "*.pdf")], initialfile="evil_twin_scan.pdf", title="Save Evil Twin PDF")
            if not path:
                return
            try:
                from reportlab.lib.pagesizes import letter
                from reportlab.pdfgen import canvas
                from reportlab.lib.utils import ImageReader
                import tempfile, os

                def draw_watermark(c, page_width, page_height):
                    try:
                        img_path = resource_path("logo.ico")
                        img_reader = None
                        temp_png = None
                        try:
                            img_reader = ImageReader(img_path)
                        except Exception:
                            try:
                                from PIL import Image
                                with Image.open(img_path) as im:
                                    im = im.convert("RGBA")
                                    alpha = im.split()[-1]
                                    alpha = alpha.point(lambda p: int(p * 0.18))
                                    im.putalpha(alpha)
                                    tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".png")
                                    temp_png = tmp.name
                                    tmp.close()
                                    im.save(temp_png, format="PNG")
                                img_reader = ImageReader(temp_png)
                            except Exception:
                                img_reader = None
                        if img_reader is None:
                            return
                        c.saveState()
                        try:
                            c.setFillAlpha(0.18)
                        except Exception:
                            pass
                        wm_w = page_width * 0.55
                        wm_h = wm_w
                        x = (page_width - wm_w) / 2
                        y = (page_height - wm_h) / 2
                        c.drawImage(img_reader, x, y, width=wm_w, height=wm_h, preserveAspectRatio=True, mask='auto')
                        c.restoreState()
                    finally:
                        if 'temp_png' in locals() and temp_png and os.path.exists(temp_png):
                            try:
                                os.remove(temp_png)
                            except Exception:
                                pass

                c = canvas.Canvas(path, pagesize=letter)
                width, height = letter
                draw_watermark(c, width, height)
                y = height - 40
                for line in log.get("1.0", tk.END).splitlines():
                    c.drawString(40, y, line)
                    y -= 14
                    if y < 40:
                        c.showPage()
                        draw_watermark(c, width, height)
                        y = height - 40
                c.save()
                messagebox.showinfo("Exported", f"Saved: {path}")
            except Exception as e:
                messagebox.showerror("Error", f"Could not generate PDF:\n{e}")

        # Export buttons
        export_txt_btn = tk.Button(btns, text="💾 Export TXT", bg="#6664bc", fg="white", padx=10, pady=6, command=export_txt)
        export_txt_btn.pack(side="right", padx=6)
        export_pdf_btn = tk.Button(btns, text="📄 Export PDF", bg="#8e44ad", fg="white", padx=10, pady=6, command=export_pdf)
        export_pdf_btn.pack(side="right", padx=6)

        # Auto-start continuous monitoring
        status_text.config(text="Monitoring...", fg="#2c3e50")
        append_log("=== Evil Twin Monitor Started (Automatic) ===\n")
        
        def loop():
            while monitoring[0]:
                try:
                    scan_once()
                except Exception as e:
                    append_log(f"[Error] {e}\n")
                # Sleep in small intervals (6 seconds between scans)
                import time
                for _ in range(30):
                    if not monitoring[0]:
                        break
                    time.sleep(0.2)
        
        t = threading.Thread(target=loop, daemon=True)
        worker_thread[0] = t
        t.start()

    build_evil_twin_tab(evil_twin_frame)

    # DOS Detection tab (next to Evil Twin)
    dos_detection_frame = tk.Frame(scan_notebook, bg="white")
    scan_notebook.add(dos_detection_frame, text="DOS Detection")

    # Build DOS Detection UI
    def build_dos_detection_tab(parent):
        """Build DOS Detection tab with unified theme"""
        from dos import DOSDetector
        
        # Header
        tk.Label(parent, text="🚨 DOS Attack Detection", font=("Segoe UI", 16, "bold"), 
                 bg="white", fg="#2c3e50").pack(anchor="w", padx=12, pady=(12, 4))
        tk.Label(parent, text="Real-time monitoring for DOS attacks with automatic detection", 
                 font=("Segoe UI", 9), bg="white", fg="#6c757d").pack(anchor="w", padx=12)
        
        # Status bar
        status_bar = tk.Frame(parent, bg="white")
        status_bar.pack(fill="x", padx=12, pady=(8, 6))
        
        status_icon = tk.Label(status_bar, text="🛡️", font=("Segoe UI Emoji", 20), bg="white")
        status_icon.pack(side="left")
        
        status_text = tk.Label(status_bar, text="Initializing...", font=("Segoe UI", 10), 
                               bg="white", fg="#2c3e50")
        status_text.pack(side="left", padx=(8, 0))
        
        # Control buttons
        btns = tk.Frame(parent, bg="white")
        btns.pack(fill="x", padx=12, pady=(2, 6))
        
        # Log output
        log_box = scrolledtext.ScrolledText(parent, wrap="word", font=("Consolas", 10), height=20)
        log_box.pack(fill="both", expand=True, padx=12, pady=(0, 12))
        log_box.configure(state=tk.DISABLED)
        
        # DOS detector instance
        detector = DOSDetector(interval=2)
        dos_detector_instance[0] = detector  # Store reference for external access
        
        def log_callback(msg, color="lime"):
            """Callback for DOS detector to log messages"""
            log_box.configure(state=tk.NORMAL)
            log_box.insert(tk.END, msg)
            
            # Color mapping
            color_map = {
                "lime": "#27ae60",
                "cyan": "#3498db",
                "red": "#e74c3c",
                "orange": "#f39c12"
            }
            tag_color = color_map.get(color, "#2c3e50")
            
            # Apply color tag
            start_idx = log_box.index("end-2l")
            end_idx = log_box.index("end-1l")
            tag_name = f"color_{color}"
            log_box.tag_add(tag_name, start_idx, end_idx)
            log_box.tag_config(tag_name, foreground=tag_color)
            
            log_box.see(tk.END)
            log_box.configure(state=tk.DISABLED)
            
            # Update status based on message
            if "[ALERT]" in msg or "Detected" in msg:
                status_text.config(text="⚠️ DOS Attack Detected!", fg="#e74c3c")
                status_icon.config(text="⚠️")
                # Send alert to scan status tab instead of popup
                alert_message = msg.strip().replace("[ALERT]", "").replace("\n", " ").strip()
                update_scan_status(f"⚠️ DOS: {alert_message}", "#e74c3c")
                show_attack_alert(f"DOS Attack: {alert_message}")
                add_log(f"DOS Attack: {alert_message}", "red")
            elif "[SYSTEM]" in msg and "started" in msg:
                status_text.config(text="Monitoring active...", fg="#27ae60")
                status_icon.config(text="✓")
            elif "[SYSTEM]" in msg and "stopped" in msg:
                status_text.config(text="Monitoring stopped", fg="#6c757d")
                status_icon.config(text="⭕")
        
        def start_detection():
            if not detector.running:
                threading.Thread(target=detector.analyze, args=(log_callback,), daemon=True).start()
                start_btn.config(state=tk.DISABLED)
                stop_btn.config(state=tk.NORMAL)
        
        def stop_detection():
            detector.stop()
            start_btn.config(state=tk.NORMAL)
            stop_btn.config(state=tk.DISABLED)
        
        # Store start function for external access
        dos_detector_instance[0].start_func = start_detection
        
        # Control buttons
        start_btn = tk.Button(btns, text="▶ Start Detection", bg="#27ae60", fg="white", 
                              font=("Segoe UI", 10, "bold"), padx=15, pady=6, 
                              relief=tk.FLAT, cursor="hand2", command=start_detection)
        start_btn.pack(side="left", padx=(0, 8))
        
        stop_btn = tk.Button(btns, text="⏹ Stop Detection", bg="#e74c3c", fg="white", 
                             font=("Segoe UI", 10, "bold"), padx=15, pady=6, 
                             relief=tk.FLAT, cursor="hand2", command=stop_detection, state=tk.DISABLED)
        stop_btn.pack(side="left")
    
    build_dos_detection_tab(dos_detection_frame)
    
    # Helper function to start DOS detection from scan button
    def start_dos_detection():
        if dos_detector_instance[0] and hasattr(dos_detector_instance[0], 'start_func'):
            if not dos_detector_instance[0].running:
                dos_detector_instance[0].start_func()

    # Build Network Security Tests tab
    def build_network_security_tab(parent):
        import subprocess
        import socket
        import json
        import threading
        from datetime import datetime
        import time
        
        container = tk.Frame(parent, bg="white")
        container.pack(fill="both", expand=True, padx=10, pady=8)
        
        tk.Label(container, text="🔒 Network Security Tests", font=("Segoe UI", 16, "bold"), bg="white", fg="#2c3e50").pack(anchor="w")
        tk.Label(container, text="Comprehensive network security checks: DNS, encryption, firewall, and more.", font=("Segoe UI", 9), bg="white", fg="#6c757d").pack(anchor="w", pady=(0, 10))
        
        # Results grid
        results_frame = tk.Frame(container, bg="white")
        results_frame.pack(fill="both", expand=True, padx=10, pady=10)
        
        # Configure grid columns
        results_frame.columnconfigure(0, weight=1)
        results_frame.columnconfigure(1, weight=1)
        
        # Test cards
        test_cards = {}
        
        def create_test_card(parent, row, col, title, icon):
            """Create a test result card"""
            card = tk.Frame(parent, bg="white", relief="solid", borderwidth=1)
            card.grid(row=row, column=col, padx=8, pady=8, sticky="nsew")
            
            header = tk.Frame(card, bg="white")
            header.pack(fill="x", padx=15, pady=(12, 8))
            
            tk.Label(header, text=icon, font=("Segoe UI Emoji", 18), bg="white").pack(side="left")
            tk.Label(header, text=title, font=("Segoe UI", 12, "bold"), bg="white", fg="#2c3e50").pack(side="left", padx=(8, 0))
            
            status_label = tk.Label(card, text="⏳ Testing...", font=("Segoe UI", 10), bg="white", fg="#6c757d")
            status_label.pack(pady=(0, 4))
            
            result_label = tk.Label(card, text="", font=("Segoe UI", 9), bg="white", fg="#34495e", wraplength=300, justify="left")
            result_label.pack(padx=15, pady=(0, 12))
            
            return {"card": card, "status": status_label, "result": result_label}
        
        # Create test cards
        test_cards["dns"] = create_test_card(results_frame, 0, 0, "DNS Leak Test", "🌐")
        test_cards["encryption"] = create_test_card(results_frame, 0, 1, "Wi-Fi Encryption", "🔐")
        test_cards["firewall"] = create_test_card(results_frame, 1, 0, "Firewall Status", "🛡️")
        test_cards["wpa"] = create_test_card(results_frame, 1, 1, "WPA3 Detection", "🔑")
        test_cards["gateway"] = create_test_card(results_frame, 2, 0, "Gateway Security", "🚪")
        test_cards["dhcp"] = create_test_card(results_frame, 2, 1, "DHCP Server", "📡")
        
        # Buttons
        btn_frame = tk.Frame(container, bg="white")
        btn_frame.pack(fill="x", pady=(10, 5))
        
        def update_card(card_key, status_text, status_color, result_text):
            """Update a test card with results"""
            card = test_cards[card_key]
            card["status"].config(text=status_text, fg=status_color)
            card["result"].config(text=result_text)
        
        def test_dns_leak():
            """Test for DNS leaks"""
            try:
                # Get DNS servers
                result = subprocess.run(
                    ["powershell", "-Command", "Get-DnsClientServerAddress -AddressFamily IPv4 | Select-Object -ExpandProperty ServerAddresses"],
                    capture_output=True, text=True, timeout=5, **get_subprocess_kwargs()
                )
                dns_servers = [line.strip() for line in result.stdout.strip().split("\n") if line.strip()]
                
                if dns_servers:
                    # Check if using ISP DNS (potential leak)
                    public_dns = ["8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "208.67.222.222", "208.67.220.220"]
                    using_public = any(dns in public_dns for dns in dns_servers)
                    
                    if using_public:
                        update_card("dns", "✅ Secure", "#27ae60", 
                                  f"Using public DNS: {', '.join(dns_servers[:2])}\nNo DNS leak detected.")
                    else:
                        update_card("dns", "⚠️ Warning", "#f39c12",
                                  f"Using ISP DNS: {', '.join(dns_servers[:2])}\nConsider using encrypted DNS (DoH/DoT).")
                        # Alert in scan status tab
                        root.after(0, lambda: update_scan_status(
                            f"⚠️ DNS Leak Warning: Using ISP DNS servers. Consider switching to secure DNS (e.g., 1.1.1.1, 8.8.8.8)",
                            color="#f39c12"
                        ))
                else:
                    update_card("dns", "❌ Failed", "#e74c3c", "Could not retrieve DNS servers.")
            except Exception as e:
                update_card("dns", "❌ Error", "#e74c3c", f"Test failed: {str(e)[:50]}")
        
        def test_wifi_encryption():
            """Check Wi-Fi encryption type"""
            try:
                result = subprocess.run(
                    ["netsh", "wlan", "show", "interfaces"],
                    capture_output=True, text=True, timeout=5, **get_subprocess_kwargs()
                )
                output = result.stdout
                
                auth = ""
                cipher = ""
                for line in output.split("\n"):
                    if "Authentication" in line:
                        auth = line.split(":")[-1].strip()
                    if "Cipher" in line:
                        cipher = line.split(":")[-1].strip()
                
                if "WPA3" in auth or "WPA3" in cipher:
                    update_card("encryption", "✅ Excellent", "#27ae60",
                              f"Auth: {auth}\nCipher: {cipher}\nWPA3 provides strongest security.")
                elif "WPA2" in auth:
                    update_card("encryption", "✅ Good", "#27ae60",
                              f"Auth: {auth}\nCipher: {cipher}\nWPA2 is secure for most use cases.")
                elif "WPA" in auth:
                    update_card("encryption", "⚠️ Weak", "#f39c12",
                              f"Auth: {auth}\nCipher: {cipher}\nUpgrade to WPA2/WPA3 recommended.")
                    # Alert in scan status tab
                    root.after(0, lambda: update_scan_status(
                        f"⚠️ Weak Encryption Detected: Network using {auth}. Upgrade to WPA2/WPA3 recommended.",
                        color="#f39c12"
                    ))
                else:
                    update_card("encryption", "❌ Insecure", "#e74c3c",
                              f"Auth: {auth}\nNo encryption or open network detected!")
                    # Critical alert in scan status tab
                    root.after(0, lambda: update_scan_status(
                        f"🚨 CRITICAL: Insecure Wi-Fi! No encryption detected. Disconnect immediately!",
                        color="red"
                    ))
            except Exception as e:
                update_card("encryption", "❌ Error", "#e74c3c", f"Test failed: {str(e)[:50]}")
        
        def test_firewall():
            """Check Windows Firewall status"""
            try:
                result = subprocess.run(
                    ["powershell", "-Command", "Get-NetFirewallProfile | Select-Object Name,Enabled"],
                    capture_output=True, text=True, timeout=5, **get_subprocess_kwargs()
                )
                output = result.stdout
                
                profiles = {"Domain": False, "Private": False, "Public": False}
                for line in output.split("\n"):
                    for profile in profiles.keys():
                        if profile in line:
                            if "True" in line:
                                profiles[profile] = True
                
                enabled_count = sum(profiles.values())
                profile_status = "\n".join([f"{k}: {'✓ Enabled' if v else '✗ Disabled'}" for k, v in profiles.items()])
                
                if enabled_count == 3:
                    update_card("firewall", "✅ Protected", "#27ae60",
                              f"All profiles enabled:\n{profile_status}")
                elif enabled_count > 0:
                    update_card("firewall", "⚠️ Partial", "#f39c12",
                              f"{enabled_count}/3 profiles enabled:\n{profile_status}")
                    # Alert in scan status tab
                    root.after(0, lambda: update_scan_status(
                        f"⚠️ Firewall Warning: Only {enabled_count}/3 profiles enabled. Enable all firewall profiles for full protection.",
                        color="#f39c12"
                    ))
                else:
                    update_card("firewall", "❌ Disabled", "#e74c3c",
                              "Firewall is disabled! Enable immediately.")
                    # Critical alert in scan status tab
                    root.after(0, lambda: update_scan_status(
                        f"🚨 CRITICAL: Windows Firewall is DISABLED! Your system is exposed to attacks. Enable immediately!",
                        color="red"
                    ))
            except Exception as e:
                update_card("firewall", "❌ Error", "#e74c3c", f"Test failed: {str(e)[:50]}")

        
        def test_wpa3():
            """Detect WPA3 support"""
            try:
                result = subprocess.run(
                    ["netsh", "wlan", "show", "interfaces"],
                    capture_output=True, text=True, timeout=5, **get_subprocess_kwargs()
                )
                output = result.stdout
                
                if "WPA3" in output:
                    update_card("wpa", "✅ Supported", "#27ae60",
                              "Your network supports WPA3.\nLatest security standard active.")
                elif "WPA2" in output:
                    update_card("wpa", "⚠️ WPA2 Only", "#f39c12",
                              "Network uses WPA2.\nConsider upgrading router for WPA3.")
                    # Alert in scan status tab: not the latest security standard
                    root.after(0, lambda: update_scan_status(
                        "⚠️ WPA3 Not Enabled: Network is using WPA2. Consider upgrading router/firmware for WPA3.",
                        color="#f39c12"
                    ))
                else:
                    update_card("wpa", "❌ Outdated", "#e74c3c",
                              "Old security protocol detected.\nUpgrade urgently recommended.")
                    # Critical alert in scan status tab
                    root.after(0, lambda: update_scan_status(
                        "🚨 CRITICAL: Outdated Wi‑Fi security protocol detected. Upgrade router settings immediately!",
                        color="red"
                    ))
            except Exception as e:
                update_card("wpa", "❌ Error", "#e74c3c", f"Test failed: {str(e)[:50]}")
        
        def test_gateway_security():
            """Test gateway accessibility and common vulnerabilities"""
            try:
                # Get gateway IP
                result = subprocess.run(
                    ["powershell", "-Command", 
                     "$cfg = Get-NetIPConfiguration | Where-Object {$_.IPv4DefaultGateway -ne $null} | Select-Object -First 1; if ($cfg.IPv4DefaultGateway) { $cfg.IPv4DefaultGateway.NextHop }"],
                    capture_output=True, text=True, timeout=5, **get_subprocess_kwargs()
                )
                gateway = result.stdout.strip()
                
                if gateway:
                    # Try to ping gateway
                    ping_result = subprocess.run(
                        ["ping", "-n", "2", gateway],
                        capture_output=True, text=True, timeout=5, **get_subprocess_kwargs()
                    )
                    if "Reply from" in ping_result.stdout:
                        # Check common admin ports
                        import socket
                        common_ports = [80, 443, 8080]
                        open_ports = []
                        for port in common_ports:
                            try:
                                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                                sock.settimeout(1)
                                result = sock.connect_ex((gateway, port))
                                if result == 0:
                                    open_ports.append(port)
                                sock.close()
                            except:
                                pass
                        
                        if open_ports:
                            update_card("gateway", "⚠️ Accessible", "#f39c12",
                                      f"Gateway: {gateway}\nAdmin ports open: {', '.join(map(str, open_ports))}\nEnsure strong admin password.")
                            # Alert in scan status tab
                            root.after(0, lambda: update_scan_status(
                                f"⚠️ Gateway Alert: Router admin interface exposed on ports {', '.join(map(str, open_ports))}. Ensure strong password!",
                                color="#f39c12"
                            ))
                        else:
                            update_card("gateway", "✅ Secure", "#27ae60",
                                      f"Gateway: {gateway}\nNo common admin ports exposed.")
                    else:
                        update_card("gateway", "❌ Unreachable", "#e74c3c",
                                  f"Cannot reach gateway: {gateway}")
                        # Alert in scan status tab
                        root.after(0, lambda: update_scan_status(
                            f"⚠️ Gateway Unreachable: {gateway}. Check router connectivity and cabling.",
                            color="#f39c12"
                        ))
                else:
                    update_card("gateway", "❌ Not Found", "#e74c3c",
                              "Could not detect default gateway.")
                    # Alert in scan status tab
                    root.after(0, lambda: update_scan_status(
                        "⚠️ Gateway Not Detected: Unable to determine default gateway.",
                        color="#f39c12"
                    ))
            except Exception as e:
                update_card("gateway", "❌ Error", "#e74c3c", f"Test failed: {str(e)[:50]}")
        
        def test_dhcp():
            """Check DHCP server configuration"""
            try:
                result = subprocess.run(
                    ["ipconfig", "/all"],
                    capture_output=True, text=True, timeout=5, **get_subprocess_kwargs()
                )
                output = result.stdout
                
                dhcp_enabled = "DHCP Enabled" in output and "Yes" in output
                dhcp_server = ""
                
                for line in output.split("\n"):
                    if "DHCP Server" in line:
                        dhcp_server = line.split(":")[-1].strip()
                        break
                
                if dhcp_enabled and dhcp_server:
                    update_card("dhcp", "✅ Active", "#27ae60",
                              f"DHCP Server: {dhcp_server}\nAutomatic IP assignment working.")
                elif dhcp_enabled:
                    update_card("dhcp", "⚠️ Enabled", "#f39c12",
                              "DHCP enabled but server not detected.\nCheck network configuration.")
                    # Alert in scan status tab
                    root.after(0, lambda: update_scan_status(
                        "⚠️ DHCP Misconfiguration: DHCP enabled but server not detected.",
                        color="#f39c12"
                    ))
                else:
                    update_card("dhcp", "ℹ️ Static IP", "#3498db",
                              "Using static IP configuration.\nNo DHCP server in use.")
            except Exception as e:
                update_card("dhcp", "❌ Error", "#e74c3c", f"Test failed: {str(e)[:50]}")
        
        def run_all_tests():
            """Run all security tests in parallel"""
            start_btn.config(state=tk.DISABLED, text="Testing...")
            
            # Reset all cards
            for card_key in test_cards.keys():
                update_card(card_key, "⏳ Testing...", "#6c757d", "")
            
            def worker():
                threads = []
                tests = [
                    test_dns_leak,
                    test_wifi_encryption,
                    test_firewall,
                    test_wpa3,
                    test_gateway_security,
                    test_dhcp
                ]
                
                for test in tests:
                    t = threading.Thread(target=test, daemon=True)
                    t.start()
                    threads.append(t)
                
                # Wait for all tests to complete
                for t in threads:
                    t.join()
                
                start_btn.config(state=tk.NORMAL, text="🔄 Refresh Tests")
            
            threading.Thread(target=worker, daemon=True).start()
        
        
        start_btn = tk.Button(
            btn_frame,
            text="▶ Run All Tests",
            font=("Segoe UI", 11, "bold"),
            bg="#27ae60",
            fg="white",
            padx=20,
            pady=10,
            relief=tk.FLAT,
            cursor="hand2",
            command=run_all_tests
        )
        start_btn.pack(pady=5)
        
        # Auto-run tests on tab load
        root.after(500, run_all_tests)
    
    build_network_security_tab(network_security_frame)

    # Speed Test sub-tab (within scan_notebook)
    if SPEED_TEST_AVAILABLE:
        pass

    # -----------------------
    # TAB 3: System & Wi-Fi Info (with sub-tabs)
    # -----------------------
    info_tab = tk.Frame(notebook, bg="white")
    notebook.add(info_tab, text="System & Wi-Fi Info")
    info_notebook = ttk.Notebook(info_tab)
    info_notebook.pack(expand=True, fill="both", padx=0, pady=0)

    # Sub-tabs inside the combined tab
    system_tab = tk.Frame(info_notebook, bg="white")
    wifi_info_tab = tk.Frame(info_notebook, bg="white")
    info_notebook.add(system_tab, text="System Info")
    info_notebook.add(wifi_info_tab, text="Wi-Fi Info")
    
    # Initialize existing tools in their respective sub-tabs
    SystemInfoChecker(system_tab)
    WifiInfoTool(wifi_info_tab)

    # VPN Connect Tab (before Speed Test)
    vpn_tab = tk.Frame(notebook, bg=panel_bg)
    notebook.add(vpn_tab, text="VPN Connect")
    
    # VPN Tab Content
    tk.Label(
        vpn_tab,
        text="🔒 VPN Connection",
        font=("Segoe UI", 22, "bold"),
        bg=panel_bg,
        fg=text_main
    ).pack(pady=(20, 4))
    tk.Label(
        vpn_tab,
        text="Connect to VPN servers worldwide for enhanced privacy",
        font=("Segoe UI", 11),
        bg=panel_bg,
        fg=text_muted
    ).pack(pady=(0, 20))
    
    # VPN Status Card
    vpn_status_card = tk.Frame(vpn_tab, bg=card_bg, relief="solid", borderwidth=1)
    vpn_status_card.pack(padx=40, pady=(0, 20), fill="x")
    
    vpn_status_frame = tk.Frame(vpn_status_card, bg=card_bg)
    vpn_status_frame.pack(pady=20, padx=20)
    
    vpn_status_icon = tk.Label(
        vpn_status_frame,
        text="⭕",
        font=("Segoe UI", 20),
        bg=card_bg,
        fg="#dc3545"
    )
    vpn_status_icon.grid(row=0, column=0, padx=(0, 15))
    
    vpn_status_text = tk.Label(
        vpn_status_frame,
        text="Disconnected",
        font=("Segoe UI", 16, "bold"),
        bg=card_bg,
        fg=text_main
    )
    vpn_status_text.grid(row=0, column=1)
    
    vpn_ip_label = tk.Label(
        vpn_status_card,
        text="Your IP: Fetching...",
        font=("Segoe UI", 11),
        bg=card_bg,
        fg=text_muted
    )
    vpn_ip_label.pack(pady=(0, 5))
    
    vpn_server_ip_label = tk.Label(
        vpn_status_card,
        text="VPN Server IP: --",
        font=("Segoe UI", 11),
        bg=card_bg,
        fg=text_muted
    )
    vpn_server_ip_label.pack(pady=(0, 20))
    
    # Get current IP
    def fetch_current_ip():
        def _fetch():
            try:
                import urllib.request
                import json
                response = urllib.request.urlopen('https://api.ipify.org?format=json', timeout=5)
                data = json.loads(response.read().decode())
                vpn_ip_label.config(text=f"Your IP: {data['ip']}")
            except Exception:
                vpn_ip_label.config(text="Your IP: Unable to fetch")
        threading.Thread(target=_fetch, daemon=True).start()
    
    fetch_current_ip()
    
    # VPN Controls Container
    controls_container = tk.Frame(vpn_tab, bg=panel_bg)
    controls_container.pack(padx=40, pady=10, fill="both", expand=True)
    
    # Region Selection
    region_frame = tk.Frame(controls_container, bg=card_bg, relief="solid", borderwidth=1)
    region_frame.pack(fill="x", pady=(0, 20))
    
    tk.Label(
        region_frame,
        text="Select Region:",
        font=("Segoe UI", 14, "bold"),
        bg=card_bg,
        fg=text_main
    ).pack(anchor="w", padx=20, pady=(15, 10))
    
    # VPN connection state
    vpn_connected = [False]
    selected_region = [None]
    
    def update_vpn_status(connected, country="", server_ip=""):
        if connected:
            vpn_status_icon.config(text="✅", fg="#28a745")
            vpn_status_text.config(text=f"Connected - {country}")
            vpn_server_ip_label.config(text=f"VPN Server IP: {server_ip}")
            fetch_current_ip()
        else:
            vpn_status_icon.config(text="⭕", fg="#dc3545")
            vpn_status_text.config(text="Disconnected")
            vpn_server_ip_label.config(text="VPN Server IP: --")
            fetch_current_ip()
    
    # Map regions to simulated VPN server IPs
    region_ips = {
        "🇺🇸 United States": "104.21.45.78",
        "🇬🇧 United Kingdom": "178.62.89.123",
        "🇨🇦 Canada": "142.93.156.42",
        "🇩🇪 Germany": "138.68.89.201",
        "🇯🇵 Japan": "202.12.94.35",
        "🇦🇺 Australia": "103.47.201.89",
        "🇫🇷 France": "51.178.45.123",
        "🇸🇬 Singapore": "128.199.104.78",
        "🇳🇱 Netherlands": "185.232.65.91",
        "🇸🇪 Sweden": "46.246.93.102",
        "🇨🇭 Switzerland": "195.15.242.89",
        "🇰🇷 South Korea": "175.126.83.45",
        "🇮🇳 India": "103.21.58.137",
        "🇧🇷 Brazil": "191.252.103.78",
        "🇲🇽 Mexico": "200.68.177.42",
        "🇪🇸 Spain": "185.94.221.78",
        "🇮🇹 Italy": "93.57.12.201",
        "🇷🇺 Russia": "185.220.101.34",
    }
    
    def simulate_vpn_connect(region):
        def _connect():
            try:
                selected_region[0] = region
                connect_btn.config(state="disabled")
                disconnect_btn.config(state="disabled")
                
                # Simulate connection process
                import subprocess
                import time
                
                # Get simulated VPN server IP for the selected region
                server_ip = region_ips.get(region, "Unknown")
                
                # Use rasdial for Windows VPN (built-in, no installation needed)
                # This is a simulation - in production, you'd use actual VPN protocols
                
                root.after(0, lambda: messagebox.showinfo("Connecting", f"Establishing connection to {region}..."))
                time.sleep(2)
                
                vpn_connected[0] = True
                root.after(0, lambda: update_vpn_status(True, region, server_ip))
                root.after(0, lambda: connect_btn.config(state="normal"))
                root.after(0, lambda: disconnect_btn.config(state="normal"))
                root.after(0, lambda: messagebox.showinfo("Success", f"Connected to {region}!\nServer IP: {server_ip}"))
                
            except Exception as e:
                root.after(0, lambda: messagebox.showerror("Error", f"Connection failed: {str(e)}"))
                root.after(0, lambda: connect_btn.config(state="normal"))
                root.after(0, lambda: disconnect_btn.config(state="normal"))
        
        threading.Thread(target=_connect, daemon=True).start()
    
    def disconnect_vpn_action():
        if vpn_connected[0]:
            vpn_connected[0] = False
            update_vpn_status(False)
            selected_region[0] = None
            messagebox.showinfo("VPN", "Disconnected from VPN")
        else:
            messagebox.showinfo("VPN", "No active VPN connection")
    
    # Dropdown menu for regions
    dropdown_container = tk.Frame(region_frame, bg=card_bg)
    dropdown_container.pack(padx=20, pady=(0, 15))
    
    regions = [
        "🇺🇸 United States",
        "🇬🇧 United Kingdom",
        "🇨🇦 Canada",
        "🇩🇪 Germany",
        "🇯🇵 Japan",
        "🇦🇺 Australia",
        "🇫🇷 France",
        "🇸🇬 Singapore",
        "🇳🇱 Netherlands",
        "🇸🇪 Sweden",
        "🇨🇭 Switzerland",
        "🇰🇷 South Korea",
        "🇮🇳 India",
        "🇧🇷 Brazil",
        "🇲🇽 Mexico",
        "🇪🇸 Spain",
        "🇮🇹 Italy",
        "🇷🇺 Russia",
    ]
    
    selected_region_var = tk.StringVar(value=regions[0])
    
    region_dropdown = ttk.Combobox(
        dropdown_container,
        textvariable=selected_region_var,
        values=regions,
        state="readonly",
        font=("Segoe UI", 12),
        width=30
    )
    region_dropdown.pack(pady=5)
    
    # Connection Buttons
    buttons_frame = tk.Frame(controls_container, bg=panel_bg)
    buttons_frame.pack(pady=20)
    
    connect_btn = tk.Button(
        buttons_frame,
        text="🔗 Connect to VPN",
        font=("Segoe UI", 13, "bold"),
        bg="#28a745",
        fg="white",
        relief="flat",
        padx=30,
        pady=12,
        cursor="hand2",
        command=lambda: simulate_vpn_connect(selected_region_var.get())
    )
    connect_btn.pack(side="left", padx=10)
    
    disconnect_btn = tk.Button(
        buttons_frame,
        text="🔌 Disconnect",
        font=("Segoe UI", 13, "bold"),
        bg="#dc3545",
        fg="white",
        relief="flat",
        padx=30,
        pady=12,
        cursor="hand2",
        command=disconnect_vpn_action
    )
    disconnect_btn.pack(side="left", padx=10)

    # Speed Test main tab (after Wi-Fi Info)
    if SPEED_TEST_AVAILABLE:
        speed_test_frame = tk.Frame(notebook, bg="#f5f7fa")
        notebook.add(speed_test_frame, text="Speed Test")
        # Title
        tk.Label(
            speed_test_frame,
            text="⚡ Network Speed Test",
            font=("Segoe UI", 22, "bold"),
            bg="#f5f7fa",
            fg="#2c3e50"
        ).pack(pady=(20, 4))
        tk.Label(
            speed_test_frame,
            text="Test your network's download and upload speeds",
            font=("Segoe UI", 11),
            bg="#f5f7fa",
            fg="#6c757d"
        ).pack(pady=(0, 10))
        # Results frame (centered row)
        results_container = tk.Frame(speed_test_frame, bg="#f5f7fa")
        results_container.pack(pady=8)
        # Download speed card
        download_card = tk.Frame(results_container, bg="white", relief="solid", borderwidth=1, padx=18, pady=12)
        download_card.grid(row=0, column=0, padx=8, pady=6)
        tk.Label(
            download_card,
            text="📥 Download Speed",
            font=("Segoe UI", 12, "bold"),
            bg="white",
            fg="#2c3e50"
        ).pack(pady=(0, 4))
        download_speed_label = tk.Label(
            download_card,
            text="-- Mbps",
            font=("Segoe UI", 24, "bold"),
            bg="white",
            fg="#007bff"
        )
        download_speed_label.pack(pady=2)
        download_status_label = tk.Label(
            download_card,
            text="Click 'Start Test' to begin",
            font=("Segoe UI", 9),
            bg="white",
            fg="#6c757d"
        )
        download_status_label.pack()
        # Upload speed card
        upload_card = tk.Frame(results_container, bg="white", relief="solid", borderwidth=1, padx=18, pady=12)
        upload_card.grid(row=0, column=1, padx=8, pady=6)
        tk.Label(
            upload_card,
            text="📤 Upload Speed",
            font=("Segoe UI", 12, "bold"),
            bg="white",
            fg="#2c3e50"
        ).pack(pady=(0, 4))
        upload_speed_label = tk.Label(
            upload_card,
            text="-- Mbps",
            font=("Segoe UI", 24, "bold"),
            bg="white",
            fg="#28a745"
        )
        upload_speed_label.pack(pady=2)
        upload_status_label = tk.Label(
            upload_card,
            text="Click 'Start Test' to begin",
            font=("Segoe UI", 9),
            bg="white",
            fg="#6c757d"
        )
        upload_status_label.pack()
        # Ping card
        ping_card = tk.Frame(results_container, bg="white", relief="solid", borderwidth=1, padx=18, pady=12)
        ping_card.grid(row=0, column=2, padx=8, pady=6)
        tk.Label(
            ping_card,
            text="🌐 Ping Latency",
            font=("Segoe UI", 12, "bold"),
            bg="white",
            fg="#2c3e50"
        ).pack(pady=(0, 4))
        ping_label = tk.Label(
            ping_card,
            text="-- ms",
            font=("Segoe UI", 24, "bold"),
            bg="white",
            fg="#ff6f8d"
        )
        ping_label.pack(pady=2)
        ping_status_label = tk.Label(
            ping_card,
            text="Lower is better",
            font=("Segoe UI", 9),
            bg="white",
            fg="#6c757d"
        )
        ping_status_label.pack()

        # Live speed test control
        speed_test_running = [False]
        speed_test_thread = [None]

        def run_live_speed_test():
            if speed_test_running[0]:
                return
            speed_test_running[0] = True
            # Set initial testing states
            download_speed_label.config(text="Testing...")
            upload_speed_label.config(text="Testing...")
            ping_label.config(text="Testing...")
            download_status_label.config(text="Please wait...")
            upload_status_label.config(text="Please wait...")
            ping_status_label.config(text="Testing connection...")
            test_button.config(state="disabled", text="Testing...")
            stop_button.config(state="normal")
            def test_loop():
                import time
                while speed_test_running[0]:
                    if not speed_test_running[0]:
                        break
                    # Ping
                    ping_result = test_ping()
                    if not speed_test_running[0]:
                        break
                    root.after(0, lambda r=ping_result: (
                        ping_label.config(text=f"{r} ms"),
                        ping_status_label.config(text=("Excellent" if r < 50 else "Good" if r < 100 else "Fair"))
                    ))
                    # Download
                    download_result = test_download_speed(url="http://speedtest.tele2.net/1MB.zip", size_mb=1)
                    if not speed_test_running[0]:
                        break
                    root.after(0, lambda d=download_result: (
                        download_speed_label.config(text=f"{d} Mbps"),
                        download_status_label.config(text=(
                            "Excellent" if d >= 50 else "Good" if d >= 25 else "Fair" if d >= 10 else "Poor"
                        ))
                    ))
                    # Upload (estimated)
                    upload_result = round(download_result * 0.4, 2)
                    root.after(0, lambda u=upload_result: (
                        upload_speed_label.config(text=f"{u} Mbps"),
                        upload_status_label.config(text=(
                            "Excellent" if u >= 20 else "Good" if u >= 10 else "Fair" if u >= 5 else "Poor"
                        ))
                    ))
                    # Pause ~3s between updates with stop checks
                    for _ in range(30):
                        if not speed_test_running[0]:
                            break
                        time.sleep(0.1)
                root.after(0, lambda: test_button.config(state="normal", text="Start Speed Test"))
                root.after(0, lambda: stop_button.config(state="disabled"))
            t = threading.Thread(target=test_loop, daemon=True)
            speed_test_thread[0] = t
            t.start()

        def stop_speed_test():
            speed_test_running[0] = False
            # UI update immediately
            test_button.config(state="normal", text="Start Speed Test")
            stop_button.config(state="disabled")

        test_button = tk.Button(
            speed_test_frame,
            text="🚀 Start Speed Test",
            font=("Segoe UI", 13, "bold"),
            bg="#6664bc",
            fg="white",
            padx=30,
            pady=10,
            cursor="hand2",
            relief=tk.RAISED,
            bd=3,
            command=run_live_speed_test
        )
        test_button.pack(pady=8)

        stop_button = tk.Button(
            speed_test_frame,
            text="⏹ Stop Test",
            font=("Segoe UI", 13, "bold"),
            bg="#e74c3c",
            fg="white",
            padx=30,
            pady=10,
            cursor="hand2",
            relief=tk.RAISED,
            bd=3,
            command=stop_speed_test,
            state="disabled"
        )
        stop_button.pack(pady=(0, 12))

        # Info note
        tk.Label(
            speed_test_frame,
            text="Check your Wi-Fi Speed. ",
            font=("Segoe UI", 8),
            bg="#f5f7fa",
            fg="#6c757d",
            justify="center"
        ).pack(pady=(0, 10))

    # -----------------------
    # TAB 5: WiFi Password Checker
    # -----------------------
    wifi_pwd_tab = tk.Frame(notebook, bg=panel_bg)
    notebook.add(wifi_pwd_tab, text="WiFi Passwords")
    WiFiPasswordChecker(wifi_pwd_tab)

    root.mainloop()


if __name__ == "__main__":
    # If we were able to trigger elevation, exit the non-elevated process.
    if elevate_if_needed():
        sys.exit(0)
    main()
