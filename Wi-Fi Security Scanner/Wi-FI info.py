import tkinter as tk
from tkinter import ttk, messagebox, scrolledtext
import subprocess
import re
import threading
import sys
import ctypes
import os
from datetime import datetime

def is_admin():
    """Check if running with admin privileges"""
    try:
        return ctypes.windll.shell32.IsUserAnAdmin()
    except:
        return False

def run_as_admin():
    """Relaunch the script with admin privileges"""
    try:
        if sys.argv[0].endswith('.py'):
            params = ' '.join([f'"{arg}"' for arg in sys.argv])
            ctypes.windll.shell32.ShellExecuteW(
                None, "runas", sys.executable, params, None, 1)
            return True
    except Exception as e:
        print(f"Failed to elevate: {e}")
        return False
    return False

def run_command(cmd):
    """Run a command and return output string"""
    try:
        return subprocess.check_output(cmd, shell=True, text=True, encoding="utf-8", errors="ignore")
    except Exception as e:
        return f"Error: {e}"

def resource_path(relative_path: str) -> str:
    """Best-effort path resolver for bundled/static resources (e.g., logo.ico)."""
    base_path = getattr(sys, '_MEIPASS', os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(base_path, relative_path)

def parse_connected_network():
    """Parse 'netsh wlan show interfaces' to get active Wi-Fi connection details"""
    output = run_command("netsh wlan show interfaces")
    info = {}
    for line in output.splitlines():
        line = line.strip()
        if ':' in line:
            parts = line.split(':', 1)
            key = parts[0].strip()
            value = parts[1].strip() if len(parts) > 1 else ''
            
            if 'SSID' in key and 'BSSID' not in key:
                info['SSID'] = value
            elif 'BSSID' in key:
                info['BSSID'] = value
            elif 'Signal' in key:
                info['Signal'] = value
            elif 'Radio type' in key:
                info['Radio type'] = value
            elif 'Authentication' in key:
                info['Authentication'] = value
            elif 'Channel' in key:
                info['Channel'] = value
            elif 'Receive rate' in key:
                info['Receive rate'] = value
            elif 'Transmit rate' in key:
                info['Transmit rate'] = value
            elif 'Physical address' in key:
                info['Physical address'] = value
            elif 'State' in key:
                info['State'] = value
            elif 'Profile' in key:
                info['Profile'] = value
            elif 'Network type' in key:
                info['Network type'] = value
    return info

def parse_nearby_networks():
    """Parse 'netsh wlan show networks mode=bssid' for available Wi-Fi networks and BSSIDs"""
    output = run_command("netsh wlan show networks mode=bssid")
    networks = []
    ssid = None
    ssid_block = []
    for line in output.splitlines():
        if re.match(r"^\s*SSID \d+ : (.+)$", line):
            if ssid_block:
                networks.append(ssid_block)
                ssid_block = []
            ssid_block = [line.strip()]
        elif ssid_block or line.strip().startswith('BSSID'):
            ssid_block.append(line.strip())
    if ssid_block:
        networks.append(ssid_block)

    parsed = []
    for block in networks:
        netinfo = {"SSID": "", "BSSID": "", "Signal": "", "Auth": "", "Radio": "", "Channel": ""}
        for line in block:
            s = re.match(r"SSID \d+ : (.+)", line)
            if s:
                netinfo["SSID"] = s.group(1)
            if "BSSID" in line:
                bb = re.match(r"BSSID \d+ *: (.+)", line)
                if bb: netinfo["BSSID"] = bb.group(1)
            if "Signal" in line:
                sig = re.search(r"Signal\s*:\s*(\d+)%", line)
                if sig: netinfo["Signal"] = f"{sig.group(1)}%"
            if "Authentication" in line:
                auth = re.search(r"Authentication\s*:\s*(.+)", line)
                if auth: netinfo["Auth"] = auth.group(1)
            if "Radio type" in line:
                radio = re.search(r"Radio type\s*:\s*(.+)", line)
                if radio: netinfo["Radio"] = radio.group(1)
            if "Channel" in line:
                ch = re.search(r"Channel\s*:\s*(.+)", line)
                if ch: netinfo["Channel"] = ch.group(1)
        parsed.append(netinfo)
    return parsed

def parse_ipinfo():
    """Get current IP address of Wi-Fi adapter via ipconfig"""
    output = run_command('ipconfig /all')
    wifi_adapter, ip_addr = None, None
    lines = output.splitlines()
    for idx, line in enumerate(lines):
        if "Wireless LAN adapter Wi-Fi" in line or "Wireless LAN adapter WLAN" in line:
            wifi_adapter = lines[idx]
            for subline in lines[idx+1:]:
                if subline.strip() == "":
                    break
                match_ip = re.search(r"IPv4 Address.*?:\s*([\d\.]+)", subline)
                if match_ip:
                    ip_addr = match_ip.group(1)
                    break
    return ip_addr or "N/A"

def parse_system_info():
    """Get system information using systeminfo command"""
    output = run_command("systeminfo")
    info = {}
    patterns = {
        'OS Name': r'OS Name:\s*(.+?)(?:\r?\n|$)',
        'OS Version': r'OS Version:\s*(.+?)(?:\r?\n|$)',
        'System Manufacturer': r'System Manufacturer:\s*(.+?)(?:\r?\n|$)',
        'System Model': r'System Model:\s*(.+?)(?:\r?\n|$)',
        'System Type': r'System Type:\s*(.+?)(?:\r?\n|$)',
        'Processor': r'Processor\(s\):\s*(.+?)(?:\r?\n|$)',
        'BIOS Version': r'BIOS Version:\s*(.+?)(?:\r?\n|$)',
        'Total Physical Memory': r'Total Physical Memory:\s*(.+?)(?:\r?\n|$)',
        'Available Physical Memory': r'Available Physical Memory:\s*(.+?)(?:\r?\n|$)',
        'Domain': r'Domain:\s*(.+?)(?:\r?\n|$)',
        'Logon Server': r'Logon Server:\s*(.+?)(?:\r?\n|$)'
    }
    for key, pattern in patterns.items():
        match = re.search(pattern, output, re.IGNORECASE)
        info[key] = match.group(1).strip() if match else "N/A"
    return info

def format_system_info(info):
    """Format system information for display"""
    return f"""🖥️ SYSTEM INFORMATION
Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}

💻 BASIC INFO:
• OS: {info.get('OS Name', 'N/A')}
• Version: {info.get('OS Version', 'N/A')}
• Manufacturer: {info.get('System Manufacturer', 'N/A')}
• Model: {info.get('System Model', 'N/A')}
• Type: {info.get('System Type', 'N/A')}

🧠 HARDWARE:
• CPU: {info.get('Processor', 'N/A')}
• RAM Total: {info.get('Total Physical Memory', 'N/A')}
• RAM Available: {info.get('Available Physical Memory', 'N/A')}
• BIOS: {info.get('BIOS Version', 'N/A')}

🌐 NETWORK:
• Domain: {info.get('Domain', 'N/A')}
• Logon Server: {info.get('Logon Server', 'N/A')}
"""

class WifiInfoTool:
    def __init__(self, root):
        self.root = root
        # Only set title and geometry if root is a Tk instance (not a Frame)
        if isinstance(root, tk.Tk):
            self.root.title("📶 Wi-Fi Information Tool")
            self.root.geometry("900x500")
        # Unified light theme
        self.root.configure(bg='#f5f7fa')
        self.setup_ui()
        self.refresh_wifi_info()

    def setup_ui(self):
        top = tk.Frame(self.root, bg="#f5f7fa", height=52)
        top.pack(fill="x", pady=8, padx=12)
        top.pack_propagate(False)
        tk.Button(top, text="🔄 Refresh Wi-Fi Info", bg="#e0e0e0", fg="#2c3e50",
              font=('Segoe UI', 11, 'bold'), command=self.refresh_wifi_info).pack(side='left', padx=10, pady=10)
        tk.Button(top, text="📋 Copy Info", bg="#e0e0e0", fg="#2c3e50",
              font=('Segoe UI', 10, 'bold'), command=self.copy_wifi_info).pack(side='left', padx=10, pady=10)
        tk.Button(top, text="💾 Export Report", bg="#e0e0e0", fg="#2c3e50",
              font=('Segoe UI', 10, 'bold'), command=self.export_report).pack(side='left', padx=10, pady=10)
        tk.Button(top, text="🐞 Debug Output", bg="#e0e0e0", fg="#2c3e50",
              font=('Segoe UI', 10, 'bold'), command=self.show_debug_output).pack(side='left', padx=10, pady=10)

        # Main content area
        main = tk.Frame(self.root, bg='#f5f7fa')
        main.pack(fill='both', expand=True, padx=12, pady=6)

        # Connected Wi-Fi info
        connected_frame = tk.LabelFrame(main, text="📡 Connected Wi-Fi Network",
                font=('Segoe UI', 12, 'bold'), fg='#6664bc', bg='#ffffff')
        connected_frame.pack(fill="both", expand=True, padx=12, pady=12)

        self.connected_text = scrolledtext.ScrolledText(connected_frame, height=20,
                bg='#ffffff', fg='#2c3e50', font=('Consolas', 12), state=tk.DISABLED)
        self.connected_text.pack(fill='both', expand=True, padx=10, pady=10)

    def format_connected_network(self, current_info, ip):
        """Format connected network information"""
        ssid = current_info.get('SSID','N/A')
        lines = [
            f"Report Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            "",
            "═" * 60,
            f"📶 Wi-Fi Network Name (SSID): {ssid}",
            "═" * 60,
            "",
            f"State       : {current_info.get('State','N/A')}",
            f"BSSID       : {current_info.get('BSSID','N/A')}",
            f"Channel     : {current_info.get('Channel','N/A')}",
            f"Signal      : {current_info.get('Signal','N/A')}",
            f"Radio Type  : {current_info.get('Radio type','N/A')}",
            f"Authentication: {current_info.get('Authentication','N/A')}",
            f"Profile     : {current_info.get('Profile','N/A')}",
            f"IP Address  : {ip}",
            f"Physical MAC: {current_info.get('Physical address', 'N/A')}",
            "",
            f"Receive Rate: {current_info.get('Receive rate','N/A')}",
            f"Transmit Rate: {current_info.get('Transmit rate','N/A')}",
            f"Network Type: {current_info.get('Network type','N/A')}"
        ]
        return '\n'.join(lines)

    def show_debug_output(self):
        """Show raw outputs from netsh/ipconfig for troubleshooting parsing issues."""
        raw1 = run_command("netsh wlan show interfaces")
        raw2 = run_command("netsh wlan show networks mode=bssid")
        raw3 = run_command("ipconfig /all")

        win = tk.Toplevel(self.root)
        win.title("Wi‑Fi Debug Output")
        win.geometry("900x600")
        try:
            icon_path = resource_path("logo.ico")
            if os.path.exists(icon_path):
                win.iconbitmap(icon_path)
        except Exception:
            pass

        txt = scrolledtext.ScrolledText(win, font=("Consolas", 10))
        txt.pack(expand=True, fill='both')
        txt.insert(tk.END, "===== netsh wlan show interfaces =====\n\n")
        txt.insert(tk.END, raw1 if isinstance(raw1, str) else str(raw1))
        txt.insert(tk.END, "\n\n===== netsh wlan show networks mode=bssid =====\n\n")
        txt.insert(tk.END, raw2 if isinstance(raw2, str) else str(raw2))
        txt.insert(tk.END, "\n\n===== ipconfig /all =====\n\n")
        txt.insert(tk.END, raw3 if isinstance(raw3, str) else str(raw3))
        txt.configure(state=tk.DISABLED)

    def refresh_wifi_info(self):
        threading.Thread(target=self._refresh_wifi_thread, daemon=True).start()

    def _refresh_wifi_thread(self):
        # Get connected network info
        current_info = parse_connected_network()
        ip_addr = parse_ipinfo()
        report = self.format_connected_network(current_info, ip_addr)
        self.root.after(0, self.connected_text.configure, {"state": tk.NORMAL})
        self.root.after(0, self.connected_text.delete, 1.0, tk.END)
        self.root.after(0, self.connected_text.insert, tk.END, report)
        self.root.after(0, self.connected_text.configure, {"state": tk.DISABLED})

        # Save info for copy/export
        self.current_text_report = report

    def copy_wifi_info(self):
        """Copy WiFi info to clipboard"""
        out = self.current_text_report
        self.root.clipboard_clear()
        self.root.clipboard_append(out)
        messagebox.showinfo("Copied", "Wi-Fi info copied to clipboard!")

    def export_report(self):
        """Export WiFi info as PDF, ask user for location"""
        from tkinter import filedialog
        try:
            default_name = f"wifi_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf"
            file_path = filedialog.asksaveasfilename(
                defaultextension=".pdf",
                filetypes=[("PDF files", "*.pdf")],
                initialfile=default_name,
                title="Save Wi-Fi Report as PDF"
            )
            if not file_path:
                return
            import reportlab
            from reportlab.lib.pagesizes import letter
            from reportlab.pdfgen import canvas
            from reportlab.lib.utils import ImageReader
            import os, tempfile

            def resource_path(relative_path: str) -> str:
                base_path = os.path.dirname(os.path.abspath(__file__))
                return os.path.join(base_path, relative_path)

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

            text = self.current_text_report
            c = canvas.Canvas(file_path, pagesize=letter)
            width, height = letter
            draw_watermark(c, width, height)
            y = height - 40
            for line in text.splitlines():
                c.drawString(40, y, line)
                y -= 15
                if y < 40:
                    c.showPage()
                    draw_watermark(c, width, height)
                    y = height - 40
            c.save()
            messagebox.showinfo("Exported", f"Wi-Fi report saved: {file_path}")
        except Exception as e:
            messagebox.showerror("Error", f"Could not save PDF:\n{e}")

def main():
    # Check for admin privileges
    if not is_admin():
        response = messagebox.askyesno(
            "Admin Required",
            "This application requires administrator privileges for full functionality.\n\nDo you want to restart with admin privileges?"
        )
        if response:
            if run_as_admin():
                sys.exit(0)
    
    root = tk.Tk()
    app = WifiInfoTool(root)
    root.mainloop()

if __name__ == "__main__":
    main()
