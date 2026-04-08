import tkinter as tk
from tkinter import ttk, messagebox, scrolledtext
import subprocess
import re
import threading
import sys
import ctypes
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

class SystemInfoChecker:
    def __init__(self, root):
        self.root = root
        self._debug_data = {}
        # Only set title and geometry if root is a Tk instance (not a Frame)
        if isinstance(root, tk.Tk):
            self.root.title("🖥️ System Information Tool")
            self.root.geometry("1200x800")
        # Unified light theme
        self.root.configure(bg='#f5f7fa')
        
        self.setup_ui()
        self.refresh_system_info()
    
    def setup_ui(self):
        # Top controls
        control_frame = tk.Frame(self.root, bg='#f5f7fa', height=60)
        control_frame.pack(fill='x', padx=10, pady=5)
        control_frame.pack_propagate(False)
        
        tk.Button(control_frame, text="🔄 Refresh System Info", command=self.refresh_system_info, 
              bg='#e0e0e0', fg='#2c3e50', font=('Segoe UI', 11, 'bold')).pack(side='left', padx=10, pady=15)
        tk.Button(control_frame, text="📋 Copy System Info", command=self.copy_system_info, 
              bg='#e0e0e0', fg='#2c3e50', font=('Segoe UI', 10, 'bold')).pack(side='left', padx=10, pady=15)
        tk.Button(control_frame, text="💾 Export Report", command=self.export_report, 
              bg='#e0e0e0', fg='#2c3e50', font=('Segoe UI', 10, 'bold')).pack(side='left', padx=10, pady=15)
        tk.Button(control_frame, text="🛠️ Debug Output  ", command=self.show_debug_output,
              bg="#e0e0e0", fg='#2c3e50', font=('Segoe UI', 10, 'bold')).pack(side='left', padx=10, pady=15)
        
        # Main content frame
        self.system_frame = tk.Frame(self.root, bg='#f5f7fa')
        self.system_frame.pack(fill='both', expand=True, padx=10, pady=10)
        self.create_system_tab()
    
    def create_system_tab(self):
        # System Overview Card
        overview_frame = tk.LabelFrame(self.system_frame, text="💻 System Overview", 
                          font=('Segoe UI', 12, 'bold'), fg='#6664bc', bg='#ffffff')
        overview_frame.pack(fill='x', padx=15, pady=10)
        
        self.system_overview = scrolledtext.ScrolledText(overview_frame, height=8, bg='#ffffff', 
                                fg='#2c3e50', font=('Consolas', 11))
        self.system_overview.pack(fill='both', expand=True, padx=10, pady=10)
        
        # Detailed Hardware Card
        hardware_frame = tk.LabelFrame(self.system_frame, text="⚙️ Hardware Details", 
                          font=('Segoe UI', 12, 'bold'), fg='#6664bc', bg='#ffffff')
        hardware_frame.pack(fill='both', expand=True, padx=15, pady=10)
        
        # Hardware treeview
        columns = ('Component', 'Details', 'Status')
        self.hardware_tree = ttk.Treeview(hardware_frame, columns=columns, show='headings', height=12)
        
        for col in columns:
            self.hardware_tree.heading(col, text=col)
            self.hardware_tree.column(col, width=200)
        
        self.hardware_tree.pack(fill='both', expand=True, padx=10, pady=10)
    
    def get_system_info(self):
        """Extract comprehensive system info using systeminfo command"""
        try:
            result = subprocess.run(['systeminfo'], capture_output=True, text=True, 
                                  encoding='utf-8', errors='ignore')
            output = result.stdout
            # Capture debug information
            try:
                self._debug_data['systeminfo'] = {
                    'command': 'systeminfo',
                    'returncode': result.returncode,
                    'stdout': output,
                    'stderr': result.stderr or ''
                }
            except Exception:
                pass
            
            info = {}
            
            # Extract key fields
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
                'Logon Server': r'Logon Server:\s*(.+?)(?:\r?\n|$)',
                'Hotfix ID': r'Hotfix\(s\):\s*((?:.+?(?:\r?\n))+?)(?:\r?\n\r?\n|$)',
                'Network Card': r'Network Card\(s\):\s*((?:.+?(?:\r?\n))+?)(?:\r?\n\r?\n|$)'
            }
            
            for key, pattern in patterns.items():
                match = re.search(pattern, output, re.DOTALL | re.IGNORECASE)
                info[key] = match.group(1).strip() if match else "N/A"
            
            # Parse memory separately if needed
            memory_match = re.search(r'Total Physical Memory:\s*([\d,]+)\s*(\w+)', output)
            if memory_match:
                info['RAM (Total)'] = f"{memory_match.group(1)} {memory_match.group(2)}"
            
            return info
            
        except Exception as e:
            try:
                self._debug_data['systeminfo'] = {
                    'command': 'systeminfo',
                    'returncode': None,
                    'stdout': '',
                    'stderr': str(e)
                }
            except Exception:
                pass
            return {'Error': str(e)}
    
    def refresh_system_info(self):
        """Refresh and display system information"""
        threading.Thread(target=self._refresh_system_info_thread, daemon=True).start()
    
    def _refresh_system_info_thread(self):
        info = self.get_system_info()
        
        # Build a user-friendly overview summary
        os_name = info.get('OS Name', 'N/A')
        os_ver = info.get('OS Version', 'N/A')
        mfr = info.get('System Manufacturer', 'N/A')
        model = info.get('System Model', 'N/A')
        sys_type = info.get('System Type', 'N/A')
        cpu_raw = info.get('Processor', 'N/A') or 'N/A'
        cpu_short = (cpu_raw.splitlines()[0] if isinstance(cpu_raw, str) else str(cpu_raw))[:90]
        ram_total = info.get('RAM (Total)', info.get('Total Physical Memory', 'N/A'))
        bios = info.get('BIOS Version', 'N/A')
        domain = info.get('Domain', 'N/A')
        logon = info.get('Logon Server', 'N/A')

        overview_text = f"""
    🟢 System Overview
    Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}

    Device : {mfr} {model} ({sys_type})
    OS     : {os_name} — {os_ver}
    CPU    : {cpu_short}
    RAM    : {ram_total}
    BIOS   : {bios}

    Network
    Domain       : {domain}
    Logon Server : {logon}

    Tips
    • Keep Windows and drivers up to date for best stability and security.
    • Consider restarting periodically to apply updates and refresh resources.
        """
        
        self.root.after(0, lambda: self.system_overview.delete(1.0, tk.END))
        self.root.after(0, lambda: self.system_overview.insert(1.0, overview_text))
        
        # Update hardware tree
        self.root.after(0, self._update_hardware_tree, info)
    
    def _update_hardware_tree(self, info):
        # Clear tree
        for item in self.hardware_tree.get_children():
            self.hardware_tree.delete(item)
        
        # Add hardware details
        hardware_data = [
            ('Operating System', info.get('OS Name', 'N/A'), '✅'),
            ('OS Version', info.get('OS Version', 'N/A'), '✅'),
            ('Processor', info.get('Processor', 'N/A')[:50], '✅'),
            ('RAM Total', info.get('RAM (Total)', 'N/A'), '✅'),
            ('System Model', info.get('System Model', 'N/A'), '✅'),
            ('BIOS Version', info.get('BIOS Version', 'N/A'), '✅'),
            ('Domain', info.get('Domain', 'N/A'), '✅'),
            ('Network Cards', info.get('Network Card', 'N/A')[:40], '✅')
        ]
        
        for component, details, status in hardware_data:
            self.hardware_tree.insert('', 'end', values=(component, details, status))
    
    def copy_system_info(self):
        """Copy system info to clipboard"""
        info = self.system_overview.get(1.0, tk.END)
        self.root.clipboard_clear()
        self.root.clipboard_append(info)
        messagebox.showinfo("Copied", "System info copied to clipboard!")
    
    def export_report(self):
        """Export system report as PDF, ask user for location"""
        from tkinter import filedialog
        try:
            default_name = f"system_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf"
            file_path = filedialog.asksaveasfilename(
                defaultextension=".pdf",
                filetypes=[("PDF files", "*.pdf")],
                initialfile=default_name,
                title="Save System Report as PDF"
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

            text = self.system_overview.get(1.0, tk.END)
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
            messagebox.showinfo("Exported", f"Report saved: {file_path}")
        except Exception as e:
            messagebox.showerror("Error", f"Could not save PDF:\n{e}")

    def show_debug_output(self):
        """Show raw debug output for System Info collection."""
        # Ensure we have some data; if not, try to fetch once
        if not self._debug_data.get('systeminfo'):
            try:
                _ = self.get_system_info()
            except Exception:
                pass

        # Build formatted text
        dbg = self._debug_data.get('systeminfo', {})
        timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        header = [
            f"Debug Output — System Info",
            f"Generated: {timestamp}",
            "",
            f"Command  : {dbg.get('command', 'systeminfo')}",
            f"Exit Code: {dbg.get('returncode', 'N/A')}",
            f"StdErr   : {('None' if not dbg.get('stderr') else 'Present')}",
            "",
            "===== STDOUT (raw systeminfo) =====",
            dbg.get('stdout', '') or '(no output)',
            "",
            "===== STDERR =====",
            dbg.get('stderr', '') or '(no errors)'
        ]
        text_content = "\n".join(header)

        # Create popup
        parent = self.root if isinstance(self.root, tk.Tk) else self.root.winfo_toplevel()
        top = tk.Toplevel(parent)
        top.title("System Info — Debug Output")
        top.configure(bg='#2d2d2d')
        top.geometry("900x600")

        # Try to apply icon if available
        def _resource_path(relative_path: str) -> str:
            import os
            base_path = os.path.dirname(os.path.abspath(__file__))
            return os.path.join(base_path, relative_path)
        try:
            top.iconbitmap(_resource_path('logo.ico'))
        except Exception:
            pass

        # Controls
        btn_frame = tk.Frame(top, bg='#2d2d2d')
        btn_frame.pack(fill='x', padx=8, pady=8)
        def _copy_all():
            try:
                top.clipboard_clear()
                top.clipboard_append(text_content)
                messagebox.showinfo("Copied", "Debug output copied to clipboard.")
            except Exception:
                pass
        tk.Button(btn_frame, text="Copy All", command=_copy_all, bg='#4488ff', fg='white', font=('Arial', 10, 'bold')).pack(side='left', padx=4)
        tk.Button(btn_frame, text="Close", command=top.destroy, bg='#555555', fg='white', font=('Arial', 10)).pack(side='right', padx=4)

        # Text area
        txt = scrolledtext.ScrolledText(top, bg='#1a1a1a', fg='#ffffff', font=('Consolas', 10))
        txt.pack(fill='both', expand=True, padx=8, pady=8)
        txt.insert('1.0', text_content)
        txt.configure(state='disabled')

def main():
    # Check and elevate to admin if needed
    if not is_admin():
        messagebox.showinfo("Administrator Required", 
                          "This tool requires administrator privileges.\nRelaunching with elevated rights...")
        if run_as_admin():
            sys.exit(0)
        else:
            messagebox.showerror("Error", "Failed to elevate privileges. Some features may not work.")
    
    root = tk.Tk()
    app = SystemInfoChecker(root)
    root.mainloop()

if __name__ == "__main__":
    main()
