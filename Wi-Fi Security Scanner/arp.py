import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox, filedialog
import subprocess
import re
from datetime import datetime
from collections import defaultdict
import threading
import csv

class ARPSpoofDetector:
    def __init__(self, root):
        self.root = root
        # Only set title and geometry if root is a Tk instance (not a Frame)
        if isinstance(root, tk.Tk):
            self.root.title("ARP Spoofing Detector - Windows 11")
            self.root.geometry("1000x700")
        self.root.configure(bg="#f0f0f0")
        
        self.scanning = False
        self.arp_data = []
        self.scan_thread = None
        # Historical mapping for change detection
        self.ip_mac_history = {}
        self.changed_mappings = set()
        
        # Callback for external status updates
        self.status_callback = None
        
        # Configure style
        self.style = ttk.Style()
        self.style.theme_use('clam')
        
        # Configure colors
        self.style.configure('TFrame', background='#f0f0f0')
        self.style.configure('Card.TFrame', background='white', relief='solid', borderwidth=1)
        self.style.configure('TLabel', background='white', font=('Segoe UI', 10))
        self.style.configure('Title.TLabel', font=('Segoe UI', 16, 'bold'), background='#f0f0f0')
        self.style.configure('Stat.TLabel', font=('Segoe UI', 24, 'bold'), background='white')
        self.style.configure('StatLabel.TLabel', font=('Segoe UI', 9), foreground='#666', background='white')
        
        self.create_widgets()
        self.add_log("System initialized. Ready to scan ARP cache.", "INFO")
    
    def set_status_callback(self, callback):
        """Set callback function to update external status display"""
        self.status_callback = callback
        
    def create_widgets(self):
        # Main container with padding
        main_frame = ttk.Frame(self.root, padding="20")
        main_frame.pack(fill=tk.BOTH, expand=True)
        
        # Title
        title_label = ttk.Label(main_frame, text="🛡️ ARP Spoofing Detector", style='Title.TLabel')
        title_label.pack(anchor=tk.W, pady=(0, 5))
        
        subtitle_label = ttk.Label(main_frame, 
                                   text="Real-time Monitoring",
                                   style='TLabel', background='#f0f0f0', font=('Segoe UI', 9))
        subtitle_label.pack(anchor=tk.W, pady=(0, 20))
        
        # Status and Controls Card
        control_card = ttk.Frame(main_frame, style='Card.TFrame', padding="20")
        control_card.pack(fill=tk.X, pady=(0, 15))
        
        # Status badge
        self.status_frame = tk.Frame(control_card, bg='#d4edda', bd=1, relief=tk.SOLID)
        self.status_frame.pack(anchor=tk.W, pady=(0, 15))
        self.status_label = tk.Label(self.status_frame, text="● System Ready", 
                                     bg='#d4edda', fg='#155724', font=('Segoe UI', 10, 'bold'),
                                     padx=12, pady=6)
        self.status_label.pack()
        
        # Control buttons
        button_frame = ttk.Frame(control_card, style='Card.TFrame')
        button_frame.pack(fill=tk.X, pady=(0, 15))
        
        export_btn = tk.Button(button_frame, text="Export Results", command=self.export_results,
                              bg='#e0e0e0', fg='#333', font=('Segoe UI', 10),
                              padx=20, pady=8, relief=tk.FLAT, cursor='hand2',
                              activebackground='#d0d0d0')
        export_btn.pack(side=tk.LEFT)
        
        # Statistics
        stats_frame = ttk.Frame(control_card, style='Card.TFrame')
        stats_frame.pack(fill=tk.X)
        
        # Total Entries
        stat1 = ttk.Frame(stats_frame, style='Card.TFrame', relief=tk.SOLID, borderwidth=1, padding="15")
        stat1.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(0, 10))
        ttk.Label(stat1, text="TOTAL ENTRIES", style='StatLabel.TLabel').pack(anchor=tk.W)
        self.total_label = ttk.Label(stat1, text="0", style='Stat.TLabel', foreground='#21808d')
        self.total_label.pack(anchor=tk.W)
        
        # Duplicate MACs
        stat2 = ttk.Frame(stats_frame, style='Card.TFrame', relief=tk.SOLID, borderwidth=1, padding="15")
        stat2.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(0, 10))
        ttk.Label(stat2, text="DUPLICATE MACS", style='StatLabel.TLabel').pack(anchor=tk.W)
        self.duplicate_label = ttk.Label(stat2, text="0", style='Stat.TLabel', foreground='#c0152f')
        self.duplicate_label.pack(anchor=tk.W)
        
        # Last Scan
        stat3 = ttk.Frame(stats_frame, style='Card.TFrame', relief=tk.SOLID, borderwidth=1, padding="15")
        stat3.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        ttk.Label(stat3, text="LAST SCAN", style='StatLabel.TLabel').pack(anchor=tk.W)
        self.lastscan_label = ttk.Label(stat3, text="Never", style='TLabel', font=('Segoe UI', 11, 'bold'))
        self.lastscan_label.pack(anchor=tk.W)

        # Changed mappings
        stat4 = ttk.Frame(stats_frame, style='Card.TFrame', relief=tk.SOLID, borderwidth=1, padding="15")
        stat4.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(10,0))
        ttk.Label(stat4, text="CHANGED IP->MAC", style='StatLabel.TLabel').pack(anchor=tk.W)
        self.changed_label = ttk.Label(stat4, text="0", style='Stat.TLabel', foreground='#a84b2f')
        self.changed_label.pack(anchor=tk.W)
        
        # Alert container
        self.alert_frame = ttk.Frame(main_frame)
        self.alert_frame.pack(fill=tk.X, pady=(0, 15))
        
        # ARP Table Card
        table_card = ttk.Frame(main_frame, style='Card.TFrame', padding="20")
        table_card.pack(fill=tk.BOTH, expand=True, pady=(0, 15))
        
        ttk.Label(table_card, text="ARP Cache Table", font=('Segoe UI', 12, 'bold')).pack(anchor=tk.W, pady=(0, 10))
        
        # Treeview for ARP table
        tree_frame = ttk.Frame(table_card, style='Card.TFrame')
        tree_frame.pack(fill=tk.BOTH, expand=True)
        
        # Scrollbars
        tree_scroll_y = ttk.Scrollbar(tree_frame, orient=tk.VERTICAL)
        tree_scroll_x = ttk.Scrollbar(tree_frame, orient=tk.HORIZONTAL)
        
        self.tree = ttk.Treeview(tree_frame, columns=('IP', 'MAC', 'Type', 'Status'),
                                show='headings', yscrollcommand=tree_scroll_y.set,
                                xscrollcommand=tree_scroll_x.set, height=10)
        
        tree_scroll_y.config(command=self.tree.yview)
        tree_scroll_x.config(command=self.tree.xview)
        tree_scroll_y.pack(side=tk.RIGHT, fill=tk.Y)
        tree_scroll_x.pack(side=tk.BOTTOM, fill=tk.X)
        
        self.tree.heading('IP', text='IP Address')
        self.tree.heading('MAC', text='MAC Address')
        self.tree.heading('Type', text='Type')
        self.tree.heading('Status', text='Status')
        
        self.tree.column('IP', width=150)
        self.tree.column('MAC', width=200)
        self.tree.column('Type', width=100)
        self.tree.column('Status', width=150)
        
        # Configure tags for row colors
        self.tree.tag_configure('duplicate', background='#f8d7da')
        self.tree.tag_configure('normal', background='white')
        
        self.tree.pack(fill=tk.BOTH, expand=True)
        
        # Activity Log Card
        log_card = ttk.Frame(main_frame, style='Card.TFrame', padding="20")
        log_card.pack(fill=tk.BOTH, expand=True)
        
        ttk.Label(log_card, text="Activity Log", font=('Segoe UI', 12, 'bold')).pack(anchor=tk.W, pady=(0, 10))
        
        self.log_text = scrolledtext.ScrolledText(log_card, height=8, font=('Consolas', 9),
                                                  bg='#f8f9fa', fg='#333', relief=tk.SOLID, borderwidth=1)
        self.log_text.pack(fill=tk.BOTH, expand=True)
        
    def add_log(self, message, level="INFO"):
        timestamp = datetime.now().strftime("%H:%M:%S")
        log_entry = f"[{timestamp}] [{level}] {message}\n"
        
        self.log_text.insert(tk.END, log_entry)
        
        # Color coding
        if level == "ERROR":
            self.log_text.tag_add("error", f"end-{len(log_entry)+1}c", "end-1c")
            self.log_text.tag_config("error", foreground="#c0152f")
        elif level == "WARNING":
            self.log_text.tag_add("warning", f"end-{len(log_entry)+1}c", "end-1c")
            self.log_text.tag_config("warning", foreground="#a84b2f")
        elif level == "SUCCESS":
            self.log_text.tag_add("success", f"end-{len(log_entry)+1}c", "end-1c")
            self.log_text.tag_config("success", foreground="#21808d")
            
        self.log_text.see(tk.END)
        
    def update_status(self, status_type, message):
        colors = {
            'safe': ('#d4edda', '#155724'),
            'warning': ('#fff3cd', '#856404'),
            'danger': ('#f8d7da', '#721c24')
        }
        bg, fg = colors.get(status_type, colors['safe'])
        self.status_frame.config(bg=bg)
        self.status_label.config(text=f"● {message}", bg=bg, fg=fg)
        
    def toggle_scan(self):
        if self.scanning:
            self.scanning = False
            self.update_status('safe', 'Scan Stopped')
            self.add_log("Continuous scanning stopped", "WARNING")
        else:
            self.scanning = True
            self.update_status('warning', 'Scanning...')
            self.add_log("Starting ARP cache scan...", "INFO")
            # Start scanning in a separate thread
            self.scan_thread = threading.Thread(target=self.perform_scan, daemon=True)
            self.scan_thread.start()
            
    def perform_scan(self):
        while self.scanning:
            try:
                # Execute arp -a command (shell=False with list form is correct)
                result = subprocess.run(['arp', '-a'], capture_output=True, text=True, shell=False)
                
                if result.returncode == 0:
                    self.parse_arp_output(result.stdout)
                else:
                    self.add_log(f"Error executing arp command: {result.stderr}", "ERROR")
                    self.update_status('danger', 'Scan Error')
                    
            except Exception as e:
                self.add_log(f"Exception during scan: {str(e)}", "ERROR")
                self.update_status('danger', 'Scan Error')
                # Write to a persistent error log
                try:
                    with open('arp_error_log.txt', 'a', encoding='utf-8') as logf:
                        logf.write(f"{datetime.now().isoformat()} perform_scan exception: {e}\n")
                except Exception:
                    pass
                
            # Wait 3 seconds before next scan
            for _ in range(30):  # Check every 0.1s for 3 seconds
                if not self.scanning:
                    return
                threading.Event().wait(0.1)
                
    def parse_arp_output(self, output):
        """Parse the output of arp -a command on Windows"""
        entries = []
        
        # Windows arp -a format:
        # Interface: 192.168.1.5 --- 0xb
        #   Internet Address      Physical Address      Type
        #   192.168.1.1           a8-5e-45-c1-23-4f     dynamic
        
        lines = output.split('\n')
        for line in lines:
            # Match IP and MAC address patterns
            match = re.search(r'(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F]{2}[-:][0-9a-fA-F]{2}[-:][0-9a-fA-F]{2}[-:][0-9a-fA-F]{2}[-:][0-9a-fA-F]{2}[-:][0-9a-fA-F]{2})\s+(\w+)', line)
            if match:
                ip = match.group(1)
                mac = match.group(2).lower()
                entry_type = match.group(3).lower()
                entries.append({'ip': ip, 'mac': mac, 'type': entry_type})
                
        self.arp_data = entries
        
        # Detect duplicate MACs (same MAC for different IPs)
        mac_to_ips = defaultdict(list)
        for entry in entries:
            mac_to_ips[entry['mac']].append(entry['ip'])
            
        # Ignore broadcast, multicast and placeholder MACs to reduce false positives
        def is_ignorable_mac(mac: str) -> bool:
            m = mac.lower()
            return (
                m == 'ff-ff-ff-ff-ff-ff' or
                m.startswith('01-00-5e-') or  # IPv4 multicast
                m.startswith('33-33-') or     # IPv6 multicast patterns (if any appear)
                m.startswith('00-00-00-')     # Placeholder / invalid
            )

        raw_duplicates = {mac: ips for mac, ips in mac_to_ips.items() if len(ips) > 1}
        duplicate_macs = {mac: ips for mac, ips in raw_duplicates.items() if not is_ignorable_mac(mac)}

        # Track IP->MAC changes compared to history (excluding ignorable MACs)
        for entry in entries:
            ip = entry['ip']
            mac = entry['mac']
            if is_ignorable_mac(mac):
                continue
            old_mac = self.ip_mac_history.get(ip)
            if old_mac and old_mac != mac:
                self.changed_mappings.add(ip)
            self.ip_mac_history[ip] = mac
        
        # Update UI in main thread
        self.root.after(0, self.update_ui, entries, duplicate_macs)
        
    def update_ui(self, entries, duplicate_macs):
        # Update statistics
        self.total_label.config(text=str(len(entries)))
        self.duplicate_label.config(text=str(len(duplicate_macs)))
        self.lastscan_label.config(text=datetime.now().strftime("%H:%M:%S"))
        self.changed_label.config(text=str(len(self.changed_mappings)))
        
        # Clear and update table
        for item in self.tree.get_children():
            self.tree.delete(item)
            
        for entry in entries:
            is_duplicate = entry['mac'] in duplicate_macs
            status = "DUPLICATE!" if is_duplicate else entry['type'].upper()
            tag = 'duplicate' if is_duplicate else 'normal'
            
            self.tree.insert('', tk.END, values=(
                entry['ip'],
                entry['mac'].upper(),
                entry['type'].upper(),
                status
            ), tags=(tag,))
            
        # Update alerts
        self.update_alerts(duplicate_macs)
        
        # Always update external status callback on every scan
        if self.status_callback:
            if duplicate_macs or self.changed_mappings:
                threat_msg = f"⚠️ ARP THREAT DETECTED! "
                if duplicate_macs:
                    threat_msg += f"{len(duplicate_macs)} Duplicate MAC(s). "
                if self.changed_mappings:
                    threat_msg += f"{len(self.changed_mappings)} IP->MAC Change(s)."
                self.status_callback(threat_msg, "#c0152f", len(entries))
            else:
                self.status_callback("✓ Network Secure - No ATTACKS detected", "#27ae60", len(entries))
        
        # Log results
        if duplicate_macs or self.changed_mappings:
            if duplicate_macs:
                for mac, ips in duplicate_macs.items():
                    self.add_log(f"⚠️ DUPLICATE MAC (Filtered): {mac.upper()} on IPs: {', '.join(ips)}", "WARNING")
            if self.changed_mappings:
                self.add_log(f"⚠️ IP->MAC CHANGES detected for {len(self.changed_mappings)} IP(s): {', '.join(sorted(self.changed_mappings))}", "WARNING")
            self.update_status('danger', f'{len(duplicate_macs)} Duplicates / {len(self.changed_mappings)} Changes')
        else:
            self.add_log("✓ Scan complete. No ATTACKS detected.", "SUCCESS")
            self.update_status('safe', 'Network Secure')
            
    def update_alerts(self, duplicate_macs):
        # Clear existing alerts
        for widget in self.alert_frame.winfo_children():
            widget.destroy()
            
        if duplicate_macs or self.changed_mappings:
            alert = tk.Frame(self.alert_frame, bg='#f8d7da', bd=1, relief=tk.SOLID)
            alert.pack(fill=tk.X, pady=5)
            
            alert_content = tk.Frame(alert, bg='#f8d7da')
            alert_content.pack(fill=tk.X, padx=15, pady=12)
            
            icon_label = tk.Label(alert_content, text="⚠️", bg='#f8d7da', 
                                 font=('Segoe UI', 16), fg='#721c24')
            icon_label.pack(side=tk.LEFT, padx=(0, 10))
            
            text_frame = tk.Frame(alert_content, bg='#f8d7da')
            text_frame.pack(side=tk.LEFT, fill=tk.X, expand=True)
            
            title = tk.Label(text_frame, text="Potential  Anomalies", 
                           bg='#f8d7da', fg='#721c24', font=('Segoe UI', 11, 'bold'))
            title.pack(anchor=tk.W)
            
            desc_parts = []
            if duplicate_macs:
                desc_parts.append(f"{len(duplicate_macs)} duplicate MAC(s) (broadcast/multicast filtered).")
            if self.changed_mappings:
                desc_parts.append(f"{len(self.changed_mappings)} IP->MAC change(s) since start.")
            if not desc_parts:
                desc_parts.append("No anomalies.")
            desc = tk.Label(text_frame,
                          text=" ".join(desc_parts)+" These may indicate spoofing if unexpected; verify against known device list.",
                          bg='#f8d7da', fg='#721c24', font=('Segoe UI', 9), wraplength=700, justify=tk.LEFT)
            desc.pack(anchor=tk.W)
            
    def clear_logs(self):
        self.log_text.delete('1.0', tk.END)
        self.add_log("Logs cleared by user", "INFO")
        
    def export_results(self):
        if not self.arp_data:
            messagebox.showwarning("No Data", "No data to export. Please run a scan first.")
            return
        from tkinter import filedialog
        from datetime import datetime
        filename = filedialog.asksaveasfilename(
            defaultextension=".pdf",
            filetypes=[("PDF files", "*.pdf")],
            initialfile=f"arp-scan-{datetime.now().strftime('%Y%m%d-%H%M%S')}.pdf"
        )
        if filename:
            try:
                try:
                    from reportlab.lib.pagesizes import letter
                    from reportlab.pdfgen import canvas
                except ImportError:
                    messagebox.showerror("Missing Dependency", "The 'reportlab' package is required to export as PDF. Please install it with 'pip install reportlab'.")
                    return
                c = canvas.Canvas(filename, pagesize=letter)
                width, height = letter
                y = height - 40
                c.setFont("Helvetica-Bold", 14)
                c.drawString(40, y, "ARP Scan Results")
                y -= 30
                c.setFont("Helvetica-Bold", 11)
                c.drawString(40, y, "IP Address")
                c.drawString(180, y, "MAC Address")
                c.drawString(340, y, "Type")
                y -= 18
                c.setFont("Helvetica", 10)
                for entry in self.arp_data:
                    c.drawString(40, y, entry['ip'])
                    c.drawString(180, y, entry['mac'].upper())
                    c.drawString(340, y, entry['type'].upper())
                    y -= 15
                    if y < 40:
                        c.showPage()
                        y = height - 40
                        c.setFont("Helvetica-Bold", 11)
                        c.drawString(40, y, "IP Address")
                        c.drawString(180, y, "MAC Address")
                        c.drawString(340, y, "Type")
                        y -= 18
                        c.setFont("Helvetica", 10)
                c.save()
                self.add_log(f"Results exported to {filename}", "SUCCESS")
                messagebox.showinfo("Export Successful", f"Results exported to:\n{filename}")
            except Exception as e:
                self.add_log(f"Export failed: {str(e)}", "ERROR")
                messagebox.showerror("Export Failed", f"Failed to export results as PDF:\n{str(e)}")

if __name__ == "__main__":
    root = tk.Tk()
    app = ARPSpoofDetector(root)
    root.mainloop()
