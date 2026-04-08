import tkinter as tk
from tkinter import ttk, messagebox, scrolledtext
import subprocess
import threading
from datetime import datetime


class WiFiPasswordChecker:
    def __init__(self, root):
        self.root = root
        # Only set title and geometry if root is a Tk instance (not a Frame)
        if isinstance(root, tk.Tk):
            self.root.title("WiFi Password Checker - Windows")
            self.root.geometry("700x600")
            self.root.resizable(True, True)
        
        # Color scheme - modern and clean
        self.primary_color = "#6664bc"
        self.bg_color = "#f5f7fa"
        self.card_color = "#ffffff"
        self.text_main = "#2c3e50"
        self.text_muted = "#6c757d"
        self.success_color = "#28a745"
        self.error_color = "#dc3545"
        
        self.root.configure(bg=self.bg_color)
        
        # Main container with padding
        self.main_frame = tk.Frame(root, bg=self.bg_color)
        self.main_frame.pack(fill='both', expand=True, padx=30, pady=20)
        
        # Header
        self.create_header()
        
        # Main card container
        self.create_main_card()
        
        # Store profiles list
        self.profiles_list = []
        self.current_password = ""
        
    def create_header(self):
        """Create header section"""
        header_frame = tk.Frame(self.main_frame, bg=self.bg_color)
        header_frame.pack(fill='x', pady=(0, 20))
        
        title = tk.Label(header_frame, text="🔐 WiFi Password Viewer", 
                         font=("Segoe UI", 24, "bold"),
                         bg=self.bg_color,
                         fg=self.text_main)
        title.pack()
        
        subtitle = tk.Label(header_frame, text="View saved WiFi passwords on your device",
                            font=("Segoe UI", 11),
                            bg=self.bg_color,
                            fg=self.text_muted)
        subtitle.pack(pady=(5, 0))
        
    def create_main_card(self):
        """Create main card with all controls"""
        card = tk.Frame(self.main_frame, bg=self.card_color, relief="solid", borderwidth=1)
        card.pack(fill='both', expand=True)
        
        # Inner padding
        inner = tk.Frame(card, bg=self.card_color)
        inner.pack(fill='both', expand=True, padx=25, pady=25)
        
        # Status at top (replacing load button)
        status_top = tk.Frame(inner, bg=self.card_color)
        status_top.pack(fill='x', pady=(0, 20))
        
        self.load_status = tk.Label(
            status_top,
            text="⏳ Loading WiFi networks...",
            font=("Segoe UI", 11),
            bg=self.card_color,
            fg=self.primary_color
        )
        self.load_status.pack()
        
        # Profile selection
        select_frame = tk.Frame(inner, bg=self.card_color)
        select_frame.pack(fill='x', pady=(0, 20))
        
        tk.Label(
            select_frame,
            text="Select Network:",
            font=("Segoe UI", 12, "bold"),
            bg=self.card_color,
            fg=self.text_main
        ).pack(anchor='w', pady=(0, 8))
        
        # Configure combobox style
        style = ttk.Style()
        style.configure('Custom.TCombobox', font=('Segoe UI', 11))
        
        self.profile_var = tk.StringVar(value="Select the WiFi name")
        self.profile_combo = ttk.Combobox(
            select_frame,
            textvariable=self.profile_var,
            state='readonly',
            font=("Segoe UI", 11),
            style='Custom.TCombobox'
        )
        self.profile_combo.pack(fill='x', ipady=5)
        
        # Get password button
        btn_frame = tk.Frame(inner, bg=self.card_color)
        btn_frame.pack(fill='x', pady=(0, 20))
        
        self.get_pwd_btn = tk.Button(
            btn_frame,
            text="🔑 Show Password",
            font=("Segoe UI", 12, "bold"),
            bg=self.success_color,
            fg="white",
            relief="flat",
            padx=20,
            pady=12,
            cursor="hand2",
            command=lambda: self.run_threaded(self.get_password)
        )
        self.get_pwd_btn.pack(side='left', padx=(0, 10))
        
        self.copy_btn = tk.Button(
            btn_frame,
            text="📋 Copy",
            font=("Segoe UI", 11, "bold"),
            bg="#17a2b8",
            fg="white",
            relief="flat",
            padx=20,
            pady=12,
            cursor="hand2",
            state='disabled',
            command=self.copy_password
        )
        self.copy_btn.pack(side='left', padx=(0, 10))
        
        # Password display area
        result_frame = tk.Frame(inner, bg=self.card_color)
        result_frame.pack(fill='both', expand=True)
        
        tk.Label(
            result_frame,
            text="Password:",
            font=("Segoe UI", 12, "bold"),
            bg=self.card_color,
            fg=self.text_main
        ).pack(anchor='w', pady=(0, 8))
        
        # Password display with scrollbar
        pwd_container = tk.Frame(result_frame, bg=self.card_color)
        pwd_container.pack(fill='both', expand=True)
        
        scrollbar = tk.Scrollbar(pwd_container)
        scrollbar.pack(side='right', fill='y')
        
        self.result_text = tk.Text(
            pwd_container,
            height=6,
            font=("Consolas", 16, "bold"),
            bg="#f8f9fa",
            fg=self.success_color,
            relief="solid",
            borderwidth=1,
            padx=15,
            pady=15,
            wrap='word',
            state='disabled',
            yscrollcommand=scrollbar.set
        )
        self.result_text.pack(side='left', fill='both', expand=True)
        scrollbar.config(command=self.result_text.yview)
        
        # Status bar at bottom
        status_frame = tk.Frame(inner, bg=self.card_color)
        status_frame.pack(fill='x', pady=(15, 0))
        
        self.status_label = tk.Label(
            status_frame,
            text="💡 Tip: Click 'Load WiFi Networks' to start",
            font=("Segoe UI", 9),
            bg=self.card_color,
            fg=self.text_muted,
            anchor='w'
        )
        self.status_label.pack(fill='x')
        
        # Auto-load profiles on initialization
        self.root.after(100, lambda: self.run_threaded(self.load_profiles))
        
    def run_threaded(self, func):
        """Run function in separate thread"""
        thread = threading.Thread(target=func, daemon=True)
        thread.start()
        
    def update_status(self, message, color=None):
        """Update status bar"""
        if color is None:
            color = self.text_muted
        self.status_label.config(text=message, fg=color)
        self.root.update()
        
    def load_profiles(self):
        """Load saved WiFi profiles"""
        self.update_status("⏳ Loading WiFi networks...", self.primary_color)
        
        try:
            # Execute netsh command to get profiles
            result = subprocess.run(
                'netsh wlan show profiles',
                shell=True,
                capture_output=True,
                text=True,
                timeout=10
            )
            
            if result.returncode != 0 or not result.stdout:
                self.display_result("❌ Error loading networks")
                self.update_status("❌ Failed to load WiFi networks", self.error_color)
                self.load_status.config(text="❌ Failed to load networks", fg=self.error_color)
                return
            
            # Parse profiles from output
            import re
            profiles = []
            lines = result.stdout.split('\n') if result.stdout else []
            
            for line in lines:
                # Look for profile names (typically after "All User Profile")
                if 'Profile' in line and ':' in line:
                    profile_name = line.split(':', 1)[1].strip()
                    if profile_name and profile_name not in profiles:
                        profiles.append(profile_name)
            
            if not profiles:
                self.display_result("⚠️ No WiFi networks found")
                self.update_status("⚠️ No saved WiFi networks", self.error_color)
                self.load_status.config(text="⚠️ No saved networks", fg=self.error_color)
                return
            
            self.profiles_list = profiles
            
            # Update combobox with placeholder
            all_values = ["Select the WiFi name"] + profiles
            self.profile_combo['values'] = all_values
            self.profile_var.set("Select the WiFi name")
            
            # Display success
            self.display_result(f"✓ Found {len(profiles)} network(s)\n\nSelect a network and click 'Show Password'")
            self.load_status.config(text=f"✓ {len(profiles)} WiFi network(s) loaded", fg=self.success_color)
            self.update_status(f"✓ Loaded {len(profiles)} WiFi network(s)", self.success_color)
            
        except subprocess.TimeoutExpired:
            self.display_result("❌ Operation timed out")
            self.update_status("❌ Timeout error", self.error_color)
            self.load_status.config(text="❌ Timeout error", fg=self.error_color)
        except Exception as e:
            self.display_result(f"❌ Error: {str(e)}")
            self.update_status(f"❌ Error: {str(e)}", self.error_color)
            self.load_status.config(text=f"❌ Error", fg=self.error_color)
            
    def get_password(self):
        """Get password for selected profile"""
        profile_name = self.profile_var.get()
        
        if not profile_name or profile_name == "Select the WiFi name":
            messagebox.showwarning("No Selection", "Please select a WiFi network first")
            return
        
        self.update_status(f"⏳ Retrieving password for '{profile_name}'...", self.primary_color)
        self.get_pwd_btn.config(state='disabled')
        
        try:
            # Execute netsh command to get profile details with password
            cmd = f'netsh wlan show profile name="{profile_name}" key=clear'
            
            result = subprocess.run(
                cmd,
                shell=True,
                capture_output=True,
                text=True,
                timeout=10
            )
            
            if result.returncode != 0 or not result.stdout:
                self.display_result("❌ Failed to retrieve password\n\nMay require administrator privileges")
                self.update_status("❌ Failed - Admin rights may be needed", self.error_color)
                self.copy_btn.config(state='disabled')
                self.current_password = ""
                self.get_pwd_btn.config(state='normal')
                return
            
            # Parse password from output
            import re
            password = None
            lines = result.stdout.split('\n') if result.stdout else []
            
            for line in lines:
                if 'Key Content' in line:
                    password = line.split(':', 1)[1].strip()
                    break
            
            if not password:
                self.display_result("⚠️ No password found\n\nNetwork may not have a password or admin rights needed")
                self.copy_btn.config(state='disabled')
                self.current_password = ""
                self.update_status("⚠️ No password found", self.error_color)
                self.get_pwd_btn.config(state='normal')
                return
            
            # Store password for copying
            self.current_password = password
            
            # Display password
            self.display_result(password)
            self.copy_btn.config(state='normal')
            self.update_status(f"✓ Password retrieved successfully", self.success_color)
            self.get_pwd_btn.config(state='normal')
            
        except subprocess.TimeoutExpired:
            self.display_result("❌ Operation timed out")
            self.update_status("❌ Timeout error", self.error_color)
            self.get_pwd_btn.config(state='normal')
        except Exception as e:
            self.display_result(f"❌ Error: {str(e)}")
            self.update_status(f"❌ Error: {str(e)}", self.error_color)
            self.get_pwd_btn.config(state='normal')
            
    def display_result(self, text):
        """Display result in text widget"""
        self.result_text.config(state='normal')
        self.result_text.delete('1.0', 'end')
        self.result_text.insert('end', text)
        self.result_text.config(state='disabled')
        
    def copy_password(self):
        """Copy password to clipboard"""
        if not self.current_password:
            messagebox.showwarning("No Password", "No password to copy")
            return
        
        self.root.clipboard_clear()
        self.root.clipboard_append(self.current_password)
        self.update_status("✓ Password copied to clipboard!", self.success_color)
        messagebox.showinfo("Copied", "Password copied to clipboard!")
        
    def clear_results(self):
        """Clear results"""
        self.result_text.config(state='normal')
        self.result_text.delete('1.0', 'end')
        self.result_text.config(state='disabled')
        self.profile_var.set('')
        self.copy_btn.config(state='disabled')
        self.current_password = ""
        self.update_status("✓ Ready - Select a network", self.text_muted)


if __name__ == "__main__":
    root = tk.Tk()
    app = WiFiPasswordChecker(root)
    root.mainloop()