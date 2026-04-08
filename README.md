# 📡 Network Threat Monitor

A Python-based desktop application for Wi-Fi network security analysis, built with Tkinter. Detects ARP spoofing and DoS attacks in real time, and provides tools for network diagnostics — all in a clean GUI.

---

## 🔍 Features

| Module | Description |
|---|---|
| **ARP Spoofing Detector** | Monitors the ARP table for suspicious IP-MAC mapping changes that indicate a MITM attack |
| **DoS Attack Detector** | Detects abnormal packet rates on the local network suggesting a Denial-of-Service attack |
| **Wi-Fi Info** | Displays connected network details — SSID, signal strength, security type, band |
| **Wi-Fi Password Checker** | Retrieves saved Wi-Fi passwords stored on the Windows system |
| **System Info** | Shows hardware/network configuration relevant to the current machine |
| **Speed Test** | Runs a basic download speed and ping test |

---

## 🛠️ Tech Stack

- **Language:** Python 3
- **GUI:** Tkinter / ttk
- **Networking:** subprocess (netsh, arp), threading
- **Build:** PyInstaller (generates standalone `.exe`)

---

## 🚀 Getting Started

### Prerequisites

```bash
pip install pillow psutil
```

> Works on **Windows only** — relies on `netsh` and Windows ARP table commands.

### Run from source

```bash
python MAIN.py
```

### Build executable

```bash
pyinstaller "Wi-Fi Security Scanner.spec"
```

The `.exe` will be output to `output/MAIN/MAIN.exe`.

---

## 📁 Project Structure

```
Wi-Fi Security Scanner/
├── MAIN.py                   # Main app entry point and GUI shell
├── arp.py                    # ARP spoofing detection module
├── dos.py                    # DoS detection module
├── Wi-FI info.py             # Wi-Fi network information module
├── wifi password checker.py  # Saved password retrieval module
├── System Info.py            # System/network info module
├── speed_test.py             # Download speed and ping test
├── test_gateway.py           # Gateway connectivity test utility
├── test_get_gateway.py       # Gateway discovery utility
├── logo.ico                  # App icon
└── Wi-Fi Security Scanner.spec  # PyInstaller build spec
```

---

## ⚠️ Disclaimer

This tool is intended for **educational purposes and use on your own network only**. Unauthorized use on networks you do not own or have permission to test may violate laws in your jurisdiction. Use responsibly.

---

## 👤 Author

**Gara Advaith**
- GitHub: [@advaithgara](https://github.com/advaithgara)
- LinkedIn: [advaith-gara-3aab19294](https://linkedin.in/in/advaith-gara-3aab19294)
