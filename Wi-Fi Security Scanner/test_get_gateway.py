import subprocess
import re

def is_ipv4(s):
    return bool(re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", s or ""))

def get_default_gateway():
    """Return the active default gateway, preferring IPv4 over IPv6.
    Order: PowerShell → ipconfig → netsh → fallback.
    """
    
    # 1) Try PowerShell - prefer IPv4, fallback to IPv6
    try:
        ps_cmd = r"$cfg = Get-NetIPConfiguration | Where-Object {$_.IPv4DefaultGateway -ne $null -or $_.IPv6DefaultGateway -ne $null} | Select-Object -First 1; if ($cfg.IPv4DefaultGateway) { $cfg.IPv4DefaultGateway.NextHop } else { $cfg.IPv6DefaultGateway.NextHop }"
        res = subprocess.run(["powershell", "-NoProfile", "-Command", ps_cmd],
                              capture_output=True, text=True, shell=False, timeout=5)
        gw = (res.stdout or "").strip()
        if res.returncode == 0 and gw:
            print(f"PowerShell returned: {gw}")
            return gw
    except Exception as e:
        print(f"PowerShell failed: {e}")
        pass

    # 2) Parse ipconfig for active adapter's default gateway (prefer IPv4)
    try:
        res = subprocess.run(["ipconfig"], capture_output=True, text=True, shell=False, timeout=5)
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
                # Adapter section header
                if line.strip().endswith(":") and ("adapter" in line.lower()):
                    in_adapter = True
                    just_started_adapter = True
                    adapter_name = line.strip().rstrip(":").lower()
                    media_disconnected = False
                    continue
                # End of adapter block: blank line (but not immediately after adapter header)
                if not line.strip():
                    if in_adapter and not just_started_adapter:
                        in_adapter = False
                    just_started_adapter = False
                    continue
                # Clear flag once we see actual content
                just_started_adapter = False
                if not in_adapter:
                    continue
                # Media disconnected → skip
                if "media state" in line.lower() and "disconnected" in line.lower():
                    media_disconnected = True
                # Default Gateway line - collect both IPv4 and IPv6
                if "default gateway" in line.lower():
                    # Same line value - use rsplit to get value after last colon
                    if ":" in line:
                        parts = line.rsplit(":", 1)
                        candidate = parts[1].strip() if len(parts) > 1 else ""
                    else:
                        candidate = ""
                    
                    # Collect all gateway values on same and subsequent lines
                    gateways = []
                    if candidate:
                        gateways.append(candidate)
                    
                    # Look ahead for indented gateway values
                    j = i + 1
                    while j < len(lines) and (lines[j].startswith(" ") or lines[j].startswith("\t")):
                        v = lines[j].strip()
                        if v:
                            gateways.append(v)
                        j += 1
                    
                    # Process gateways - prefer IPv4 over IPv6
                    if not media_disconnected:
                        for gw in gateways:
                            if is_ipv4(gw):
                                # Found IPv4 gateway
                                print(f"Found IPv4 gateway: {gw} on adapter: {adapter_name}")
                                if adapter_name and ("wi-fi" in adapter_name or "wifi" in adapter_name or "wireless" in adapter_name):
                                    print(f"Returning Wi-Fi IPv4: {gw}")
                                    return gw  # Immediately return Wi-Fi IPv4
                                if best_ipv4 is None:
                                    best_ipv4 = gw
                            elif gw and best_ipv6 is None:
                                print(f"Found IPv6 gateway: {gw}")
                                best_ipv6 = gw
            
            # Return preferred gateway
            if best_ipv4:
                print(f"Returning best IPv4: {best_ipv4}")
                return best_ipv4
            if best_ipv6:
                print(f"Returning best IPv6: {best_ipv6}")
                return best_ipv6
    except Exception as e:
        print(f"ipconfig parsing failed: {e}")
        pass

    # 3) netsh fallback - prefer IPv4
    try:
        res = subprocess.run(["netsh", "interface", "ip", "show", "config"], capture_output=True, text=True, shell=False, timeout=5)
        if res.returncode == 0:
            for line in res.stdout.splitlines():
                if "default gateway" in line.lower():
                    m = re.search(r"(\d+\.\d+\.\d+\.\d+)", line)
                    if m:
                        print(f"netsh returned: {m.group(1)}")
                        return m.group(1)
    except Exception as e:
        print(f"netsh failed: {e}")
        pass

    # 4) Final fallback
    print("Using fallback: 192.168.1.1")
    return "192.168.1.1"

# Test it
result = get_default_gateway()
print(f"\n=== FINAL RESULT: {result} ===")
