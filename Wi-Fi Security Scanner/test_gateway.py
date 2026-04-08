import subprocess
import re

def is_ipv4(s):
    return bool(re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", s or ""))

# Test ipconfig parsing
res = subprocess.run(["ipconfig"], capture_output=True, text=True, shell=False, timeout=5)
lines = res.stdout.splitlines()

print("=== Testing ipconfig parsing ===\n")

best_ipv4 = None
best_ipv6 = None
adapter_name = None
in_adapter = False
media_disconnected = False
just_started_adapter = False  # Track if we just started an adapter section

for i, raw in enumerate(lines):
    line = raw.rstrip("\r\n")
    
    # Adapter section header
    if line.strip().endswith(":") and ("adapter" in line.lower()):
        in_adapter = True
        just_started_adapter = True  # Set flag
        adapter_name = line.strip().rstrip(":").lower()
        media_disconnected = False
        print(f"\n=== Adapter: {adapter_name} ===")
        continue
    
    # End of adapter block heuristic: blank line (but not immediately after adapter header)
    if not line.strip():
        if in_adapter and not just_started_adapter:  # Only end if not just started
            print(f"  [End of adapter section at line {i}]")
            in_adapter = False
        just_started_adapter = False  # Clear flag after first blank
        continue
    
    # Clear the flag once we see actual content
    just_started_adapter = False
    
    # Debug: print all lines for Wi-Fi adapter
    if in_adapter and "wi-fi" in adapter_name:
        print(f"  Line {i}: [{line}]")
    
    if not in_adapter:
        continue
    
    # Media disconnected → skip
    if "media state" in line.lower() and "disconnected" in line.lower():
        media_disconnected = True
        print("  [DISCONNECTED]")
    
    # Default Gateway line - collect both IPv4 and IPv6
    if "default gateway" in line.lower():
        print(f"  Gateway line: {line}")
        
        # Same line value - split on last colon
        if ":" in line:
            parts = line.rsplit(":", 1)  # Split on LAST colon
            candidate = parts[1].strip() if len(parts) > 1 else ""
        else:
            candidate = ""
        
        # Collect all gateway values on same and subsequent lines
        gateways = []
        if candidate:
            gateways.append(candidate)
            print(f"    Same-line: [{candidate}]")
        
        # Look ahead for indented gateway values
        j = i + 1
        while j < len(lines) and (lines[j].startswith(" ") or lines[j].startswith("\t")):
            v = lines[j].strip()
            if v:
                gateways.append(v)
                print(f"    Next-line: [{v}] - IPv4={is_ipv4(v)}")
            j += 1
        
        # Process gateways - prefer IPv4 over IPv6
        if not media_disconnected:
            for gw in gateways:
                if is_ipv4(gw):
                    print(f"    ✓ Found IPv4: {gw}")
                    if best_ipv4 is None:
                        best_ipv4 = gw
                elif gw and best_ipv6 is None:
                    print(f"    ✓ Found IPv6: {gw}")
                    best_ipv6 = gw

print("\n=== RESULT ===")
print(f"Best IPv4: {best_ipv4}")
print(f"Best IPv6: {best_ipv6}")
print(f"Selected: {best_ipv4 if best_ipv4 else best_ipv6}")
