"""
Network Speed Test Module
Tests download and upload speeds
"""
import urllib.request
import time
import threading

def test_download_speed(url="http://speedtest.tele2.net/1MB.zip", size_mb=1):
    """Test download speed"""
    try:
        start_time = time.time()
        response = urllib.request.urlopen(url, timeout=10)
        data = response.read()
        end_time = time.time()
        
        duration = end_time - start_time
        speed_mbps = (size_mb * 8) / duration  # Convert to Mbps
        return round(speed_mbps, 2)
    except Exception as e:
        return 0


def test_ping(host="8.8.8.8"):
    """Test ping latency to Google DNS"""
    import subprocess
    try:
        result = subprocess.run(
            ['ping', '-n', '4', host],
            capture_output=True,
            text=True,
            timeout=5
        )
        
        # Parse average ping time
        lines = result.stdout.split('\n')
        for line in lines:
            if 'Average' in line or 'average' in line:
                parts = line.split('=')
                if len(parts) > 1:
                    ping_str = parts[-1].strip().replace('ms', '').strip()
                    try:
                        return int(ping_str)
                    except:
                        pass
        return 0
    except:
        return 0


def quick_speed_test():
    """Run a quick speed test"""
    results = {
        'download': 0,
        'ping': 0,
        'status': 'Testing...'
    }
    
    # Test ping
    results['ping'] = test_ping()
    
    # Test download speed with smaller file for quick test
    results['download'] = test_download_speed()
    
    # Determine status
    if results['download'] >= 50:
        results['status'] = 'Excellent'
    elif results['download'] >= 25:
        results['status'] = 'Good'
    elif results['download'] >= 10:
        results['status'] = 'Fair'
    elif results['download'] > 0:
        results['status'] = 'Poor'
    else:
        results['status'] = 'Failed'
    
    return results
