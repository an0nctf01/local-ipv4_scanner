import socket
import threading
import subprocess
import ipaddress
from queue import Queue
import platform

def get_local_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except:
        return "127.0.0.1"

def get_mac_address(ip):
    try:
        if platform.system() == "Windows":
            result = subprocess.run(
                ["arp", "-a", ip],
                capture_output=True,
                text=True,
                timeout=2
            )
            for line in result.stdout.split('\n'):
                if ip in line:
                    parts = line.split()
                    if len(parts) >= 2:
                        return parts[1]
        else:
            result = subprocess.run(
                ["arp", "-n", ip],
                capture_output=True,
                text=True,
                timeout=2
            )
            for line in result.stdout.split('\n'):
                if ip in line:
                    parts = line.split()
                    if len(parts) >= 3:
                        return parts[2]
    except:
        pass
    return "Unknown"

def get_hostname(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except:
        return "Unknown"

def scan_ip(ip, results, lock):
    try:
        response = subprocess.run(
            ["ping", "-n" if platform.system() == "Windows" else "-c", "1", ip],
            capture_output=True,
            timeout=1
        )
        if response.returncode == 0:
            mac = get_mac_address(ip)
            hostname = get_hostname(ip)
            
            with lock:
                results.append({
                    "IP": ip,
                    "MAC": mac,
                    "Hostname": hostname
                })
    except:
        pass

def scan_network(network_range=None, num_threads=100):
    if not network_range:
        local_ip = get_local_ip()
        network_range = f"{'.'.join(local_ip.split('.')[:3])}.0/24"
    
    print(f"Scanning network: {network_range}")
    print("-" * 60)
    
    results = []
    lock = threading.Lock()
    queue = Queue()
    threads = []
    
    network = ipaddress.ip_network(network_range, strict=False)
    ips = [str(ip) for ip in network.hosts()]


    def worker():
        while True:
            ip = queue.get()
            if ip is None:
                break
            scan_ip(ip, results, lock)
            queue.task_done()
    
    for _ in range(min(num_threads, len(ips))):
        t = threading.Thread(target=worker, daemon=True)
        t.start()
        threads.append(t)
    
    for ip in ips:
        queue.put(ip)

    queue.join()
    for _ in range(num_threads):
        queue.put(None)
    for t in threads:
        t.join()
    
    for device in sorted(results, key=lambda x: ipaddress.ip_address(x["IP"])):
        print(f"IP: {device['IP']:<15} | MAC: {device['MAC']:<17} | Hostname: {device['Hostname']}")
    
    print("-" * 60)
    print(f"Found {len(results)} devices")


if __name__ == "__main__":
    scan_network()
