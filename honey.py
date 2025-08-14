import socket
import argparse
import json
from concurrent.futures import ThreadPoolExecutor

def scan_port(ip, port):
    result = {
        "ip": ip,
        "port": port,
        "score": None,
        "banner": None,
        "error": None,
        "verdict": None
    }
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(3)
        sock.connect((ip, port))
        
        # Try to grab banner
        try:
            banner = sock.recv(1024).decode().strip()
        except:
            banner = ""
        
        result["banner"] = banner if banner else "No banner"
        
        # Fake scoring logic for honeypot likelihood
        score = 0
        if "cowrie" in banner.lower() or "kippo" in banner.lower():
            score = 90
        elif banner.startswith("SSH-2.0-OpenSSH"):
            score = 30
        result["score"] = score
        
        if score >= 70:
            result["verdict"] = "🔴 Likely Honeypot"
        elif score >= 40:
            result["verdict"] = "🟠 Suspicious"
        else:
            result["verdict"] = "🟢 Likely Real Service"
        
    except socket.timeout:
        result["error"] = "timeout"
    except Exception as e:
        result["error"] = str(e)
    finally:
        sock.close()
    
    return result

def print_result(res):
    print(f"[+] Target: {res['ip']}:{res['port']}")
    if res["error"]:
        print(f"[+] Error: {res['error']}")
    else:
        print(f"[+] Honeypot Score: {res['score']}/100")
        print(f"[+] Banner: {res['banner']}")
        print(f"[+] Verdict: {res['verdict']}")
    print("-" * 41)

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Honeypot Detector CLI")
    parser.add_argument("ip", help="Target IP")
    parser.add_argument("--ports", help="Comma-separated list of ports", required=True)
    parser.add_argument("--threads", type=int, default=10, help="Number of threads")
    parser.add_argument("--output", help="Save results to JSON file")
    args = parser.parse_args()

    ports = []
    for p in args.ports.split(","):
        if "-" in p:
            start, end = map(int, p.split("-"))
            ports.extend(range(start, end + 1))
        else:
            ports.append(int(p))

    results = []
    print(f"[+] Starting scan on {args.ip} | Ports: {len(ports)} | Threads: {args.threads}")
    
    with ThreadPoolExecutor(max_workers=args.threads) as executor:
        for res in executor.map(lambda port: scan_port(args.ip, port), ports):
            results.append(res)
            print_result(res)

    if args.output:
        with open(args.output, "w") as f:
            json.dump(results, f, indent=4)
        print(f"[+] Results saved to {args.output}")
