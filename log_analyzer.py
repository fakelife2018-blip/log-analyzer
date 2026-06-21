from collections import Counter
from datetime import datetime

with open("sample.log", "r") as f:
    lines = f.readlines()

print(f"Total log entries: {len(lines)}")

ip_list = []
warning_ips = []
error_ips = []

for line in lines:
    parts = line.split()
    ip = parts[3]
    level = parts[2]
    ip_list.append(ip)
    if level == "WARNING":
        warning_ips.append(ip)
    if level == "ERROR":
        error_ips.append(ip)

ip_counts = Counter(ip_list)

print("\nIP activity count:")
for ip, count in ip_counts.most_common():
    print(f"  {ip} → {count} times")

print("\n⚠ Suspicious IPs (3+ events):")
for ip, count in ip_counts.items():
    if count >= 3:
        print(f"  {ip} → {count} events - INVESTIGATE")

with open("threat_report.txt", "w") as f:
    f.write(f"Threat Report - {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n\n")
    f.write(f"Total entries: {len(lines)}\n\n")
    f.write("Suspicious IPs:\n")
    for ip, count in ip_counts.items():
        if count >= 3:
           f.write(f"  {ip} - {count} events\n")

print("\nReport saved to threat_report.txt")