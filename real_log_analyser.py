import re
from collections import Counter

log_file = "sample_logs/ssh_real.log"

failed = 0
successful = 0

failed_ips = Counter()
succ_ips = Counter()

with open(log_file, "r", errors = "replace") as f:
	for line in f:
		
		match_ip = re.search(r'\bfrom\s+(\d{1,3}(?:\.\d{1,3}){3})\b',line)
		ip = match_ip.group(1) if match_ip else None

		if re.search(r'Failed password|authentication failure|'r'Failed publickey|Invalid user', line, re.IGNORECASE):
			failed += 1
			if ip:
				failed_ips[ip] +=1

		elif re.search(r'Accepted password|Accepted publickey',line, re.IGNORECASE): 
			successful += 1

			succ_ips[ip] += 1

print("\n===== REAL LINUX SECURITY REPORT =====")

print("Failed authentication:", failed)
print("Successful authentication:", successful)

print("\n===== FAILED LOGIN SOURCES =====")


for ip, count in failed_ips.most_common():

	print(f"{ip}: {count} attempts")

	if count >= 5:
		print("WARNING: Repeated authentication failures!")

print("\n===== SUCCESSFUL LOGIN SOURCES =====")

for ip, count in succ_ips.most_common():
	print(f"{ip}: {count} successful logins")


print("\n===== ANALYSIS COMPLETED =====")
