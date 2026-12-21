import re
import csv

failed_ips = {}
failed = 0
success = 0
row = []
attempts = {}
with open("sample_logs/ssh.log", "r") as file:
	for line in file:
		if "Failed password" in line:
			failed += 1

			match= re.search(r"from (\d+\.\d+\.\d+\.\d+)", line)

			if match:
				ip = match.group(1)
				if ip in failed_ips:
					failed_ips[ip] += 1
				else:
					failed_ips[ip] = 1
				timestamp = line.split()[0]
				row.append([timestamp, ip, line.strip()])
		elif "Accepted password" in line:
			success += 1
		#timestamp = line.split()[0]
		#rows.append([timestamp, ip.group(1), line.strip()])

with open("reports/ssh.csv", "w", newline="", encoding="utf-8") as f:
	writer = csv.writer(f)
	writer.writerow(["timestamp", "ip_address", "message"])
	writer.writerows(row)

print("\n===== LINUX SECURITY REPORT =====")

print("Failed logins:", failed)
print("Successful logins:", success)

print("\n===== FAILED LOGIN SOURCES =====")

for ip, count in failed_ips.items():

    print(ip, ":", count, "failed attempts")

    if count >= 5:
        print("WARNING: Repeated login failures detected!")


print("\n===== ANALYSIS COMPLETED =====")


