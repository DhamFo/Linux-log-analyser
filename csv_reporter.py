import os
import csv
from datetime import datetime

REPORT_DIR = "reports"
REPORT_FILE = os.path.join(REPORT_DIR , "security_report.csv")

FIELDS = ["Timestamp", "Event Type", "Username", "Source IP", "Severity", "Description"]

def export_security_report(events):

	os.makedirs(REPORT_DIR, exist_ok=True)

	with open(REPORT_FILE, "w", newline="", encoding="utf-8") as file:

		writer = csv.DictWriter(file, fieldnames=FIELDS)
		writer.writeheader()

		for event in events:
			writer.writerow(event)

		print("\n===== CSV SECURITY REPORT =====")
		print(f"Report generated: {REPORT_FILE}")
		print(f"Total events exported: {len(events)}")

if __name__ == "__main__":
	sample_events = [
		{
			"Timestamp": datetime.now().isoformat(
				timespec="seconds"
			),
			"Event Type": "SSH_FAILURE",
			"Username": "kali",
			"Source IP": "192.168.1.50",
			"Severity": "HIGH",
			"Description": "Repeated login failures"
		},
		{
			"Timestamp": datetime.now().isoformat(
				timespec="seconds"
			),
			"Event Type": "SUDO_FAILURE",
			"Username": "kali",
			"Source IP": "LOCAL",
			"Severity": "HIGH",
			"Description": "Failed sudo authentication"
		}
	]

	export_security_report(sample_events)
