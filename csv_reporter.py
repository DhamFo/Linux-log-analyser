import os
import csv
from mitre_mapper import map_mitre_technique
from collections import Counter
from datetime import datetime

REPORT_DIR = "reports"
REPORT_FILE = os.path.join(REPORT_DIR , "security_report.csv")

FIELDS = ["Timestamp", "Event Type", "Username", "Source IP", "Severity", "Description", "MITRE Tactic", "MITRE Technique", "MITRE Technique ID", "MITRE Sub-technique", "MITRE Sub-technique ID"]

def export_security_report(events):

	os.makedirs(REPORT_DIR, exist_ok=True)

	with open(REPORT_FILE, "w", newline="", encoding="utf-8") as file:

		writer = csv.DictWriter(file, fieldnames=FIELDS)
		writer.writeheader()

		for event in events:

			event_type = event.get("Event Type", "")

			mitre = map_mitre_technique(event_type)

			event["MITRE Tactic"] = mitre["tactic"]
			event["MITRE Technique"] = mitre["technique"]
			event["MITRE Technique ID"] = mitre["technique_id"]
			event["MITRE Sub-technique"] = mitre["sub_technique"] or "N/A"
			event["MITRE Sub-technique ID"] = mitre["sub_technique_id"] or "N/A"
			

			writer.writerow(event)

	print("\n===== CSV SECURITY REPORT =====")
	print(f"Report generated: {REPORT_FILE}")
	print(f"Total events exported: {len(events)}")

	generate_report_summary(events)

def generate_report_summary(events):

	severity_counts = Counter(event.get("Severity", "UNKNOWN").upper() for event in events)
	event_counts = Counter(event.get("Event Type", "UNKNOWN") for event in events)

	total_events = len(events)

	print("\n======================================")
	print("       SECURITY REPORT SUMMARY")
	print("======================================")

	print(f"\nTotal Security Events : {total_events}")

	print("\n----- SEVERITY STATISTICS -----")

	for severity in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:

		count = severity_counts.get(severity, 0)
		percentage = (count/total_events*100) if count else 0

		print(f"{severity:<10}: {count} ({percentage:.1f}%)")

	unknown = severity_counts.get("UNKNOWN", 0)

	if unknown:
		print(f"{'UNKNOWN':<10}: {unknown}")

	print("\n----- EVENT TYPE STATISTICS -----")

	for event_type, count in event_counts.items():
		print(f"{event_type:<25}: {count}")

	print("\n----- OVERALL SECURITY STATUS -----")

	if severity_counts.get("CRITICAL", 0) > 0:
		print("STATUS: CRITICAL - Immediate attention required")

	elif severity_counts.get("HIGH", 0) > 0:
		print("STATUS: HIGH RISK - Investigation recommended")

	elif severity_counts.get("MEDIUM", 0) > 0:
		print("STATUS: MODERATE - Review security events")

	elif severity_counts.get("LOW", 0) > 0:
		print("STATUS: LOW - Minor security events detected")

	else:
		print("STATUS: NO CLASSIFIED SECURITY EVENTS")

	print("\n======================================")
	print("       END OF SECURITY SUMMARY")
	print("======================================")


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
