import os
import csv
import glob
import json
from collections import Counter

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPORT_FILE = os.path.join(BASE_DIR, "reports", "security_report.csv")

def generate_dashboard_data():

	with open(REPORT_FILE, "r", newline = "") as file:

		events = list(csv.DictReader(file))

	incident_files = glob.glob(os.path.join(BASE_DIR, "reports", "incidents", "INC-*.json"))
	
	incidents = []
	
	for incident_file in incident_files:
	
		try:
			with open(incident_file, "r", enccoding = "utf-8") as file:
			
				incident = json.load(file)
				incidents.append(incident)
		except (json.JSONDecodeError, OSError) as error:
			print(f"Could not load {incident_file}: {error}")
			

	event_types = [row.get("Event Type", "").strip().lower() for row in events]

	failed_login =sum (
		1 for event in event_types
		if "ssh" in event or "login" in event
	)

	sudo_events = sum(
		1 for event in event_types
		if "sudo" in event
	)

	suspicious_ips = {
		row.get("Source IP", "").strip()
		for row in events
		if row.get("Source IP", "").strip().lower()
		not in ("", "local", "unknown")
	}

	mitre_tactics = Counter(
		row.get("MITRE Tactic", "Unmapped").strip() or "UNMAPPED"
		for row in events
	)
	
	mitre_techniques = Counter(
		row.get("MITRE Technique", "N/A").strip() or "N/A"
		for row in events
	)
	
	summary = {
		"total_events": len(events),
		"failed_login":failed_login,
		"suspicious_ip": len(suspicious_ips),
		"sudo_events": sudo_events,
		"mitre_mapped_events":sum(
			1 for row in events
			if row.get("MITRE Technique ID", "N/A").strip()
			not in ("", "N/A", "Unmapped")
		)
	}

	return {
		"summary": summary,
		"events": events,
		"event_types":dict(Counter(event_types)),
		"mitre_summary":{
			"tactics": dict(mitre_tactics),
            		"techniques": dict(mitre_techniques)
		},
		"incidents":incidents
	}

if __name__== "__main__":

	data = generate_dashboard_data()

	output_file = os.path.join(BASE_DIR, "dashboard_data.json")

	with open(output_file, "w")as file:
		json.dump(data, file, indent = 4)

	print("Dashboard data generated successfully!")
	print("\n===== DASHBOARD SUMMARY =====")

	for key, value in data["summary"].items():
		print(f"{key}: {value}")
		
	print("\n===== MITRE ATT&CK SUMMARY =====")

	for tactic, count in data["mitre_summary"]["tactics"].items():
		print(f"{tactic}: {count}")
