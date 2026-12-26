import re
import json
import glob
import ipaddress
from pathlib import Path
from datetime import datetime

INCIDENT_DIR = Path("reports/incidents")
RESPONSE_DIR = Path("reports/responses")

HISTORY_DIR = RESPONSE_DIR / "response_history.json"

def create_response_actions(incident):

	actions = []

	incident_type = incident.get("Incident Type", "").lower()
	severity = incident.get("Severity", "").upper()
	source_ip = incident.get("Source IP", "UNKNOWN")
	event_counts = incident.get("Event Counts", {})
	timeline = incident.get("Timeline", [])

	event_types = " ".join(event_counts.keys()).lower()

	# 1. Simulated IP blocking for SSH attacks

	if "ssh" in incident_type or "ssh" in event_types:

		try:
			ip = ipaddress.ip_address(source_ip)

			actions.append({
				"Action":"SIMULATED_IP_BLOCK",
				"Target":source_ip,
				"Reason":"Suspicious SSH attack detected",
				"Status":"SIMULATED"
			})

		except ValueError:
			pass

	# 2. Escalate persistent attacks

	if "persistent" in incident_type or "persistent" in event_types:

		actions.append({
			"Action": "ESCALATE_INCIDENT",
			"Target": incident.get("Incident ID", "Unknown"),
			"Reason": "Persistent SSH attack pattern detected.",
			"Status": "SIMULATED"
		})

	# 3. Increase monitoring for repeated login failures

	if "time_based_ssh_alert" in event_types or "brute" in event_types:

		actions.append({
			"Action": "INCREASE_MONITORING",
			"Target": source_ip,
			"Reason": "Repeated SSH login failure detected.",
			"Status": "SIMULATED"
		})
		
	# 4. Flag suspicious sudo activity
	
	if "sudo" in event_types:

		usernames = set()
		
		for event in timeline:
			
			username = event.get("Username")
			
			if username and username not in ("Multiple/Unknown", "Unknown"):
				usernames.add(username)
				
		actions.append({
			"Action": "FLAG_ACCOUNT_FOR_REVIE",
			"Target": ",".join(sorted(usernames)) or "Unknown",
			"Reason": "Suspicious sudo activity detected.",
			"Status": "SIMULATED"
		})

	# 5. Escalate suspicious authentication correlatio
	
	if "correlation" in event_types or "success_after_failure" in event_types:
	
		actions.append({
			"Action": "ESCALATE_AUTHENTICATION_ALERT",
			"Target": source_ip,
			"Reason": "Suspicious authentication sequence detected.",
			"Status": "SIMULATED"
		})
        
        # 6. High severity incident escalation
	if severity == "HIGH" and not any(
		action["Action"].startswith("ESCALATE")
		for action in actions
	):

		actions.append({
			"Action": "ESCALATE_INCIDENT",
			"Target": incident.get("Incident ID", "Unknown"),
			"Reason": "High severity incident requires analyst attention.",
			"Status": "SIMULATED"
		})
	if not actions:
		actions.append({
			"Action": "MANUAL_INVESTIGATION_REQUIRED",
			"Target": incident.get("Incident ID", "Unknown"),
			"Reason": "No automated response rule matched.",
			"Status": "PENDING_REVIEW"
		})

	return actions

def process_incident(incident_file):

	with open(incident_file, "r") as file:
		incident = json.load(file)
		
	incident_id = incident.get("Incident ID")
	
	if not incident_id:
		print(f"Skipping {incident_file}: Missing Incident ID")
		return None

	safe_id = re.sub(r"[^A-Za-z0-9_-]", "_", incident_id)
	
	response_file = RESPONSE_DIR / f"{safe_id}_response.json"
	
	if response_file.exists():
		print(f"[SKIPPED] {incident_id} already processed")
		return None
		
	actions = create_response_actions(incident)
	
	response_record = {
		"Incident ID": incident_id,
		"Incident Type": incident.get("Incident Type", "Unknown"),
		"Severity": incident.get("Severity", "Unknown"),
		"Source IP": incident.get("Source IP", "Unknown"),
		"Response Timestamp": datetime.now().astimezone().isoformat(),
		"Response Mode": "SIMULATION_ONLY",
		"Total Actions": len(actions),
		"Response Actions": actions,
		"Response Status": "SIMULATED"
	}

	with open(response_file, "w") as file:
		json.dump(response_record, file, indent=4)

	print(f"\n[RESPONSE GENERATED] {incident_id}")

	for action in actions:
		print(f"  Action: {action['Action']}")
		print(f"  Target: {action['Target']}")
		print(f"  Status: {action['Status']}")

	return response_record
	

def run_response_engine():

	RESPONSE_DIR.mkdir(parents=True, exist_ok=True)

	incident_files = sorted(INCIDENT_DIR.glob("INC-*.json"))

	if not incident_files:
		print("No incident reports found.")
		return

	# Recover existing response records
	response_records = {}

	for response_file in RESPONSE_DIR.glob("INC-*_response.json"):
		try:
			with open(response_file, "r") as file:
				record = json.load(file)

			incident_id = record.get("Incident ID")

			if incident_id:
				response_records[incident_id] = record

		except (json.JSONDecodeError, OSError) as error:
			print(f"Could not read {response_file}: {error}")

	print("\n===== AUTOMATED INCIDENT RESPONSE =====")

	new_count = 0

	for incident_file in incident_files:

		try:
			with open(incident_file, "r") as file:
				incident = json.load(file)

			incident_id = incident.get("Incident ID")

			if not incident_id:
				print(f"Skipping {incident_file}: Missing Incident ID")
				continue

			# Avoid duplicate responses
			if incident_id in response_records:
				print(f"[SKIPPED] {incident_id} already processed.")
				continue

			response = process_incident(incident_file)

			if response:
				response_records[incident_id] = response
				new_count += 1

		except (json.JSONDecodeError, OSError, ValueError) as error:
			print(f"Error processing {incident_file}: {error}")

	# Rebuild complete response history
	history = list(response_records.values())

	with open(HISTORY_DIR, "w") as file:
		json.dump(history, file, indent=4)

	print("\n===== RESPONSE SUMMARY =====")
	print(f"New responses generated: {new_count}")
	print(f"Total response records: {len(history)}")
	print(f"Response directory: {RESPONSE_DIR}")

	
if __name__ == "__main__":
	run_response_engine()

