from datetime import datetime, timedelta
from collections import Counter
import hashlib
import ipaddress
import json
import os

INCIDENT_GAP = timedelta(minutes=30)

SEVERITY_ORDER = {
    "INFO": 1,
    "LOW": 2,
    "MEDIUM": 3,
    "HIGH": 4,
    "CRITICAL": 5
}

def parse_timestamp(value):

	if not value or value == "Unknown":
		return None

	try:
		return datetime.fromisoformat(str(value))
	except ValueError:
		pass

	try:
		return datetime.strptime(f"{datetime.now().year} {value}","%Y %b %d %H:%M:%S")
	except ValueError:
		return None


def classify_incidents(event):

	event_types = [item.get("Event Type", "").upper() for item in event]

	if "THREAT_INTELLIGENCE_MATCH" in event_types:
		return "Threat Intelligence Incident"

	if "AUTHENTICATION_CORRELATED_ALERT" in event_types:
		return "Possible SSH Account Compromise"

	if any("BRUTE_FORCE" in e for e in event_types):
		return "SSH Brute Force Attack"

	if "SSH_PERSISTENT_ATTACK_PATTERN" in event_types:
		return "Persistent SSH Attack"

	if any("SUDO" in e or "SENSITIVE" in e for e in event_types):
		return "Suspicious Sudo Activity"

	if any("SSH" in e for e in event_types):
		return "SSH Security Incident"

	return "General Security Incident"


def generate_incident_id(incident_type, source_ip, first_seen):

	identity = (f"{incident_type} | {source_ip} | {first_seen}")
	
	incident_hash = hashlib.sha256(identity.encode("utf-8")).hexdigest()[:8].upper()
	
	return f"INC-{incident_hash}"

def investigate_incidents(security_events):

	valid_events = []

	for event in security_events:

		# Normalize field names from existing features
		normalized = dict(event)

		if "Source IP" not in normalized:
			normalized["Source IP"] = normalized.get(
			"Source ip", "UNKNOWN"
			)

		if "Timestamp" not in normalized:
			normalized["Timestamp"] = normalized.get(
				"timestamp", "Unknown"
			)

		normalized["Source IP"] = str(
			normalized.get("Source IP") or "UNKNOWN"
		)

		normalized["_datetime"] = parse_timestamp(
			normalized.get("Timestamp")
		)

		valid_events.append(normalized)

	valid_events.sort(key=lambda e:(e["_datetime"] is None, e["_datetime"] or datetime.max))        	
        	
	groups = []
        	
	for event in valid_events:
        
		source_ip = event["Source IP"]
		event_time = event["_datetime"]
        	
		matching_group = None
        	
		for group in reversed(groups):
        	
			if group["source_ip"] != source_ip:
				continue
        			
			last_time = group["last_time"]
        		
			if(event_time is None or last_time is None or event_time - last_time <= INCIDENT_GAP):
				matching_group = group
				break
			if event_time and last_time:
				break
        	
		if matching_group is None:
			matching_group = {
				"source_ip":source_ip,
				"events": [],
				"last_time":event_time
			}
        	
			groups.append(matching_group)
        	
		matching_group["events"].append(event)
		
		if event_time:
			matching_group["last_time"] = event_time
			
	incidents = []
	
	for index, group in enumerate(groups, start=1):
	
		events = group["events"]
		
		event_types = Counter(e.get("Event Type", "UNKNOWN") for e in events)
		
		highest_severity = max((e.get("Severity") for e in events), key=lambda s:SEVERITY_ORDER.get(s,0))
		
		timestamps = [ e["_datetime"] for e in events if e["_datetime"] is not None]
		
		incident = {
			"Incident ID":generate_incident_id(classify_incidents(events), group["source_ip"], min((e["_datetime"] for e in events if e["_datetime"]), default="UNKNOWN")),
			"Incident Type":classify_incidents(events),
			"Source IP":group["source_ip"],
			"Severity":highest_severity,
			"Total Events":len(events),
			"First Seen":min(timestamps) if timestamps else None,
			"Last Seen":max(timestamps) if timestamps else None,
			"Event Counts":event_types,
			"Timeline":events
		}
		
		incidents.append(incident)
		
	add_investigation_assessment(incidents)
	apply_incident_status(incidents)
	
	return incidents
	
def display_incident_report(incidents):

	print("\n========== INCIDENT INVESTIGATION ==========")

	if not incidents:
		print("No incidents available for investigation.")
		return

	for incident in incidents:

		print("\n--------------------------------------------")
		print("Incident ID:", incident["Incident ID"])
		print("Incident Type:", incident["Incident Type"])
		print("Severity:", incident["Severity"])
		print("Source IP:", incident["Source IP"])
		print("Total Events:", incident["Total Events"])

		print("\n========== INCIDENT TIMELINE ==========")

		for event in incident["Timeline"]:

			timestamp = event["_datetime"]

			if timestamp:
				time_display = timestamp.strftime(
				"%Y-%m-%d %H:%M:%S"
				)
			else:
				time_display = event.get("Timestamp", "Unknown")

			print(
				f"{time_display} | "
				f'{event.get("Event Type", "UNKNOWN")} | '
				f'{event.get("Description", "No description")}'
			)

	print("\n========== INVESTIGATION SUMMARY ==========")

	for event_type, count in incident["Event Counts"].items():
		print(f"{event_type}: {count}")

	print("\nFirst Seen:", incident["First Seen"] or "Unknown")
	print("Last Seen:", incident["Last Seen"] or "Unknown")

	print("--------------------------------------------")
	
	print("\n========== INVESTIGATION FINDINGS ==========")

	print("\nConclusion:")
	print(incident["Conclusion"])

	print("\nRecommended Analyst Actions:")

	for action in incident["Recommended Actions"]:
	    print("[ ]", action)

	print("\nIncident Status:", incident["Status"])
	
	
def export_incident_reports(incidents):
	
	os.makedirs("reports/incidents", exist_ok=True)
	
	for incident in incidents:
		
		filename = (f"reports/incidents/{incident["Incident ID"]}.json")
		
		report = {
			"Incident ID":incident["Incident ID"],
			"Incident Type":incident["Incident Type"],
			"Source IP":incident["Source IP"],
			"Severity":incident["Severity"],
			"Total Events":incident["Total Events"],
			"First Seen":(incident["First Seen"].isoformat() if incident["First Seen"] else "UNKNOWN"),
			"Last Seen":(incident["Last Seen"].isoformat() if incident["Last Seen"] else "UNKNOWN"),
			"Event Counts":dict(incident["Event Counts"]),
			"Timeline":[
				{
					"Timestamp":(event["_datetime"].isoformat() if event["_datetime"] else "UNKNOWN"),
					"Event Type": event["Event Type"],
					"Username": event.get("Username", "Unknown"),
					"Source IP": event["Source IP"],
					"Severity": event.get("Severity", "UNKNOWN"),
					"Description": event.get("Description", "")
				}
				for event in incident["Timeline"]		
			
			],
			"Conclusion": incident["Conclusion"],
			"Recommended Actions": incident["Recommended Actions"],
			"Status": incident["Status"],
			"Evidence": incident["Evidence"],
		}
		
		with open(filename, "w", encoding="utf-8") as file:
			json.dump(report, file, indent=4)

		print(f"Incident report saved: {filename}")



def add_investigation_assessment(incidents):

	for incident in incidents:

		events = incident["Timeline"]

		event_types = [
		    event.get("Event Type", "").upper()
		    for event in events
		]

		evidence = []

		for event in events:

			evidence.append({
				"Timestamp": event.get("Timestamp", "Unknown"),
				"Event": event.get("Event Type", "UNKNOWN"),
				"Description": event.get("Description", "")
			})

			# Investigation conclusion

		if "AUTHENTICATION_CORRELATED_ALERT" in event_types:

			conclusion = (
				"Repeated authentication failures followed by "
				"successful login. Possible account compromise. "
				"Further investigation is required."
			)

			actions = [
				"Verify whether the successful login was legitimate.",
				"Review the affected account's activity.",
				"Check for suspicious commands after login.",
				"Consider resetting credentials if compromise is confirmed."
			]

		elif any("BRUTE_FORCE" in e for e in event_types):

			conclusion = (
				"Multiple SSH authentication failures indicate "
				"possible brute-force activity."
			)

			actions = [
				"Investigate the source IP reputation.",
				"Review SSH authentication logs.",
				"Check whether any login attempts succeeded.",
				"Consider blocking the source IP if malicious activity is confirmed."
			]

		elif "THREAT_INTELLIGENCE_MATCH" in event_types:

			conclusion = (
				"Threat intelligence identified a suspicious or malicious "
				"IP address. Additional investigation is required."
			)

			actions = [
				"Verify the threat intelligence findings.",
				"Review all activity associated with the IP.",
				"Check for successful authentication.",
				"Determine whether the IP interacted with critical services."
			]

		elif any(
		"SUDO" in e or "SENSITIVE" in e
		for e in event_types
		):

			conclusion = (
				"Suspicious sudo activity was detected. "
				"Review administrative actions for unauthorized changes."
			)

			actions = ["Verify whether the administrative action was authorized.","Review the executed commands.","Inspect affected system accounts and configurations.","Check for additional privilege escalation activity."
]

		else:

			conclusion = (
				"Security events were detected. "
				"Further manual investigation is recommended."
    			)

			actions = ["Review the collected security events.","Verify affected usernames and source IP addresses.","Correlate with additional system logs."]

		incident["Evidence"] = evidence
		incident["Conclusion"] = conclusion
		incident["Recommended Actions"] = actions
		incident["Status"] = "OPEN"

	return incidents


STATUS_FILE = "reports/incident.json"
VALID_STATUSES = ["OPEN", "INVESTIGATING", "CLOSED"]

def load_incident_status():

	os.makedirs("reports", exist_ok=True)
	
	if not os.path.exists(STATUS_FILE):
		return{}
		
	try:
		with open(STATUS_FILE, "r", encoding="utf-8") as file:
			return json.load(file)
			
	except (json.JSONDecodeError, OSError):
		print("Warning: Could not read incident status file.")
		return{}
		
def update_incident_status(incident_id, new_status, incidents):

	new_status = new_status.upper()
	
	if new_status not in VALID_STATUSES:
		print("Invalid Status")
		return False
		
	target_incident = None
	for incident in incidents:
	
		if incident["Incident ID"] == incident_id:
			target_incident = incident
			break
	if target_incident is None:
		print("Incident ID not found.")
		return False
	
	statuses = load_incident_status()
	
	statuses[incident_id] = new_status
	
	os.makedirs("reports", exist_ok=True)
	
	with open(STATUS_FILE, "w", encoding="utf-8") as file:
		
		json.dump(statuses, file, indent=4)
		
	target_incident["Status"] = new_status
		
	print(f"{incident_id} status updated to {new_status}")
	return True


def apply_incident_status(incidents):

	statuses = load_incident_status()
	
	for incident in incidents:
	
		incident_id = incident["Incident ID"]
		
		incident["Status"] = statuses.get(incident_id, "OPEN")
		
	return incidents
