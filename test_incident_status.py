from incident_investigator import (
	investigate_incidents,
	update_incident_status
)

sample_events = [
    {
	"Timestamp": "2026-12-25T12:00:00",
        "Event Type": "TIME_BASED_SSH_ALERT",
        "Username": "kali",
        "Source IP": "192.168.1.70",
        "Severity": "HIGH",
        "Description": "5 failed login attempts"
    }
]

incidents = investigate_incidents(sample_events)

update_incident_status(
	"INC-001",
	"INVESTIGATING",
	incidents
)

print("Final status:", incidents[0]["Status"])

# Test stable incident IDs

first_run = investigate_incidents(sample_events)
second_run = investigate_incidents(sample_events)

id_one = first_run[0]["Incident ID"]
id_two = second_run[0]["Incident ID"]

print("\n===== STABLE INCIDENT ID TEST =====")

print("First run:", id_one)
print("Second run:", id_two)

if id_one == id_two:
    print("SUCCESS: Incident ID remains stable.")
else:
    print("FAILED: Incident ID changed.")
