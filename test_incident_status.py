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
