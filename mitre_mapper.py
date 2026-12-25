MITRE_MAPPINGS = {
	"TIME_BASED_SSH_ALERT":{
		"tactic":"Credential Access",
		"technique":"Brute Force",
		"technique_id":"T1110",
		"sub_technique":"Password guessing",
		"sub_technique_id":"T1110.001"
	},

	"AUTHENTICATION_CORRELATION_ALERT": {
		"tactic": "Credential Access",
		"technique": "Brute Force",
		"technique_id": "T1110",
		"sub_technique": "Password Guessing",
		"sub_technique_id": "T1110.001"
	},

	"SUSPICIOUS_SUCCESSFUL_LOGIN": {
		"tactic": "Initial Access",
		"technique": "Valid Accounts",
		"technique_id": "T1078",
		"sub_technique": None,
		"sub_technique_id": None
	},

	"SUDO_ACTIVITY_ALERT": {
		"tactic": "Privilege Escalation",
		"technique": "Abuse Elevation Control Mechanism",
		"technique_id": "T1548",
		"sub_technique": "Sudo and Sudo Caching",
		"sub_technique_id": "T1548.003"
	},

	"USER_DISCOVERY_ALERT": {
		"tactic": "Discovery",
		"technique": "System Owner/User Discovery",
		"technique_id": "T1033",
		"sub_technique": None,
		"sub_technique_id": None
	},

	"LOG_ENUMERATION_ALERT": {
		"tactic": "Discovery",
		"technique": "Log Enumeration",
		"technique_id": "T1654",
		"sub_technique": None,
		"sub_technique_id": None
	}
}


def map_mitre_technique(event_type):

	mapping = MITRE_MAPPINGS.get(event_type)

	if mapping:
		return mapping
	return {
		"tactic": "Unmapped",
                "technique": "Not classified",
                "technique_id": "N/A",
                "sub_technique": None,
                "sub_technique_id": None

	}
