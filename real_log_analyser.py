import re
import ipaddress
from datetime import datetime, timedelta
from threat_intel import check_ip_reputation
from sudo_monitor import monitor_sudo_activity
from csv_reporter import export_security_report	
from collections import Counter,defaultdict, deque
from incident_investigator import investigate_incidents, display_incident_report, export_incident_reports, update_incident_status

log_file = "sample_logs/ssh_real.log"

failed = 0
successful = 0

failed_ips = Counter()
succ_ips = Counter()

failed_events = defaultdict(deque)
successful_events = defaultdict(list)

TIME_WINDOW = timedelta(seconds=60)
CORRELATION_WINDOW = timedelta(minutes=5)
THRESHOLD = 5

alerts = []
failed_records = []

with open(log_file, "r", errors = "replace") as f:
	for line in f:

		timestamp_str = line.split()[0]

		try:
			timestamp = datetime.fromisoformat(timestamp_str)
		except ValueError:
			continue

		match_ip = re.search(r'\bfrom\s+(\S+)',line)

		ip = None
		username = "Unknown"

		if match_ip:
			try:
				ip = str(ipaddress.ip_address(match_ip.group(1)))
			except ValueError:
                        	pass

		match_user = re.search(r'(?:Failed password for (?:invalid user )?|Accepted password for |Failed publickey for (?:invalid user )?|Accepted publickey for|Invalid user)(\S+)', line, re.IGNORECASE)

		if match_user:
			username = match_user.group(1)

		if re.search(r'Failed password|authentication failure|Failed publickey|Invalid user', line, re.IGNORECASE):
			failed += 1
			if ip:
				failed_ips[ip] +=1
				failed_events[(ip, username)].append(timestamp)
				
				failed_records.append({
					"ip": ip,
					"username":username,
					"timestamp":timestamp
				})

		elif re.search(r'Accepted password|Accepted publickey',line, re.IGNORECASE): 
			successful += 1
			if ip:
				succ_ips[ip] += 1
				successful_events[(ip, username)].append(timestamp)

for (ip, username), timestamps in failed_events.items():

	window = deque()

	for current_time in timestamps:

		window.append(current_time)

		while current_time - window[0] > TIME_WINDOW:
			window.popleft()

		if len(window) == THRESHOLD:

			alerts.append({
				"ip":ip,
				"username":username,
				"attempts":len(window),
				"first_attempt":window[0],
				"last_attempt":current_time
			})


#---Advanced Brute-Force Detection---

advanced_alerts = []

ADVANCED_WINDOW = timedelta(seconds=60)

failed_records.sort(key=lambda x: x["timestamp"])

# Detect multiple attacking IP addresses

global_window = deque()
reported_distributed = set()

for event in failed_records:

	current_time = event["timestamp"]

	global_window.append(event)
	
	while global_window and current_time - global_window[0]["timestamp"] > ADVANCED_WINDOW:
		global_window.popleft()

	unique_ips = set(item["ip"] for item in global_window)
	
	if len(unique_ips) >= 3:
		signature = frozenset(unique_ips) 

		if signature not in reported_distributed:
			reported_distributed.add(signature)
			
			advanced_alerts.append({
				"type":"DISTRIBUTED_BRUTE_FORCE",			
				"ip": ",".join(sorted(unique_ips)),
				"username":",".join(sorted(set(item["username"] for item in global_window))),
				"count":len(global_window),
				"timestamp":current_time
			})

# Detect one IP attacking multiple usernames

ip_windows = defaultdict(deque)
reported_usernames = set()

for event in failed_records:

	ip = event["ip"]
	current_time = event["timestamp"]

	window = ip_windows[ip]
	window.append(event)
	
	while window and current_time - window[0]["timestamp"] > ADVANCED_WINDOW:
		window.popleft()
		
	unique_users = set(item["username"] for item in window) 

	if len(unique_users) >= 3:
		signature = (ip, frozenset(unique_users))
		
		if signature not in reported_usernames:
			reported_usernames.add(signature)
			
			advanced_alerts.append({
				"type": "MULTIPLE_USER_ATTACK",
				"ip":ip,
				"username":",".join(sorted(unique_users)),
				"count": len(window),
				"timestamp":current_time
			})
		
# ===== FEATURE 8: SSH ATTACK PATTERN ANALYSIS =====

pattern_alerts = []
 
PATTERN_WINDOW = timedelta(minutes=5)
MIN_ATTACKS = 10
MIN_INTERVALS = 3
 
ip_attack_history = defaultdict(list)	
 
# Group failed attempts by IP
 
for event in failed_records:
	ip_attack_history[event["ip"]].append(event["timestamp"])
 	
for ip, timestamps in ip_attack_history.items():

	timestamps.sort()

	interval_counts = Counter()

	for timestamp in timestamps:
		
		interval_minute = int(PATTERN_WINDOW.total_seconds() // 60)
		interval_start = timestamp.replace(minute=(timestamp.minute // interval_minute)*interval_minute, second=0, microsecond=0)
		
		interval_counts[interval_start] += 1
		
	total_attempts = len(timestamps)
	active_intervals = len(interval_counts)

	attack_duration = timestamps[-1] - timestamps[0]

	if(total_attempts >= MIN_ATTACKS and active_intervals >= MIN_INTERVALS and attack_duration >= timedelta(minutes=10)):

		pattern_alerts.append({
	    		"ip": ip,
	    		"attempts": total_attempts,
	    		"intervals": active_intervals,
	    		"duration": attack_duration,
	    		"first_seen": timestamps[0],
	    		"last_seen": timestamps[-1],
	    		"peak_interval": max(interval_counts.values())
		})
			
correlated_alerts = []

for alert in alerts:

	ip = alert["ip"]
	last_failed = alert["last_attempt"]
	username = alert["username"]

	for success_time in successful_events.get((ip, username), []):

		time_diff = success_time - last_failed

		if timedelta(0) <= time_diff <= CORRELATION_WINDOW:
			correlated_alerts.append({
                                "ip":ip,
                                "username": alert["username"],
                                "failed_attempts":alert["attempts"],
                                "first_failure":alert["first_attempt"],
                                "last_failure":last_failed,
				"successful_login": success_time
			})

			break
			
print("\n===== ADVANCED BRUTE-FORCE DETECTION =====")

if advanced_alerts:

    for alert in advanced_alerts:

        print("\nWARNING: Advanced SSH attack detected!")

        print("Attack Type:", alert["type"])
        print("Source IP(s):", alert["ip"])
        print("Target Usernames:", alert["username"])
        print("Failed Attempts:", alert["count"])
        print("Detection Time:", alert["timestamp"])

else:
    print("No advanced brute-force activity detected.")

	
print("\n===== SSH ATTACK PATTERN ANALYSIS =====")

if pattern_alerts:

    for alert in pattern_alerts:

        print("\nWARNING: Persistent SSH attack pattern detected!")

        print("Source IP:", alert["ip"])
        print("Total Failed Attempts:", alert["attempts"])
        print("Active Intervals:", alert["intervals"])
        print("Attack Duration:", alert["duration"])
        print("First Seen:", alert["first_seen"])
        print("Last Seen:", alert["last_seen"])
        print("Peak Attempts in 5 Minutes:", alert["peak_interval"])

else:
    print("No persistent SSH attack patterns detected.")

	
print("\n===== TIME-BASED SECURITY ALERTS =====")

if alerts:

    for alert in alerts:

        print("\nWARNING: Suspicious login activity detected!")

        print("Source IP:", alert["ip"])
        print("Failed attempts:", alert["attempts"])
        print("First attempt:", alert["first_attempt"])
        print("Last attempt:", alert["last_attempt"])

else:
    print("No time-based suspicious activity detected.")


print("\n===== AUTHENTICATION CORRELATION ALERTS =====")

if correlated_alerts:

    for alert in correlated_alerts:

        print("\nWARNING: Suspicious authentication sequence!")

        print("Source IP:", alert["ip"])
        print("Failed attempts:", alert["failed_attempts"])
        print("First failure:", alert["first_failure"])
        print("Last failure:", alert["last_failure"])
        print("Successful login:", alert["successful_login"])

else:
    print("No suspicious authentication correlation detected.")

security_events = []

# Export Feature 8 attack pattern alerts

for alert in pattern_alerts:

    security_events.append({
        "Timestamp": str(alert["last_seen"]),
        "Event Type": "SSH_PERSISTENT_ATTACK_PATTERN",
        "Username": "Multiple/Unknown",
        "Source IP": alert["ip"],
        "Severity": "HIGH",
        "Description": (
            f'{alert["attempts"]} failed SSH attempts across '
            f'{alert["intervals"]} five-minute intervals. '
            f'Attack duration: {alert["duration"]}'
        )
    })

# Export Time-based alerts

for alert in alerts:

	security_events.append({
		"Timestamp": str(alert["last_attempt"]),
        	"Event Type": "TIME_BASED_SSH_ALERT",
        	"Username": alert["username"],
        	"Source IP": alert["ip"],
        	"Severity": "HIGH",
        	"Description": (
            		f'{alert["attempts"]} failed login attempts '
            		f'within the detection window'
        	)
	})
	
# Export Feature 7 advanced brute-force alerts

for alert in advanced_alerts:

    security_events.append({
        "Timestamp": str(alert["timestamp"]),
        "Event Type": alert["type"],
        "Username": alert["username"],
        "Source IP": alert["ip"],
        "Severity": "HIGH",
        "Description": (
            f'{alert["count"]} failed SSH attempts '
            f'detected within 60 seconds'
        )
    })

# Export authentication correlation alerts

for alert in correlated_alerts:

	security_events.append({
		"Timestamp": str(alert["successful_login"]),
        	"Event Type": "AUTHENTICATION_CORRELATED_ALERT",
        	"Username": alert["username"],
        	"Source IP": alert["ip"],
        	"Severity": "CRITICAL",
        	"Description": (
            		f'{alert["failed_attempts"]} failed attempts '
            		f'followed by successful login'
        	)
	})

# Collect SUDO security events

print("\nCollecting SUDO activity...")

sudo_events = monitor_sudo_activity()

# Combine SSH and SUDO events

security_events.extend(sudo_events)

# ===== FEATURE 9: THREAT INTELLIGENCE =====

print("\n===== THREAT INTELLIGENCE ANALYSIS =====")

suspicious_ips = set()

for alert_groups in [alerts, advanced_alerts, pattern_alerts, correlated_alerts]:
	for alert in alert_groups:
		
		raw_ips = alert.get("ip", "")
		
		for ip in raw_ips.split(","):
			ip = ip.strip()

			if ip:
				suspicious_ips.add(ip)

threat_events = []

for ip in suspicious_ips:

	result = check_ip_reputation(ip)
	
	print("\nIP Address:", result["ip"])
	print("Threat Status:", result["status"])
	print("Abuse Score:", result["score"])
	print("Total Reports:", result["reports"])

	if result["status"] == "MALICIOUS":
		severity = "CRITICAL"

	elif result["status"] == "SUSPICIOUS":
		severity = "HIGH"

	elif result["status"] == "LOW_RISK":
		severity = "INFO"

	else:
		continue

	threat_events.append({
		"Timestamp":str(datetime.now()),
		"Event Type": "THREAT_INTELLIGENCE_MATCH",
		"Username":"UNKNOWN",
		"Source IP":ip,
		"Severity":severity,
		"Description": (
			f'AbuseIPDB status: {result["status"]}; '
			f'Score: {result["score"]}; '
			f'Reports: {result["reports"]}'
		)
	})
	
security_events.extend(threat_events)

print("\nThreat intelligence checks completed:", len(suspicious_ips))
print("Threat intelligence events:", len(threat_events))

print("\nStarting Incident Investigation...")

incidents = investigate_incidents(security_events)

display_incident_report(incidents)
export_incident_reports(incidents)
# Generate CSV report

export_security_report(security_events)

print("\n===== CONSOLIDATED SECURITY REPORT =====")
print(f"Total security events: {len(security_events)}")
print(f"SSH events: {len(security_events) - len(sudo_events)}")
print(f"SUDO events: {len(sudo_events)}")
