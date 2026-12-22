import re
from datetime import datetime, timedelta
from collections import Counter,defaultdict, deque
import ipaddress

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

with open(log_file, "r", errors = "replace") as f:
	for line in f:

		timestamp_str = line.split()[0]

		try:
			timestamp = datetime.fromisoformat(timestamp_str)
		except ValueError:
			continue

		match_ip = re.search(r'\bfrom\s+(\S+)',line)

		ip = None

		if match_ip:
			try:
				ip = str(ipaddress.ip_address(match_ip.group(1)))
			except ValueError:
                        	pass

		if re.search(r'Failed password|authentication failure|Failed publickey|Invalid user', line, re.IGNORECASE):
			failed += 1
			if ip:
				failed_ips[ip] +=1
				failed_events[ip].append(timestamp)

		elif re.search(r'Accepted password|Accepted publickey',line, re.IGNORECASE): 
			successful += 1
			if ip:
				succ_ips[ip] += 1
				successful_events[ip].append(timestamp)

for ip, timestamps in failed_events.items():

	window = deque()
	alert_generated = False

	for current_time in timestamps:

		window.append(current_time)

		while current_time - window[0] > TIME_WINDOW:
			window.popleft()

		if len(window) >= THRESHOLD:

			alerts.append({
				"ip":ip,
				"attempts":len(window),
				"first_attempt":window[0],
				"last_attempt":current_time
			})

			alert_generated = True
		elif len(window) < THRESHOLD:
			alert_generated = False


correlated_alerts = []

for alert in alerts:

	ip = alert["ip"]
	last_failed = alert["last_attempt"]

	for success_time in successful_events.get(ip, []):

		time_diff = success_time - last_failed

		if timedelta(0) <= time_diff <= CORRELATION_WINDOW:
			correlated_alerts.append({
                                "ip":ip,
                                "failed_attempts":alert["attempts"],
                                "first_failure":alert["first_attempt"],
                                "last_failure":last_failed,
				"successful_login": success_time
			})

			break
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
