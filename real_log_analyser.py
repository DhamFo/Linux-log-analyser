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

TIME_WINDOW = timedelta(seconds=60)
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
