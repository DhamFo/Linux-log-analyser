import re
import subprocess
from datetime import datetime

def monitor_sudo_activity():

	print("\n===== SUDO ACTIVITY MONITORING =====\n")

	failed_attempts = {}
	security_events = []

	try:
		result = subprocess.run(["sudo", "journalctl", "--since", "24 hours ago" , "--no-pager"], capture_output=True , text=True, check=True)

		logs = result.stdout.splitlines()
		detected = 0

		for log in logs:

			# Ignore entries unrelated to sudo

			if not re.search(r"sudo\[\d+\]:", log):
				continue

			timestamp_match = re.search(r"^(\S+\s+\S+\s+\S+)", log)
			timestamp = (timestamp_match.group(1)if timestamp_match else "Unknown")

			# Detect failed sudo authentication

			if "authentication failure" in log.lower() or "incorrect password" in log.lower():

				user = re.search(r"user=(\w+)",log)
				username = user.group(1) if user else "Unknown"

				security_events.append({

					"Timestamp":timestamp,
					"Event Type": "SUDO_FAILURE",
					"Username": username,
					"Source IP":"LOCAL",
					"Severity": "HIGH",
					"Description":"Failed sudo authentication"
				})

				failed_attempts[username] = (failed_attempts.get(username, 0) + 1)

				print("WARNING: Failed sudo authentication!")
				print(f"User: {username}")

				detected += 1

			# Detect successful sudo command execution

			elif "COMMAND=" in log:

				user = re.search(r"sudo\[\d+\]:\s+(\w+)\s*:", log)
				timestamp = re.search(r"^(\S+\s+\S+\s+\S+)", log)
				command = re.search(r"COMMAND=(.*)", log)
	
				if command and "journalctl" in command.group(1):
					continue
					
				username = user.group(1) if user else "Unknown"
				executed_command = command.group(1) if command else "Unknown"
				timestamp_event = timestamp.group(1) if timestamp else "Unknown"

				# Suspicious administrative command detection

				suspicious_command = ["useradd", "usermod", "passwd", "visudo", "iptables", "systemctl disable", "systemctl stop", "chmod", "chown"]
				command_lower = executed_command.lower()

				matched_command = None
				for suspicious in suspicious_command:

					if suspicious in command_lower:

						matched_command = suspicious

				if matched_command:
					print("[HIGH ALERT] Sensitive administrative command detected!")
					Event_type = "Sensitive sudo command"
					severity = "HIGH"

				else:
					Event_type = "Sudo Command"
					severity = "LOW"

				security_events.append({

                                        "Timestamp":timestamp_event,
                                        "Event Type":Event_type,
                                        "Username": username,
                                        "Source IP":"LOCAL",
                                        "Severity": severity,
                                        "Description":executed_command
                                })

				print("SUDO COMMAND DETECTED")
				print(f"User: {username}")
				print(f"Command: {executed_command}")

				detected +=1

		# ===== 5-MINUTE REPEATED FAILURE DETECTION =====

		recent_result = subprocess.run(
		    [
			"sudo", "journalctl",
			"--since", "5 minutes ago",
			"--no-pager"
		    ],
		    capture_output=True,
		    text=True,
		    check=True
		)

		recent_logs = recent_result.stdout.splitlines()

		recent_failures = {}

		for log in recent_logs:

		    if not re.search(r"sudo\[\d+\]:", log):
		    	continue	

		    if ("authentication failure" in log.lower() or "incorrect password" in log.lower()):
		    	user = re.search(r"user=(\w+)", log)
		    	username = user.group(1) if user else "Unknown"
		    	recent_failures[username] = (recent_failures.get(username, 0) + 1)
		
		print("===== REPEATED SUDO FAILURE DETECTION =====\n")

		for username, count in recent_failures.items():

			if count >= 3:
				print(f"[HIGH ALERT] {username}: {count} failures")

				security_events.append({

                                        "Timestamp":"5-minute detection window",
                                        "Event Type":"REPEATED_SUDO_FAILURE",
                                        "Username": username,
                                        "Source IP":"LOCAL",
                                        "Severity": "HIGH",
                                        "Description":f"{count} sudo authentication failures within 5 minutes"
                                })

		if detected == 0:
           		 print("No sudo activity detected.")

		print(f"Total events detected: {detected}")

		return security_events

	except subprocess.CalledProcessError as e:
		print(f"Error: {e}")
		return []
if __name__ == "__main__":

	events  = monitor_sudo_activity()

	print(f"\nCollected CSV events: {len(events)}")
