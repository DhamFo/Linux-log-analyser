import re
import subprocess
from datetime import datetime

def monitor_sudo_activity():

	print("\n===== SUDO ACTIVITY MONITORING =====\n")

	try:
		result = subprocess.run(["sudo", "journalctl", "--no-pager"], capture_output=True , text=True, check=True)

		logs = result.stdout.splitlines()
		detected = 0
		for log in logs:

			# Ignore entries unrelated to sudo

			if not re.search(r"sudo\[\d+\]:", log):
				continue

			# Detect failed sudo authentication

			if "authentication failure" in log.lower() or "incorrect password" in log.lower():

				user = re.search(r"user=(\w+)",log)
				username = user.group(1) if user else "Unknown"

				print("WARNING: Failed sudo authentication!")
				print(f"User: {username}")
				print(f"Log: {log}\n")

				detected += 1

			# Detect successful sudo command execution
			elif "COMMAND=" in log:

				user = re.search(r"sudo\[\d+\]:\s+(\w+)\s*:", log)
				timestamp = re.search(r"^(\S+\s+\S+\s+\S+)", log)
				command = re.search(r"COMMAND=(.*)", log)

				username = user.group(1) if user else "Unknown"
				executed_command = command.group(1) if command else "Unknown"
				timestamp_event = timestamp.group(1) if timestamp else "Unknown"

				print("SUDO COMMAND DETECTED")
				print(f"User: {username}")
				print(f"Command: {executed_command}")
				print(f"Timestamp: {timestamp_event}")
				print(f"Log: {log}\n")

				detected +=1
		if detected == 0:
           		 print("No sudo activity detected.")

		print(f"Total events detected: {detected}")
	except subprocess.CalledProcessError as e:
		print(f"Error: {e}")

if __name__ == "__main__":

	monitor_sudo_activity()
