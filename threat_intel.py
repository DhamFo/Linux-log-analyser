import os
import requests
import ipaddress

API_URL = "https://api.abuseipdb.com/api/v2/check"
API_KEY = os.getenv("ABUSEIPDB_API_KEY")

def check_ip_reputation(ip):

	try:
		address = ipaddress.ip_address(ip)

		if not address.is_global:
			return{
				"ip":ip,
				"status":"PRIVATE_OR_NON_GLOBAL",
				"score":0,
				"reports":0,
			}

		if not API_KEY:
			return{
				"ip":ip,
				"status":"API KEY MISSING",
				"score":0,
				"reports":0
			}

		headers = {
			"Key":API_KEY,
			"Accept":"application/json"
		}

		params = {
			"ipAddress":ip,
			"maxAgeInDays":90
		}

		response = requests.get(
			API_URL,
			headers=headers,
			params=params,
			timeout=10
		)

		response.raise_for_status()

		data = response.json()["data"]

		score = data["abuseConfidenceScore"]

		if score >= 75:
			status = "MALICIOUS"
		elif score >= 25:
			status = "SUSPICIOUS"
		else:
			status = "LOW_RISK"

		return{
			"ip":ip,
			"status":status,
			"score":score,
			"reports":data.get("totalReports", 0),
			"country":data.get("countryCode", "UNKNOWN")
		}

	except ValueError:
		return{
			"ip":ip,
			"status":"INVALID_IP",
			"score":0,
			"reports":0
		}
	except requests.exceptions.RequestException as error:
		print(f"Threat intelligence API error: {error}")

		return{
			"ip":ip,
			"status":"LOOKUP_IP",
			"score":0,
			"reports":0
		}
