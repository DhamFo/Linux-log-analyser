fetch("../dashboard_data.json")
	.then(response => {
		if (!response.ok) {
            		throw new Error("Could not load dashboard JSON");
        	}
        	return response.json();
    })
	
	.then(data => {
		
		const summary = data.summary;
		
		document.getElementById("total-events").textContent = summary.total_events;
		document.getElementById("failed-logins").textContent = summary.failed_login;
		document.getElementById("suspicious-ips").textContent = summary.suspicious_ip;
		document.getElementById("sudo-activity").textContent = summary.sudo_events;
		
		const ctx = document.getElementById("securityChart");

		new Chart(ctx, {
			type: "bar",
			data: {
				labels: Object.keys(data.event_types),
				datasets: [{
					label: "Security Events",
			    		data: Object.values(data.event_types),
			    		backgroundColor: "#38bdf8"
				}]
			},
			options: {
				responsive:true,
				maintainAspectRatio:false,
				scales: {
					y: {
						beginAtZero:true
					}
				}
			}
		});
		
		const alerts = document.getElementById("alerts")
		alerts.innerHTML = ""
		
		data.events.forEach(event => {
				const item = document.createElement("p")
				
				item.textContent = `${event.Timestamp} | ${event["Event Type"]} | ${event.Severity}`
				
				alerts.appendChild(item);
		})
	})
	.catch(error => {
		console.error("Dashboard loading error:", error)
	})













