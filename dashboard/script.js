document.getElementById("total-events").textContent = 45;
document.getElementById("failed-logins").textContent = 15;
document.getElementById("suspicious-ips").textContent = 3;
document.getElementById("sudo-activity").textContent = 12;

const ctx = document.getElementById("securityChart");

new Chart(ctx, {
	type: "bar",
	data: {
		labels: ["Failed Logins", "Sudo Activity", "Other Events"],
		datasets: [{
			label: "Security Events",
            		data: [15, 12, 18],
            		backgroundColor: [
                		"#ef4444",
                		"#38bdf8",
                		"#22c55e"
            		]
		}]
	},
	options: {
		responsive:true,
		maintainAspectRatio:true,
		scales: {
			y: {
				beginAtZero:true
			}
		}
	}
});
document.getElementById("alerts").innerHTML =
    "<p>Dashboard initialized. Waiting for security report integration.</p>";
