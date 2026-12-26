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
		document.getElementById("mitre-mapped-events").textContent = summary.mitre_mapped_events || 0;
		
		const tacticsContainer = document.getElementById("mitre-tactics");
		const tactics = data.mitre_summary?.tactics || {};
		
		
		tacticsContainer.innerHTML = "<h3>Detected Tactics</h3>";
		
		Object.entries(tactics).forEach(([tactic, count]) => {
			const item = document.createElement("p")
			item.textContent = `${tactic} : ${count} event(s)`
			tacticsContainer.appendChild(item)
		})
		
		const mitreTables = document.getElementById("mitre-table-body")
		
		mitreTables.innerHTML = ""
		
		data.events.forEach(event => {

            		const techniqueID = event["MITRE Technique ID"] || "N/A";
            		const tactic = event["MITRE Tactic"] || "Unmapped";
            		const technique = event["MITRE Technique"] || "Not classified";
            		const subTechniqueID = event["MITRE Sub-technique ID"] || "N/A";
            		
            		const row = document.createElement("tr")
            		
            		const values = [event["Event Type"], tactic, technique,	techniqueID, subTechniqueID];
            		
            		values.forEach((value, index) => {
            			
            			const cell = document.createElement("td");            			
            		
            			if (index === 3 && techniqueID !== "N/A"){
            				const link = document.createElement("a")
            				
					link.href = `https://attack.mitre.org/techniques/${techniqueID.replace(".", "/")}/`;
		    			link.textContent = techniqueID;
					link.target = "_blank";
					link.rel = "noopener noreferrer";
					link.style.color = "#38bdf8";

					cell.appendChild(link);

				} else if (index === 4 && subTechniqueID !== "N/A") {

					const link = document.createElement("a");

					link.href = `https://attack.mitre.org/techniques/${subTechniqueID.replace(".", "/")}/`;
					link.textContent = subTechniqueID;
					link.target = "_blank";
					link.rel = "noopener noreferrer";
					link.style.color = "#38bdf8";

					cell.appendChild(link);

				} else {
				    cell.textContent = value || "-";
				}

				row.appendChild(cell);
			});

			mitreTables.appendChild(row);
			
			const incidentTable = document.getElementById("incident-table-body")
			const incidents = data.incidents || []
			
			incidentTable.innerHTML = "";
			
			if (incidents.length === 0) {
            			incidentTable.innerHTML = `
                			<tr>
                    				<td colspan="8">No incidents found.</td>
                			</tr>`;
        		}
        		
        		incidents.forEach(incident => {
        			const row = document.createElement("tr")
        			
        			const values = [
        				incident["Incident ID"], 
					incident["Incident Type"],
					incident["Source IP"], 
					incident["Severity"], 
					incident["Total Events"], 
					incident["First Seen"], 
					incident["Last Seen"], 
					incident["Status"], 
				]
        		
        			values.forEach((value, index) => {
        				const cell = document.createElement("td")
        		
        				if(index === 3 || index === 7){
        					const badge = document.createElement("span")
        					const badgeValue = String(value || "UNKNOWN").toLowerCase();
        					
        					badge.className = "severity " + badgeValue;
                    				badge.textContent = value || "UNKNOWN";
                    				
                    				cell.appendChild(badge);
        				}else{
        					cell.textContent = value ?? "-";
        				}
   					
   					row.appendChild(cell)     				
        			})
        			incidentTable.appendChild(row)
        			
        			const detailsRow = document.createElement("tr");
				const detailsCell = document.createElement("td");
				detailsCell.colSpan = 8;

				const details = document.createElement("details");
				const heading = document.createElement("summary");
				heading.textContent = "View investigation details";
				
				const conclusion = document.createElement("p");
            			conclusion.textContent = "Conclusion: " + (incident["Conclusion"] || "Not available");
            			
				const evidenceHeading = document.createElement("h4");
				evidenceHeading.textContent = "Evidence";
				
				const evidenceList = document.createElement("ul");
				
				(incident["Evidence"] || []).forEach(item => {
					const li = document.createElement("li");
					li.textContent = typeof item === "string" ? item : JSON.stringify(item);
					evidenceList.appendChild(li);
				});
				
				const timelineHeading = document.createElement("h4");
            			timelineHeading.textContent = "Incident Timeline";
            			
            			const timelineList = document.createElement("ul");
            			
            			(incident["Timeline"] || []).forEach(event => {
					const li = document.createElement("li");

					li.textContent =
					    `${event.Timestamp || "-"} | ` +
					    `${event["Event Type"] || "-"} | ` +
					    `${event.Username || "-"} | ` +
					    `${event.Severity || "-"}`;

					timelineList.appendChild(li);
				});
				
				details.appendChild(heading)
				details.appendChild(conclusion)
				details.appendChild(evidenceHeading)
				details.appendChild(timelineHeading)
				details.appendChild(timelineList)
				
				detailsCell.appendChild(details)
				detailsRow.appendChild(detailsCell)
				incidentTable.appendChild(detailsRow)
        		})
        		
            	});
            		
            	if (data.events.length === 0) {
            		mitreTables.innerHTML = '<tr><td colspan="5">No MITRE events found.</td></tr>';
        	}	
            		    		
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
		alerts.innerHTML = `
			<div class=alert-controls>
				<input type="text" id="alert-search" placeholder="Search security events..."/>
			
				<select id="severity-filter">
				    <option value="all">All Severities</option>
				    <option value="high">HIGH</option>
				    <option value="medium">MEDIUM</option>
				    <option value="low">LOW</option>
				</select>
			</div>

			<div class="table-container">
				<table class="alert-table">
				    <thead>
					<tr>
					    <th>Timestamp</th>
					    <th>Event Type</th>
					    <th>Source IP</th>
					    <th>Severity</th>
					    <th>Description</th>
					</tr>
				    </thead>
				    <tbody id="alert-table-body"></tbody>
				</table>
			</div>
		`;
		
		const searchInput = document.getElementById("alert-search");
		const severityFilter = document.getElementById("severity-filter");
		const tableBody = document.getElementById("alert-table-body");
		
		function displayAlerts(){
		
			const searchValue = searchInput.value.toLowerCase();
			const selectedSeverity = severityFilter.value;
			
			const filterdEvents = data.events.filter(event => {
			
				const severity = (event.Severity || "").toLowerCase();
				
				const matchesSeverity = (
				selectedSeverity === "all" || severity === selectedSeverity);

				const matchesSearch = Object.values(event).some(value =>
				    String(value).toLowerCase().includes(searchValue)
				);

				return matchesSeverity && matchesSearch;
			});
			
			tableBody.innerHTML = "";
			
			filterdEvents.forEach(event => {
			
				const row = document.createElement("tr");

				const values = [
				    event.Timestamp,
				    event["Event Type"],
				    event["Source IP"],
				    event.Severity,
				    event.Description
				];

				values.forEach((value, index) => {
					const cell = document.createElement("td");

				    	if (index === 3) {
						const badge = document.createElement("span");
						const severity = String(value || "UNKNOWN").toLowerCase();

						badge.className = "severity " + severity;
						badge.textContent = value || "UNKNOWN";

						cell.appendChild(badge);
				    	} else {
						cell.textContent = value || "-";
				    	}

					row.appendChild(cell);
				})
        			tableBody.appendChild(row);
			})
			
			
			if (filterdEvents.length === 0) {
				const row = document.createElement("tr");
				const cell = document.createElement("td");

				cell.colSpan = 5;
				cell.textContent = "No matching security alerts found.";

				row.appendChild(cell);
				tableBody.appendChild(row);
			}
		}
		searchInput.addEventListener("input", displayAlerts);
		severityFilter.addEventListener("change", displayAlerts);

		displayAlerts();
	})
	.catch(error => {
		console.error("Dashboard loading error:", error)
	})













