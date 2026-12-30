const choices = document.querySelector("#choices");
const results = document.querySelector("#results");
const message = document.querySelector("#message");
let csrfToken;

function showError() {
  message.textContent = "Request failed. Please try again.";
}

async function loadOptions() {
  const response = await fetch("/api/options");
  if (!response.ok) throw new Error("Could not load voting options");
  const data = await response.json();
  csrfToken = data.csrf_token;
  choices.innerHTML = "";
  data.options.forEach((season) => {
    const button = document.createElement("button");
    button.textContent = season[0].toUpperCase() + season.slice(1);
    button.addEventListener("click", () => { submitVote(season).catch(showError); });
    choices.appendChild(button);
  });
}

async function submitVote(season) {
  const response = await fetch("/api/votes", {
    method: "POST",
    headers: {"content-type": "application/json", "X-CSRFToken": csrfToken},
    body: JSON.stringify({season})
  });
  const data = await response.json();
  message.textContent = response.ok ? `Vote recorded for ${data.season}.` : data.error;
  if (response.status === 400) {
    // Refresh expired CSRF/session state, but do not automatically repeat a write.
    await loadOptions();
  }
  await loadResults();
}

async function loadResults() {
  const response = await fetch("/api/results");
  const data = await response.json();
  results.innerHTML = "";
  Object.entries(data.results).forEach(([season, count]) => {
    const row = document.createElement("div");
    row.className = "result-row";
    const label = document.createElement("span");
    label.textContent = season;
    const total = document.createElement("strong");
    total.textContent = String(count);
    row.append(label, total);
    results.appendChild(row);
  });
}

loadOptions().catch(showError);
loadResults().catch(showError);
setInterval(() => { loadResults().catch(showError); }, 5000);
