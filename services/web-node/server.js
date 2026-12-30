import express from "express";

const app = express();
app.disable("x-powered-by");
const port = process.env.PORT || 3000;
const apiBaseUrl = process.env.API_BASE_URL || "http://localhost:8000";

app.use(express.json());
app.use(express.static("public"));

app.get("/api/options", async (req, res) => {
  const response = await fetch(`${apiBaseUrl}/options`, {
    headers: {cookie: req.get("cookie") || ""},
    redirect: "error"
  });
  // Preserve the Flask session cookie through the same-origin proxy.
  for (const cookie of response.headers.getSetCookie()) {
    res.append("Set-Cookie", cookie);
  }
  res.set("Cache-Control", "no-store");
  res.status(response.status).json(await response.json());
});

app.post("/api/votes", async (req, res) => {
  const response = await fetch(`${apiBaseUrl}/votes`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      "cookie": req.get("cookie") || "",
      "X-CSRFToken": req.get("X-CSRFToken") || ""
    },
    redirect: "error",
    body: JSON.stringify(req.body)
  });
  res.status(response.status).json(await response.json());
});

app.get("/api/results", async (_req, res) => {
  const response = await fetch(`${apiBaseUrl}/results`);
  res.status(response.status).json(await response.json());
});

app.listen(port, () => {
  console.log(`Season voting web app listening on ${port}`);
});
