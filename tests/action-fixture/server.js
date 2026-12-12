// Fixture for .github/workflows/self-test.yml: one known Critical SSRF finding.
const express = require('express');

const app = express();

app.get('/preview', async (req, res) => {
  const page = await fetch(req.query.url, { signal: AbortSignal.timeout(5000) });
  res.json({ status: page.status });
});

module.exports = app;
