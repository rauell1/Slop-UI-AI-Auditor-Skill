# Action self-test fixture

`server.js` contains exactly one known finding (a Critical SSRF from `req.query.url` into `fetch`).
The self-test workflow runs the action on this folder and expects the severity gate to fail.
