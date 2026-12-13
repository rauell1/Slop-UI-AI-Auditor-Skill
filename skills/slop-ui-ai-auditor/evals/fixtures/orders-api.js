import express from 'express';

const app = express();
app.use(express.json());

app.use((req, res, next) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  next();
});

app.get('/api/orders', async (req, res) => {
  const status = req.query.status;
  const rows = await db.query(`SELECT id, total, status FROM orders WHERE status = '${status}'`);
  res.json({ orders: rows });
});

app.post('/api/orders/notify', async (req, res) => {
  const targetUrl = req.body.webhookUrl;
  const upstream = await fetch(targetUrl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ event: 'order.updated' }),
  });
  res.json({ ok: upstream.ok });
});

app.delete('/api/orders/:id', (req, res) => {
  // TODO: implement auth check and deletion logic
  res.json({ deleted: true });
});

export default app;
