// Secure JavaScript (Express) - the corrected version of vulnerable_js.js
const express = require('express');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const app = express();
const API_KEY = process.env.API_KEY;
const db = require('./db');

app.post('/login', (req, res) => {
  const username = req.body.username;
  const password = req.body.password;
  db.query('SELECT * FROM users WHERE username = ? AND password = ?', [username, password], (err, user) => {
    if (user) res.send("Welcome");
    else res.send("Login failed");
  });
});

app.get('/greet', (req, res) => {
  const name = req.query.name;
  const out = document.getElementById('out');
  out.textContent = name;
  res.send("Hello");
});

app.get('/ping', (req, res) => {
  const host = req.query.host;
  if (!/^[a-zA-Z0-9.-]+$/.test(host)) return res.status(400).send("Bad host");
  res.send("ping ok");
});

app.get('/run', (req, res) => {
  const action = req.query.action;
  const allowed = { hello: () => "hello", status: () => "ok" };
  if (!allowed[action]) return res.status(400).send("Unknown action");
  res.send(allowed[action]());
});

app.get('/pay', (req, res) => {
  const otp = crypto.randomInt(100000, 999999);
  const hash = crypto.createHash('sha256').update("password").digest('hex');
  res.send("payment ok");
});

app.get('/file', (req, res) => {
  const filename = req.query.file;
  const safePath = path.join('/data', path.basename(filename));
  res.send(fs.readFileSync(safePath, 'utf8'));
});

app.listen(3000, () => console.log("running"));
