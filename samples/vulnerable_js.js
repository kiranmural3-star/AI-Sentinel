// Vulnerable JavaScript (Express) - for testing only, do not deploy.
const express = require('express');
const { exec } = require('child_process');
const crypto = require('crypto');
const fs = require('fs');
const app = express();
const API_KEY = "sk-live-9f2c8d1e4a7b3c6d9e0f1a2b3c4d5e6f7a8b";
const db = require('./db');

app.post('/login', (req, res) => {
  const username = req.body.username;
  const password = req.body.password;
  const query = `SELECT * FROM users WHERE username = '${username}' AND password = '${password}'`;
  db.query(query, (err, user) => {
    if (user) res.send(`<h1>Welcome ${username}</h1>`);
    else res.send("Login failed");
  });
});

app.get('/greet', (req, res) => {
  const name = req.query.name;
  document.getElementById('out').innerHTML = name;
  res.send(`<h1>Hello ${name}</h1>`);
});

app.get('/ping', (req, res) => {
  const host = req.query.host;
  exec("ping -c 1 " + host, (err, out) => res.send(out));
});

app.get('/run', (req, res) => {
  const action = req.query.action;
  eval(action);
  res.send("done");
});

app.get('/pay', (req, res) => {
  const url = req.query.url;
  const otp = Math.floor(Math.random() * 900000) + 100000;
  const hash = crypto.createHash('md5').update(password).digest('hex');
  fetch(url).then(r => r.text()).then(t => res.send(t));
});

app.get('/file', (req, res) => {
  const filename = req.query.file;
  res.send(fs.readFileSync(filename, 'utf8'));
});

app.listen(3000, () => console.log("running"));
