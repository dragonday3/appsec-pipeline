const express = require("express");
const needle = require("needle");
const axios = require("axios");
const http = require("http");
const app = express();

app.get("/research", (req, res) => {
  const url = req.query.url + req.query.symbol;
  // ruleid: appsec-js-ssrf
  needle.get(url, (err, resp, body) => res.end(String(body)));
});

app.get("/fetch", async (req, res) => {
  // ruleid: appsec-js-ssrf
  const r = await axios.get(req.body.target);
  // ruleid: appsec-js-ssrf
  const f = await fetch(req.query.u);
  // ruleid: appsec-js-ssrf
  http.get(req.query.host, () => {});
  // ruleid: appsec-js-ssrf
  await axios({ url: req.params.u, method: "get" });
  res.json(r.data);
});

const got = require("got");
const superagent = require("superagent");
server.get("/pull", async (request, reply) => {
  // ruleid: appsec-js-ssrf
  await got(request.query.target);
  // ruleid: appsec-js-ssrf
  await superagent.get(request.body.src);
  reply.end();
});

app.get("/safe", async (req, res) => {
  // ok: appsec-js-ssrf
  needle.get("https://api.example.com/quote/" + encodeURIComponent(req.query.symbol), () => {});
  // ok: appsec-js-ssrf
  await axios.get("https://api.example.com/items/" + req.params.id);
  // ok: appsec-js-ssrf
  await fetch("https://api.example.com/static");
  // ok: appsec-js-ssrf
  http.get("http://localhost:4000/health", () => {});
});
