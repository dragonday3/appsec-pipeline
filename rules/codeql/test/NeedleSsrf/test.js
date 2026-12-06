const express = require("express");
const needle = require("needle");
const app = express();

app.get("/fetch", (req, res) => {
  needle.get(req.query.url, (err, r, body) => res.send(body)); // vulnerable
});

app.get("/fetch2", (req, res) => {
  const target = req.query.base + req.query.path;
  needle.post(target, { a: 1 }, () => res.end()); // vulnerable
});

app.get("/fetch3", (req, res) => {
  needle.request("get", req.body.url, null, () => res.end()); // vulnerable
});

// other names for the library, router and request
const client = require("needle");
const web = express.Router();
web.put("/proxy/:id", (request, reply) => {
  client.put(request.params.id, {}, () => reply.end()); // vulnerable
});

app.get("/safe", (req, res) => {
  needle.get("https://api.example.com/items/" + parseInt(req.query.id, 10), () => res.end()); // ok
  needle.get("https://api.example.com/static", () => res.end()); // ok
});
