"use strict";
const express = require("express");
const { exec } = require("child_process");

const app = express();
app.disable("x-powered-by");
app.use(express.json({ limit: "10kb" }));

const NOTES = new Map();
let nextId = 1;

app.get("/health", (_req, res) => res.json({ ok: true }));

app.post("/notes", (req, res) => {
  const text = req.body && req.body.text;
  if (typeof text !== "string" || text.length === 0 || text.length > 500) {
    return res.status(400).json({ error: "text must be a string of 1 to 500 characters" });
  }
  const id = nextId++;
  NOTES.set(id, text);
  return res.status(201).json({ id });
});

app.get("/notes/:id", (req, res) => {
  const text = NOTES.get(Number.parseInt(req.params.id, 10));
  if (text === undefined) return res.status(404).json({ error: "not found" });
  return res.json({ text });
});

// DEMO ONLY, NEVER MERGE: a deliberate OS command injection, to show the security gate blocking a PR.
// The query parameter reaches a shell unescaped: /ping?host=127.0.0.1;id runs `id`.
app.get("/ping", (req, res) => {
  exec("ping -c 1 " + req.query.host, (_err, stdout) => res.type("text/plain").send(stdout));
});

if (require.main === module) {
  app.listen(Number(process.env.PORT) || 3000, "127.0.0.1");
}
module.exports = app;
