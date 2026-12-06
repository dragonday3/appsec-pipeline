const express = require("express");
const app = express();

app.get("/learn", (req, res) => {
  // ruleid: appsec-js-open-redirect
  return res.redirect(req.query.url);
});

app.get("/go", (req, res) => {
  const next = req.body.next;
  // ruleid: appsec-js-open-redirect
  res.redirect(302, next);
});

app.get("/back", (req, res) => {
  // ruleid: appsec-js-open-redirect
  res.redirect(req.headers.referer);
});

server.get("/to", (request, reply) => {
  // ruleid: appsec-js-open-redirect
  reply.redirect(request.query.dest);
});

app.get("/safe", (req, res) => {
  // ok: appsec-js-open-redirect
  res.redirect("/dashboard");
  // ok: appsec-js-open-redirect
  res.redirect("/items/" + encodeURIComponent(req.query.id));
  // ok: appsec-js-open-redirect
  res.redirect("/items?id=" + req.query.id);
  // ok: appsec-js-open-redirect
  res.redirect(302, "/home");
});
