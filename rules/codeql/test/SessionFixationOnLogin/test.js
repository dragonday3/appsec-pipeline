const express = require("express");
const app = express();
const router = express.Router();

app.post("/login", (req, res) => {
  const user = lookup(req.body.name);
  req.session.userId = user.id; // vulnerable
  res.redirect("/home");
});

app.post("/login2", function (req, res) {
  req.session.user = { name: req.body.name }; // vulnerable
  res.end();
});

// different names for request, response and router
router.post("/signin", function (request, response) {
  const acct = find(request.body.email);
  request.session.accountId = acct.id; // vulnerable
  response.end();
});

app.post("/ok-callback", (req, res) => {
  const user = lookup(req.body.name);
  req.session.regenerate(() => {
    req.session.userId = user.id; // ok: written inside the regenerate callback
    res.redirect("/home");
  });
});

app.post("/ok-before", (req, res) => {
  const user = lookup(req.body.name);
  req.session.regenerate(() => {});
  req.session.userId = user.id; // ok: regenerate precedes the write
  res.end();
});

app.post("/late-regenerate", (req, res) => {
  const user = lookup(req.body.name);
  req.session.userId = user.id; // vulnerable: regenerate comes only afterwards
  req.session.regenerate(() => res.end());
});

app.get("/names", (req, res) => {
  const ua = req.headers["user-agent"];
  req.session.userAgentSeen = ua; // ok: not an identity field
  req.session.loginAttempts = count(ua); // ok: not an identity field
  req.session.authNotice = ua; // ok: not an identity field
  res.end();
});
