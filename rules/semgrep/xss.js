const express = require("express");
const swig = require("swig");
const nunjucks = require("nunjucks");
const needle = require("needle");
const escapeHtml = require("escape-html");
const app = express();

// ruleid: appsec-js-xss-template-autoescape-disabled
swig.setDefaults({ autoescape: false });

// ruleid: appsec-js-xss-template-autoescape-disabled
nunjucks.configure("views", { autoescape: false, express: app });

// ok: appsec-js-xss-template-autoescape-disabled
swig.setDefaults({ autoescape: true });

// ok: appsec-js-xss-template-autoescape-disabled
nunjucks.configure("views", { autoescape: true, express: app });

app.get("/hello", (req, res) => {
  // ruleid: appsec-js-xss-response-write-tainted
  res.send("<h1>Hello " + req.query.name + "</h1>");
});

app.get("/echo", (req, res) => {
  const msg = req.body.msg;
  // ruleid: appsec-js-xss-response-write-tainted
  res.write(msg);
  res.end();
});

app.get("/proxy", (req, res) => {
  needle.get("https://example.com/" + req.query.symbol, (err, resp, body) => {
    // ruleid: appsec-js-xss-response-write-tainted
    res.write(body);
    res.end();
  });
});

const hbs = require("handlebars");
// ruleid: appsec-js-xss-template-autoescape-disabled
const tpl = hbs.compile("<p>{{x}}</p>", { noEscape: true });

server.get("/greet", (request, reply) => {
  // ruleid: appsec-js-xss-response-write-tainted
  reply.send("<p>" + request.query.q + "</p>");
});

app.get("/attr", (req, res) => {
  // ruleid: appsec-js-xss-response-write-tainted
  res.send('<a href="' + encodeURIComponent(req.query.u) + '">x</a>');
  // ruleid: appsec-js-xss-response-write-tainted
  res.send("<p>" + escape(req.query.v) + "</p>");
});

app.get("/safe", (req, res) => {
  // ok: appsec-js-xss-response-write-tainted
  res.send("<h1>Hello " + escapeHtml(req.query.name) + "</h1>");
  // ok: appsec-js-xss-response-write-tainted
  res.send({ name: req.query.name });
  // ok: appsec-js-xss-response-write-tainted
  res.send("<h1>Static</h1>");
  // ok: appsec-js-xss-response-write-tainted
  res.send("Total " + parseInt(req.query.n, 10));
});
