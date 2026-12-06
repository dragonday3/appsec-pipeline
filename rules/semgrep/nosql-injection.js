const express = require("express");
const app = express();

app.get("/items", (req, res, db) => {
  const threshold = req.query.threshold;
  // ruleid: appsec-js-nosql-where-tainted, appsec-js-nosql-where-dynamic-string
  db.collection("items").find({ $where: `this.stocks > '${req.query.threshold}'` });
  // ruleid: appsec-js-nosql-where-tainted, appsec-js-nosql-operator-injection
  db.collection("items").find({ $where: req.query.filter });
});

function other(api, accounts) {
  api.get("/f", (request, reply, database) => {
    // ruleid: appsec-js-nosql-where-tainted, appsec-js-nosql-operator-injection
    database.collection("c").find({ $where: request.query.expr });
    // ruleid: appsec-js-nosql-operator-injection
    accounts.findOne({ email: request.body.email });
  });
}

function dynamicWhere(userId, threshold) {
  // ruleid: appsec-js-nosql-where-dynamic-string
  return { $where: `this.userId == ${userId} && this.stocks > '${threshold}'` };
}

function concatWhere(name) {
  // ruleid: appsec-js-nosql-where-dynamic-string
  return { $where: "this.name == '" + name + "'" };
}

function reversedConcat(n) {
  // ruleid: appsec-js-nosql-where-dynamic-string
  return { $where: n + " > this.qty" };
}

function numericSum(a, b) {
  // ok: appsec-js-nosql-where-dynamic-string
  return { $where: a + b };
}

function safeWhere() {
  // ok: appsec-js-nosql-where-dynamic-string
  return { $where: "this.stocks > 5" };
}

function safeNumeric(userId) {
  // ok: appsec-js-nosql-where-dynamic-string
  return { stocks: { $gt: parseInt(userId, 10) } };
}

app.post("/login", (req, res, users) => {
  // ruleid: appsec-js-nosql-operator-injection
  users.findOne({ userName: req.body.userName });
  const { email } = req.body;
  // ruleid: appsec-js-nosql-operator-injection
  users.find({ email: email });
  // ok: appsec-js-nosql-operator-injection
  users.findOne({ userName: String(req.body.userName) });
  // ok: appsec-js-nosql-operator-injection
  users.findOne({ userName: req.body.userName.toString() });
  // ok: appsec-js-nosql-operator-injection
  users.findOne({ userName: "admin" });
});
