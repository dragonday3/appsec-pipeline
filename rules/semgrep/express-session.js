const express = require("express");
const session = require("express-session");
const app = express();

// ruleid: appsec-js-session-cookie-not-secure, appsec-js-session-no-expiry
app.use(session({
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false
}));

// ruleid: appsec-js-session-secret-hardcoded
app.use(session({ secret: "keyboard cat", cookie: { secure: true, maxAge: 60000 } }));

app.use(session({
  secret: process.env.SESSION_SECRET,
  // ruleid: appsec-js-session-cookie-secure-false
  cookie: { secure: false, maxAge: 60000 }
}));

app.use(session({
  secret: process.env.SESSION_SECRET,
  // ruleid: appsec-js-session-cookie-httponly-false
  cookie: { httpOnly: false, secure: true, maxAge: 60000 }
}));

// ok: appsec-js-session-cookie-not-secure
app.use(session({
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, secure: true, maxAge: 30 * 60 * 1000 }
}));

app.post("/login", (req, res) => {
  // ruleid: appsec-js-session-fixation-no-regenerate
  req.session.userId = req.body.id;
  res.redirect("/");
});

app.post("/login2", (req, res) => {
  const user = { _id: 1 };
  req.session.regenerate(() => {
    // ok: appsec-js-session-fixation-no-regenerate
    req.session.userId = user._id;
    res.redirect("/");
  });
});

app.post("/cart", (req, res) => {
  // ok: appsec-js-session-fixation-no-regenerate
  req.session.cart = req.body.cart;
  res.end();
});

const cookieParser = require("cookie-parser");
// ruleid: appsec-js-session-secret-hardcoded
app.use(cookieParser("a-literal-signing-secret"));
// ruleid: appsec-js-session-secret-hardcoded
app.use(cookieParser(["old-literal-secret", "new-literal-secret"]));
// ok: appsec-js-session-secret-hardcoded
app.use(cookieParser(process.env.COOKIE_SECRET));
// ok: appsec-js-session-secret-hardcoded
app.use(cookieParser());

const expressSession = require("express-session");
// ruleid: appsec-js-session-cookie-not-secure, appsec-js-session-no-expiry
server.use(expressSession({ secret: process.env.S, resave: false, saveUninitialized: false }));
// ruleid: appsec-js-session-secret-hardcoded
server.use(expressSession({ secret: "literal-secret-value", cookie: { secure: true, maxAge: 1000 } }));

server.post("/signin", (request, reply) => {
  // ruleid: appsec-js-session-fixation-no-regenerate
  request.session.accountId = request.body.account;
  reply.end();
});
