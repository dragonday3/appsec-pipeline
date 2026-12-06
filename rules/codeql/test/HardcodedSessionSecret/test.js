const express = require("express");
const session = require("express-session");
const cookieParser = require("cookie-parser");
const cookieSession = require("cookie-session");
const app = express();

const SECRET = "keyboard cat";
app.use(session({ secret: SECRET })); // vulnerable via constant
app.use(session({ secret: "inline-secret" })); // vulnerable
app.use(cookieParser("another literal")); // vulnerable
app.use(cookieParser(["rotating-one", process.env.SECOND])); // vulnerable: array element
app.use(cookieSession({ secret: "cs-literal" })); // vulnerable

const sessionMw = require("express-session");
const server = express();
server.use(sessionMw({ secret: "abc123" })); // vulnerable, other names

app.use(session({ secret: process.env.SESSION_SECRET })); // ok
app.use(cookieParser(process.env.COOKIE_SECRET)); // ok
app.use(cookieParser([process.env.A, process.env.B])); // ok
