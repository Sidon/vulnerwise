// Example code for trying vulnerwise: imports two of the vulnerable packages.
const express = require("express");
const _ = require("lodash");

const app = express();
app.get("/", (req, res) => res.send(_.escape(req.query.name || "world")));
module.exports = app;
