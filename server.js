// Startup file for ordinary Node hosting. Firebase does not use this file.
const fs = require("fs");
const http = require("http");
const path = require("path");

// Load .env BEFORE index.js, which reads MONGODB_URI as soon as it loads.
const envFile = path.join(__dirname, ".env");
if (fs.existsSync(envFile)) process.loadEnvFile(envFile);

const express = require("express");
const {api, cleanupExpiredCustomersScheduled} = require("./functions/index");

const server = express();
server.disable("x-powered-by");

// Serve the frontend only from ./public, never from the project folder,
// which holds .env and the server code.
server.use(express.static(path.join(__dirname, "public")));
// Page addresses such as /admin are handled by the frontend, so send index.html.
server.use((req, res, next) => {
  const isPage = req.method === "GET" &&
    !/^\/api(\/|$)/i.test(req.path) && !path.extname(req.path);
  if (!isPage) return next();
  res.sendFile(path.join(__dirname, "public", "index.html"));
});
server.use((req, res) => api(req, res));

const port = process.env.PORT || 3000;
http.createServer(server).listen(port, () => {
  console.log(`Server listening on ${port}`);
});

// Replaces the Firebase hourly schedule. Runs only while this process is up.
setInterval(async () => {
  try {
    await cleanupExpiredCustomersScheduled.run({});
  } catch (err) {
    console.error("Scheduled cleanup failed:", err);
  }
}, 60 * 60 * 1000);