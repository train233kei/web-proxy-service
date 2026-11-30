// Render build step: writes config.js from the PROXY_BASE environment variable.
const fs = require("fs");
const path = require("path");
const base = (process.env.PROXY_BASE || "http://localhost:8787").replace(/\/+$/, "");
if (!/^https?:\/\/[^\s"'<>]+$/.test(base)) {
  console.error("Invalid PROXY_BASE:", base);
  process.exit(1);
}
fs.writeFileSync(path.join(__dirname, "config.js"), `window.PROXY_CONFIG = ${JSON.stringify({ proxyBase: base })};\n`);
console.log("config.js written with PROXY_BASE =", base);
