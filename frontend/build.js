// Legacy static-site build. The frontend is now served by server.js (Render web service).
// When REDIRECT_TO is set, the old static site only forwards visitors to the new service.
const fs = require("fs");
const path = require("path");
const to = process.env.REDIRECT_TO || "";
if (!/^https:\/\/[^\s"'<>]+$/.test(to)) {
  console.log("REDIRECT_TO not set; nothing to build (use `node server.js`).");
  process.exit(0);
}
const html = `<!doctype html><html lang="ja"><head><meta charset="utf-8"><meta http-equiv="refresh" content="0;url=${to}"><title>移転しました</title></head><body><p><a href="${to}">${to}</a> へ移動しました。</p></body></html>\n`;
// The legacy static site publishes this directory, so overwrite index.html in the build checkout only.
fs.writeFileSync(path.join(__dirname, "index.html"), html);
fs.writeFileSync(path.join(__dirname, "app.js"), `location.replace(${JSON.stringify(to)});\n`);
console.log("legacy static site now redirects ->", to);
