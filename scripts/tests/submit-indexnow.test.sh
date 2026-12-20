#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/../.." && pwd -P)"
SUBMIT_SCRIPT="${REPO_ROOT}/scripts/submit-indexnow.mjs"

# 1. Verify dry-run parses the repository sitemap and IndexNow key cleanly.
DRY_OUT="$(node "$SUBMIT_SCRIPT" --dry-run)"
DRY_OUT="$DRY_OUT" node --input-type=module <<'EOF'
const parsed = JSON.parse(process.env.DRY_OUT || "");
if (parsed.mode !== "dry-run") throw new Error("expected dry-run mode");
if (parsed.payload.host !== "swift.micutu.com") {
    throw new Error("unexpected host: " + parsed.payload.host);
}
if (!parsed.payload.keyLocation.endsWith("/" + parsed.payload.key + ".txt")) {
    throw new Error("keyLocation mismatch: " + parsed.payload.keyLocation);
}
if (parsed.urlCount < 30) {
    throw new Error("expected >= 30 sitemap URLs, got " + parsed.urlCount);
}
EOF

# 2. Verify --submit against an isolated local loopback mock server (HTTP 202 + HTTP 500 error path).
SUBMIT_SCRIPT="$SUBMIT_SCRIPT" node --input-type=module <<'EOF'
import http from "node:http";
import { execFile } from "node:child_process";

const script = process.env.SUBMIT_SCRIPT;
let received = null;
let replyStatus = 202;

const runNode = args => new Promise(resolve => {
    execFile(process.execPath, args, { encoding: "utf8" }, (error, stdout, stderr) => {
        resolve({ status: error ? (error.code ?? 1) : 0, stdout, stderr });
    });
});

const server = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", c => chunks.push(c));
    req.on("end", () => {
        received = JSON.parse(Buffer.concat(chunks).toString("utf8"));
        res.writeHead(replyStatus, { "Content-Type": "text/plain" });
        res.end(replyStatus === 202 ? "accepted" : "upstream failure");
    });
});

await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
const { port } = server.address();
const endpoint = `http://127.0.0.1:${port}/indexnow`;

try {
    const ok = await runNode([script, "--submit", "--endpoint", endpoint]);
    if (ok.status !== 0) {
        throw new Error(`expected exit 0 on HTTP 202, got ${ok.status}: ${ok.stderr}`);
    }
    if (!received || received.host !== "swift.micutu.com" || !Array.isArray(received.urlList) || received.urlList.length < 30) {
        throw new Error("mock IndexNow server received invalid payload");
    }

    replyStatus = 500;
    const fail = await runNode([script, "--submit", "--endpoint", endpoint]);
    if (fail.status === 0) {
        throw new Error("expected non-zero exit on HTTP 500");
    }
} finally {
    server.close();
}
console.log("submit-indexnow contract tests passed.");
EOF
