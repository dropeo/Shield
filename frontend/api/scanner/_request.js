// One request of the site scanner. It lives apart from scan.js so it can be tested against a local server.
import dns from "node:dns/promises";
import http from "node:http";
import https from "node:https";
import { privateIp } from "./_rules.js";

const REQUEST_MS = 8000;

// Resolves and validates at connect time, so a DNS answer that changes between the check in
// guard() and the actual request (DNS rebinding) still cannot reach an internal address.
export function safeLookup(host, opts, cb) {
  dns.lookup(host, { ...opts, all: true }).then((addrs) => {
    if (!addrs.length || addrs.some((a) => privateIp(a.address))) return cb(Object.assign(new Error("private address"), { code: "EPRIVATE" }));
    opts.all ? cb(null, addrs) : cb(null, addrs[0].address, addrs[0].family);
  }, cb);
}

// The limit covers the whole request. A socket timeout only counts silence, so a site that sends
// one header byte every few seconds could hold the function open for as long as it wanted.
export function request(url, deadline, ms = REQUEST_MS) {
  const limit = AbortSignal.timeout(ms);
  const signal = deadline ? AbortSignal.any([deadline, limit]) : limit;
  return new Promise((resolve, reject) => {
    const client = url.protocol === "https:" ? https : http;
    const req = client.get(url, { lookup: safeLookup, signal, headers: { "User-Agent": "CyberShield-Scanner/1.0 (passive header check)" } }, (res) => {
      const headers = new Headers();
      for (const [k, v] of Object.entries(res.headers)) for (const x of [].concat(v)) headers.append(k, x);
      res.destroy(); // headers only: close the connection instead of downloading the page, however large it is
      resolve({ status: res.statusCode, headers });
    });
    req.on("error", (e) => reject(signal.aborted ? Object.assign(new Error("timeout"), { code: "ETIMEDOUT" }) : e));
  });
}
