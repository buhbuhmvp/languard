const BASE = "/api";

async function call(path, { method = "GET", token = "", body } = {}) {
  const headers = {};
  if (token) headers["X-LanGuard-Token"] = token;
  if (body) headers["Content-Type"] = "application/json";
  const res = await fetch(BASE + path, {
    method,
    headers,
    body: body ? JSON.stringify(body) : undefined,
  });
  let data = null;
  try {
    data = await res.json();
  } catch {
    data = { error: `HTTP ${res.status} with no JSON body` };
  }
  if (!res.ok) {
    const err = new Error(data.error || `HTTP ${res.status}`);
    err.status = res.status;
    err.needsElevation = Boolean(data.needs_elevation);
    throw err;
  }
  return data;
}

export const api = {
  health: () => call("/health"),
  devices: () => call("/devices"),
  findings: () => call("/findings"),
  blocks: () => call("/blocks"),
  audit: (limit = 50) => call(`/audit?limit=${limit}`),
  scan: (token) => call("/scan", { method: "POST", token, body: {} }),
  block: (token, ip, ports) => call("/block", { method: "POST", token, body: { ip, ports } }),
  unblock: (token, ip) => call("/unblock", { method: "POST", token, body: { ip } }),
  pause: (token, ip, minutes) =>
    call("/pause", { method: "POST", token, body: { ip, minutes } }),
};
