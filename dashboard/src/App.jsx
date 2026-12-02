import React, { useCallback, useEffect, useMemo, useState } from "react";
import { api } from "./api.js";

const STATE_ORDER = { active: 0, idle: 1, gone: 2 };
const SEV_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

function Badge({ kind, children }) {
  return <span className={`badge ${kind}`}>{children}</span>;
}

function Banner({ children, tone = "info" }) {
  return <div className={`banner ${tone}`}>{children}</div>;
}

export default function App() {
  const [health, setHealth] = useState(null);
  const [devices, setDevices] = useState([]);
  const [counts, setCounts] = useState({});
  const [findings, setFindings] = useState([]);
  const [blocks, setBlocks] = useState([]);
  const [audit, setAudit] = useState([]);
  const [token, setToken] = useState(localStorage.getItem("languard-token") || "");
  const [msg, setMsg] = useState(null);
  const [busy, setBusy] = useState(false);
  const [filter, setFilter] = useState("all");
  const [tab, setTab] = useState("devices");

  const refresh = useCallback(async () => {
    try {
      const [h, d, f, b, a] = await Promise.all([
        api.health(),
        api.devices(),
        api.findings(),
        api.blocks(),
        api.audit(40),
      ]);
      setHealth(h);
      setDevices(d.devices);
      setCounts(d.counts);
      setFindings(f.findings);
      setBlocks(b.blocks);
      setAudit(a.records);
    } catch (e) {
      setMsg({ tone: "error", text: `Cannot reach the LanGuard API: ${e.message}` });
    }
  }, []);

  useEffect(() => {
    refresh();
    const t = setInterval(refresh, 15000);
    return () => clearInterval(t);
  }, [refresh]);

  const saveToken = (v) => {
    setToken(v);
    localStorage.setItem("languard-token", v);
  };

  const act = async (fn, label) => {
    if (!token) {
      setMsg({ tone: "warn", text: "Paste the API token first (printed by languard-server)." });
      return;
    }
    setBusy(true);
    setMsg(null);
    try {
      await fn();
      setMsg({ tone: "ok", text: `${label} succeeded.` });
      await refresh();
    } catch (e) {
      setMsg({
        tone: e.needsElevation ? "warn" : "error",
        text: e.needsElevation
          ? `${label} needs Administrator: ${e.message}`
          : `${label} failed: ${e.message}`,
      });
    } finally {
      setBusy(false);
    }
  };

  const shown = useMemo(() => {
    const list = devices.filter((d) => filter === "all" || d.state === filter);
    return [...list].sort((a, b) => {
      const s = (STATE_ORDER[a.state] ?? 9) - (STATE_ORDER[b.state] ?? 9);
      return s !== 0 ? s : a.ip.localeCompare(b.ip, undefined, { numeric: true });
    });
  }, [devices, filter]);

  const sortedFindings = useMemo(
    () => [...findings].sort((a, b) => (SEV_ORDER[a.severity] ?? 9) - (SEV_ORDER[b.severity] ?? 9)),
    [findings]
  );

  const elevated = health?.elevated;

  return (
    <div className="app">
      <header>
        <div>
          <h1>LanGuard</h1>
          <p className="sub">
            {health?.lan ? (
              <>
                {health.lan.network} &middot; gateway {health.lan.gateway || "none"} &middot;{" "}
                {health.lan.name}
              </>
            ) : (
              health?.lan_error || "detecting network…"
            )}
          </p>
        </div>
        <div className="priv">
          {elevated ? (
            <Badge kind="ok">Administrator — blocks enabled</Badge>
          ) : (
            <Badge kind="warn">Not elevated — read-only</Badge>
          )}
        </div>
      </header>

      <section className="stats">
        <div className="stat"><b>{devices.length}</b><span>devices known</span></div>
        <div className="stat"><b>{counts.active || 0}</b><span>active</span></div>
        <div className="stat"><b>{counts.idle || 0}</b><span>idle</span></div>
        <div className="stat"><b>{counts.gone || 0}</b><span>gone</span></div>
        <div className="stat"><b>{findings.length}</b><span>findings</span></div>
        <div className="stat"><b>{blocks.length}</b><span>blocks</span></div>
      </section>

      <section className="controls">
        <input
          className="token"
          type="password"
          placeholder="API token (X-LanGuard-Token)"
          value={token}
          onChange={(e) => saveToken(e.target.value)}
        />
        <button disabled={busy || !token} onClick={() => act(() => api.scan(token), "Scan")}>
          Scan network
        </button>
        <button className="ghost" disabled={busy} onClick={refresh}>Refresh</button>
      </section>

      {msg && <Banner tone={msg.tone}>{msg.text}</Banner>}

      {!elevated && (
        <Banner tone="warn">
          Firewall blocks and port closure need Administrator. Additive restrictions below will
          be refused by the API, not silently ignored.
        </Banner>
      )}

      <nav className="tabs">
        {["devices", "findings", "blocks", "audit"].map((t) => (
          <button key={t} className={tab === t ? "tab on" : "tab"} onClick={() => setTab(t)}>
            {t} {t === "findings" && findings.length ? `(${findings.length})` : ""}
            {t === "blocks" && blocks.length ? ` (${blocks.length})` : ""}
          </button>
        ))}
      </nav>

      {tab === "devices" && (
        <>
          <div className="filters">
            {["all", "active", "idle", "gone"].map((f) => (
              <button
                key={f}
                className={filter === f ? "chip on" : "chip"}
                onClick={() => setFilter(f)}
              >
                {f}
              </button>
            ))}
          </div>
          <table>
            <thead>
              <tr>
                <th>State</th><th>IP</th><th>MAC</th><th>Vendor</th>
                <th>Last seen</th><th>Risk</th><th>Ports</th><th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {shown.map((d) => (
                <tr key={d.mac || d.ip}>
                  <td><Badge kind={d.state}>{d.state}</Badge></td>
                  <td className="mono">{d.ip}</td>
                  <td className="mono dim">{d.mac || "—"}</td>
                  <td>{d.vendor || "—"}</td>
                  <td className="dim">{d.last_seen ? d.last_seen.replace("T", " ").slice(0, 19) : "—"}</td>
                  <td>{d.risk > 0 ? <Badge kind="risk">{d.risk}</Badge> : "—"}</td>
                  <td className="mono">{d.open_ports?.length ? d.open_ports.join(", ") : "—"}</td>
                  <td className="actions">
                    <button
                      disabled={busy}
                      onClick={() => act(() => api.block(token, d.ip, []), `Block ${d.ip}`)}
                      title="Stop all traffic between this machine and that device"
                    >
                      Block all
                    </button>
                    <button
                      disabled={busy}
                      onClick={() => act(() => api.unblock(token, d.ip), `Unblock ${d.ip}`)}
                    >
                      Unblock
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {shown.length === 0 && <p className="empty">No devices in this filter yet. Run a scan.</p>}
        </>
      )}

      {tab === "findings" && (
        <>
          {sortedFindings.length === 0 && (
            <p className="empty">
              No findings yet. Run a scan — findings come from the scan, not from the inventory.
            </p>
          )}
          <ul className="findings">
            {sortedFindings.map((f, i) => (
              <li key={`${f.device_key}-${i}`}>
                <div className="fhead">
                  <Badge kind={f.severity}>{f.severity}</Badge>
                  <Badge kind={f.confidence}>{f.confidence}</Badge>
                  <b>{f.title}</b>
                </div>
                <p className="dim">{f.detail}</p>
                <p className="mono dim small">{f.device_key}</p>
              </li>
            ))}
          </ul>
        </>
      )}

      {tab === "blocks" && (
        <>
          {blocks.length === 0 && <p className="empty">No firewall blocks active.</p>}
          <table>
            <thead>
              <tr><th>Target</th><th>Ports</th><th>Direction</th><th>Created</th><th></th></tr>
            </thead>
            <tbody>
              {blocks.map((b) => (
                <tr key={b.rule_name}>
                  <td className="mono">{b.target_ip}</td>
                  <td className="mono">{b.ports?.length ? b.ports.join(", ") : "all"}</td>
                  <td>{b.direction}</td>
                  <td className="dim">{b.created?.replace("T", " ").slice(0, 19)}</td>
                  <td className="actions">
                    <button
                      disabled={busy}
                      onClick={() => act(() => api.unblock(token, b.target_ip), `Unblock ${b.target_ip}`)}
                    >
                      Unblock
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      )}

      {tab === "audit" && (
        <ul className="audit">
          {audit.length === 0 && <li className="empty">No actions recorded yet.</li>}
          {audit.map((r, i) => (
            <li key={i}>
              <span className="dim mono">{r.at?.replace("T", " ").slice(0, 19)}</span>{" "}
              <Badge kind="info">{r.action}</Badge> <span className="mono">{r.target_ip || ""}</span>
              {r.ports?.length ? <span className="dim"> ports {r.ports.join(",")}</span> : null}
            </li>
          ))}
        </ul>
      )}

      <footer>
        Blocking stops traffic between this machine and one device. It does <b>not</b> remove that
        device from the LAN, and it cannot close a port that is listening on someone else&apos;s
        machine — it makes that port unreachable from here.
      </footer>
    </div>
  );
}
