"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Conn, Evt, audioUrl, testVoiceId, uploadAudio } from "@/lib/api";

/* ------------------------------------------------------------------ logo */
function Logo() {
  return (
    <svg className="logo" viewBox="0 0 46 48" fill="none">
      <polygon points="23,2 44,9 42,30 23,46 4,30 2,9" fill="#142039" stroke="#f5b942" strokeWidth="2" />
      {[6, 12, 18, 12, 6].map((h, i) => {
        const x = 23 + (i - 2) * 6;
        return <line key={i} x1={x} y1={23 - h / 2} x2={x} y2={23 + h / 2} stroke="#22d3ee" strokeWidth="3" strokeLinecap="round" />;
      })}
    </svg>
  );
}

type Role = "sender" | "receiver" | "mitm";
type LogLine = { text: string; level: string };

const ROLE_INFO: Record<Role, { letter: string; title: string; laptop: string; desc: string }> = {
  sender: { letter: "A", title: "Sender", laptop: "Laptop A", desc: "Records a voice message, encrypts it and sends it. Can also receive replies." },
  receiver: { letter: "B", title: "Receiver", laptop: "Laptop B", desc: "Waits for the sender, verifies and decrypts messages. Can also reply." },
  mitm: { letter: "M", title: "Man-in-the-Middle", laptop: "Laptop M", desc: "Invisible on the network — impersonates the receiver, relays all traffic, eavesdrops and attacks." },
};

export default function Page() {
  const connRef = useRef<Conn | null>(null);
  const roleSetupRef = useRef<any>(null);
  const [status, setStatus] = useState<"connecting" | "open" | "closed">("connecting");
  const [role, setRole] = useState<Role | null>(null);
  const [name, setName] = useState("");
  const [phase, setPhase] = useState<"role" | "connect" | "secure" | "talk" | "setup" | "console">("role");
  const [fingerprint, setFingerprint] = useState("");
  const [myIp, setMyIp] = useState("");
  const [pill, setPill] = useState("Not connected");
  const [pillColor, setPillColor] = useState("var(--muted)");

  // peer state
  const [host, setHost] = useState("");
  const [port, setPort] = useState("12347");
  const [pin, setPin] = useState("");
  const [peer, setPeer] = useState<any>(null);
  const [peerVerified, setPeerVerified] = useState(false);
  const [inbox, setInbox] = useState<{ id: string; from: string; size: number }[]>([]);
  const [counters, setCounters] = useState({ authentic: 0, tampered: 0, replay: 0, rejected: 0 });
  const [recording, setRecording] = useState(false);
  const [sending, setSending] = useState(false);
  const [progress, setProgress] = useState<{ sent: number; total: number } | null>(null);

  // mitm state
  const [tport, setTport] = useState("12347");
  const [lport, setLport] = useState("12347");
  const [target, setTarget] = useState("");
  const [mode, setMode] = useState<"relay" | "keysub">("relay");
  const [devices, setDevices] = useState<any>(null);
  const [wifiNets, setWifiNets] = useState<any[]>([]);
  const [wifiNote, setWifiNote] = useState("");
  const [selNet, setSelNet] = useState(-1);
  const [wifiOut, setWifiOut] = useState<string[]>([]);
  const [found, setFound] = useState<any[]>([]);
  const [selDev, setSelDev] = useState<any>(null);
  const [scanning, setScanning] = useState(false);
  const [victim, setVictim] = useState<any>(null);
  const [traffic, setTraffic] = useState<any[]>([]);
  const [mstats, setMstats] = useState({ frames: 0, records: 0, bytes: 0, ent: 0, attacks: 0 });
  const [tab, setTab] = useState<"traffic" | "passive" | "active" | "stolen">("traffic");
  const [direction, setDirection] = useState<"A->B" | "B->A">("A->B");
  const [passiveOut, setPassiveOut] = useState<string[]>([]);
  const [stolen, setStolen] = useState<{ id: string; label: string }[]>([]);
  const [mitmState, setMitmState] = useState("Waiting for the sender to connect…");

  const [log, setLog] = useState<LogLine[]>([]);
  const mediaRef = useRef<{ rec: MediaRecorder; chunks: Blob[] } | null>(null);

  const addLog = useCallback((l: LogLine) => setLog((p) => [...p.slice(-400), l]), []);
  const setStatusPill = (t: string, c: string) => { setPill(t); setPillColor(c); };

  const applyWifiEvent = (event: string, payload: any) => {
    if (event === "wifi_try") {
      setWifiOut((p) => [...p.slice(-200), `  [${payload.tried}/${payload.total}] trying  ${payload.word}`]);
    } else if (event === "wifi_phase") {
      setWifiOut((p) => [...p, "  " + payload.text]);
    } else if (event === "wifi_result") {
      if (payload.error) setWifiOut((p) => [...p, "  error: " + payload.error]);
      else if (payload.found)
        setWifiOut((p) => [...p, `  ✔ CRACKED for real! '${payload.ssid || "?"}' accepted '${payload.found}' — this laptop is now ON that Wi-Fi.`]);
      else setWifiOut((p) => [...p, `  ✗ every password was rejected by '${payload.ssid || "?"}' (${payload.tried} real attempts, ${payload.seconds}s).`]);
    }
  };

  /* --------------------------------------------------------- event handling */
  const handle = useCallback((e: Evt) => {
    const { event, payload } = e;
    switch (event) {
      case "ready":
        setFingerprint(payload.fingerprint); setMyIp(payload.ip);
        break;
      case "log":
        addLog(payload);
        break;
      case "connected":
        setPeer(payload); setPeerVerified(!!pin.trim());
        setStatusPill(`Secure · ${payload.peer_name}`, "var(--ok)");
        break;
      case "voice":
        setInbox((p) => [{ id: payload.audio_id, from: payload.meta?.sender || "?", size: payload.size }, ...p]);
        setCounters((c) => ({ ...c, authentic: c.authentic + 1 }));
        break;
      case "alert": {
        const s = String(payload);
        setStatusPill("Attack detected!", "var(--danger)");
        setCounters((c) => {
          if (s.includes("replay")) return { ...c, replay: c.replay + 1 };
          if (s.includes("HMAC") || s.includes("modified") || s.includes("forged")) return { ...c, tampered: c.tampered + 1 };
          if (s.includes("missing") || s.includes("chunk") || s.includes("header")) return { ...c, rejected: c.rejected + 1 };
          return c;
        });
        addLog({ text: "SECURITY ALERT: " + s, level: "alert" });
        break;
      }
      case "progress":
        setProgress(payload);
        break;
      case "sent":
        setSending(false);
        break;
      case "disconnected":
        setStatusPill("Disconnected", "var(--muted)");
        break;
      case "failed":
        setStatusPill("Connection failed", "var(--danger)");
        addLog({ text: "Connection failed: " + payload, level: "alert" });
        break;
      case "scan_devices":
        setDevices(payload);
        if (payload.receiver) setTarget(payload.receiver);
        break;
      case "scan_wifi":
        setWifiNets(payload.networks); setWifiNote(payload.note || "");
        break;
      case "wifi_try":
      case "wifi_phase":
      case "wifi_result":
        applyWifiEvent(event, payload);
        break;
      case "wifi_status": {
        setWifiOut([]);
        (payload.events || []).forEach((ev: any) => applyWifiEvent(ev.event, ev.payload));
        if (payload.running) setTimeout(() => send("wifi_status"), 2500);
        break;
      }
      case "discover_result":
        setFound(payload.devices || []); setScanning(false);
        break;
      case "peer_seen":
        setVictim(payload);
        if (payload.ip) setTarget(payload.ip);
        const pt = String(payload.port || 12347);
        setLport(pt); setTport(pt);
        break;
      case "frame": {
        const f = payload;
        setTraffic((p) => [...p.slice(-400), f]);
        setMstats((m) => {
          const rec = f.seq !== null;
          return { frames: m.frames + 1, records: m.records + (rec ? 1 : 0), bytes: m.bytes + f.size,
                   ent: rec ? m.ent + f.entropy : m.ent, attacks: m.attacks };
        });
        break;
      }
      case "relaying":
        setStatusPill("Intercepting", "var(--danger)");
        setMitmState("Victims connected — all traffic now passes through this laptop.");
        break;
      case "attack_succeeded":
        setMitmState("Key substitution succeeded — victims did not verify fingerprints. Voice appears in Stolen audio.");
        break;
      case "attack_failed":
        setStatusPill("Attack blocked", "var(--ok)");
        setMitmState("Key substitution BLOCKED by the victim: " + payload);
        break;
      case "stolen_voice":
        setStolen((p) => [...p, { id: payload.audio_id, label: `${payload.direction} #${payload.msg_id} (${Math.round(payload.size / 1024)} KB)` }]);
        break;
      case "closed":
        setStatusPill("Connection closed", "var(--muted)");
        break;
      case "passive_result":
        handlePassive(payload);
        break;
    }
  }, [pin, addLog]);

  const handlePassive = (p: any) => {
    if (p.kind === "analyse") {
      if (p.error) { setPassiveOut((o) => [...o, "  " + p.error]); return; }
      setPassiveOut((o) => [...o,
        "■ STATISTICAL ATTACK",
        `  plaintext voice : entropy ${p.plain.entropy} · p=${p.plain.p_value}`,
        `  captured cipher : entropy ${p.cipher.entropy} · p=${p.cipher.p_value} · repeated blocks ${p.cipher.repeated_16B_blocks}`,
        "  → FAILED: ciphertext is indistinguishable from random noise."]);
    } else if (p.kind === "brute") {
      setPassiveOut((o) => [...o, "■ BRUTE-FORCE (AES-256 key)",
        `  ${Math.round(p.keys_per_second).toLocaleString()} keys/s · 256-bit key ≈ ${p.years.toExponential(1)} years → infeasible`]);
    } else if (p.kind === "listen") {
      if (p.error) { setPassiveOut((o) => [...o, "  " + p.error]); return; }
      setPassiveOut((o) => [...o, "■ LISTENING: playing the captured bytes — only white noise."]);
      new Audio(audioUrl(p.audio_id)).play().catch(() => {});
    }
  };

  /* --------------------------------------------------------- connection */
  useEffect(() => {
    const c = new Conn();
    c.onStatus = setStatus;
    const off = c.on(handle);
    c.connect();
    connRef.current = c;
    return () => { off(); c.close(); };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  // keep latest handler
  useEffect(() => {
    const c = connRef.current; if (!c) return;
    const off = c.on(handle); return off;
  }, [handle]);

  const send = (a: string, p: Record<string, any> = {}) => connRef.current?.send(a, p);

  // after an auto-reconnect (the Wi-Fi attack makes the laptop roam), the new
  // WebSocket has no role - silently re-run set_role and re-sync the attack log
  useEffect(() => {
    if (status === "open" && roleSetupRef.current) {
      send("set_role", roleSetupRef.current);
      send("wifi_status");
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [status]);

  /* --------------------------------------------------------- actions */
  const chooseRole = (r: Role) => { setRole(r); if (!name || Object.values(ROLE_INFO).some((x) => x.laptop === name)) setName(ROLE_INFO[r].laptop); };

  const startRole = () => {
    roleSetupRef.current = { role, name, profile: role === "mitm" ? "M" : role === "sender" ? "A" : "B" };
    send("set_role", roleSetupRef.current);
    setPhase(role === "mitm" ? "setup" : "connect");
  };

  const startConnection = () => {
    if (role === "receiver") { send("listen", { name, port: Number(port), pin }); setStatusPill(`Listening on :${port}`, "var(--warn)"); }
    else {
      const h = (selDev ? selDev.ip : host).trim();
      const pt = selDev?.port ? String(selDev.port) : port;
      if (!h) return;
      send("connect", { name, host: h, port: Number(pt), pin });
      setStatusPill(`Connecting to ${selDev ? (selDev.shown || selDev.name) : h}…`, "var(--warn)");
    }
    setPhase("secure");
  };

  const onDiscover = () => { setScanning(true); setFound([]); send("discover"); };
  const onPickDev = (d: any) => { setSelDev(d); setHost(d.ip); setPort(String(d.port || port)); };

  const sendTestVoice = () => { setSending(true); send("send_test_voice", { seconds: 60 }); };

  const toggleRecord = async () => {
    if (!recording) {
      try {
        const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
        const rec = new MediaRecorder(stream);
        const chunks: Blob[] = [];
        rec.ondataavailable = (e) => chunks.push(e.data);
        rec.onstop = async () => {
          stream.getTracks().forEach((t) => t.stop());
          const blob = new Blob(chunks, { type: "audio/webm" });
          setSending(true);
          const id = await uploadAudio(blob);
          send("send_voice", { audio_id: id, name: "Microphone recording" });
        };
        mediaRef.current = { rec, chunks };
        rec.start(); setRecording(true);
      } catch {
        addLog({ text: "Microphone not available in this browser.", level: "alert" });
      }
    } else {
      mediaRef.current?.rec.stop(); setRecording(false);
    }
  };

  const onFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const f = e.target.files?.[0]; if (!f) return;
    setSending(true);
    const id = await uploadAudio(f);
    send("send_voice", { audio_id: id, name: f.name });
  };

  const startMitm = () => {
    if (!target.trim() && !victim) return;
    send("mitm_start", { listen_port: Number(lport), target, target_port: Number(tport), mode });
    setStatusPill(`Waiting for victim on :${lport}`, "var(--warn)");
    setPhase("console");
  };

  const arm = (kind: string) => { send("arm_attack", { direction, kind }); setMstats((m) => ({ ...m, attacks: m.attacks + 1 })); setMitmState(`'${kind}' armed for the next record ${direction}`); };
  const doReplay = () => { send("replay", { direction }); setMstats((m) => ({ ...m, attacks: m.attacks + 1 })); };
  const doInject = () => { send("inject", { direction }); setMstats((m) => ({ ...m, attacks: m.attacks + 1 })); };

  /* --------------------------------------------------------- render */
  const steps = role === "mitm" ? ["Role", "Setup", "Intercept"] : ["Role", "Connect", "Secure channel", "Talk"];
  const stepIdx = { role: 0, connect: 1, secure: 2, talk: 3, setup: 1, console: 2 }[phase];

  return (
    <div className="app">
      <div className="topbar">
        <Logo />
        <div>
          <div className="brand">Aegis<span className="v">Vox</span><span className="l">-3L</span></div>
          <div className="brand-sub">Three-layer encrypted voice · RSA-2048 → AES-256 → HMAC-SHA256</div>
        </div>
        <div className="spacer" />
        {role && <span className="role-badge">{ROLE_INFO[role].title.toUpperCase()} · {name}</span>}
        <span className="pill" style={{ color: pillColor }}>● {pill}</span>
      </div>

      {status !== "open" && (
        <div className="banner">
          {status === "connecting" ? "Connecting to the AegisVox backend…" :
            "Backend not reachable. Start it with start-web.bat (it runs on port 8000)."}
        </div>
      )}

      <div className="steps">
        {steps.map((s, i) => (
          <div key={s} style={{ display: "flex", alignItems: "center", gap: 8 }}>
            <div className={"step " + (i < stepIdx ? "done" : i === stepIdx ? "active" : "")}>
              <div className="dot">{i < stepIdx ? "✓" : i + 1}</div>
              <div className="lbl">{s}</div>
            </div>
            {i < steps.length - 1 && <div className="step-sep" />}
          </div>
        ))}
      </div>

      {phase === "role" && <RolePage role={role} name={name} setName={setName} choose={chooseRole} next={startRole} />}

      {(phase === "connect" || phase === "secure" || phase === "talk") && (
        <div className="grid">
          <div>
            {phase === "connect" && (
              <ConnectView role={role!} myIp={myIp} fingerprint={fingerprint} host={host} setHost={setHost}
                port={port} setPort={setPort} pin={pin} setPin={setPin} onStart={startConnection} onBack={() => setPhase("role")}
                found={found} scanning={scanning} selDev={selDev} onDiscover={onDiscover} onPickDev={onPickDev} />
            )}
            {phase === "secure" && (
              <SecureView peer={peer} verified={peerVerified} onTalk={() => setPhase("talk")} onCancel={() => { send("disconnect"); setPhase("connect"); }} />
            )}
            {phase === "talk" && (
              <TalkView peer={peer} inbox={inbox} recording={recording} sending={sending} progress={progress}
                onRecord={toggleRecord} onTest={sendTestVoice} onFile={onFile}
                onDisconnect={() => { send("disconnect"); setPhase("connect"); }} />
            )}
          </div>
          <AutoPanel role={role!} fingerprint={fingerprint} counters={counters} log={log} />
        </div>
      )}

      {(phase === "setup" || phase === "console") && (
        <div className="grid">
          <div>
            {phase === "setup" && (
              <MitmSetup myIp={myIp} lport={lport} setLport={setLport} target={target} setTarget={setTarget}
                tport={tport} setTport={setTport} devices={devices} onScanDevices={() => send("scan_devices", { port: Number(lport) })}
                victim={victim}
                wifiNets={wifiNets} wifiNote={wifiNote} selNet={selNet} onScanWifi={() => send("scan_wifi")}
                onPickNet={(i: number) => setSelNet(i)}
                wifiOut={wifiOut} onBrute={(s: string, a?: string) => { setWifiOut([]); send("wifi_bruteforce", { ssid: s, auth: a }); }}
                mode={mode} setMode={setMode} onStart={startMitm} onBack={() => setPhase("role")} />
            )}
            {phase === "console" && (
              <MitmConsole state={mitmState} mode={mode} tab={tab} setTab={setTab} traffic={traffic}
                direction={direction} setDirection={setDirection} arm={arm} replay={doReplay} inject={doInject}
                passive={{ out: passiveOut, run: (k: string) => send(k) }} stolen={stolen}
                onStop={() => { send("mitm_stop"); setPhase("setup"); }} />
            )}
          </div>
          <AutoPanel role="mitm" fingerprint={fingerprint} counters={counters} mstats={mstats} log={log} />
        </div>
      )}
    </div>
  );
}

/* ================================================================= sub-views */
function RolePage({ role, name, setName, choose, next }: any) {
  return (
    <>
      <h1 className="page-title">Choose this laptop&apos;s role</h1>
      <div className="page-sub">Run AegisVox-3L on each of the three laptops and pick a different role on each.</div>
      <div className="role-cards">
        {(["sender", "receiver", "mitm"] as Role[]).map((r) => {
          const info = ROLE_INFO[r];
          return (
            <div key={r} className={"role-card " + (r === "mitm" ? "mitm " : "") + (role === r ? "sel" : "")} onClick={() => choose(r)}>
              <div className="role-circle">{info.letter}</div>
              <h4>{info.title}</h4>
              <div className="laptop">{info.laptop}</div>
              <p>{info.desc}</p>
            </div>
          );
        })}
      </div>
      <div className="card" style={{ marginTop: 16 }}>
        <label className="label">Device name (shown to the other laptop during the handshake)</label>
        <input type="text" value={name} onChange={(e) => setName(e.target.value)} style={{ width: 300 }} />
      </div>
      <div className="nav">
        <span />
        <button className="btn-primary" disabled={!role} onClick={next}>Continue →</button>
      </div>
    </>
  );
}

function ConnectView({ role, myIp, fingerprint, host, setHost, port, setPort, pin, setPin, onStart, onBack,
  found, scanning, selDev, onDiscover, onPickDev }: any) {
  const isRecv = role === "receiver";
  return (
    <>
      <h1 className="page-title">{isRecv ? "Get ready to receive" : "Find the receiver"}</h1>
      <div className="page-sub">{isRecv ? "Devices on this Wi-Fi can find you automatically — just start listening." : "Devices announce themselves on the Wi-Fi. Pick the receiver — you never need to type an IP."}</div>
      <div className="card">
        {isRecv ? (
          <>
            <label className="label">Your address on the network</label>
            <div className="row"><span className="ip-big">{myIp || "…"}</span></div>
            <div className="row" style={{ marginTop: 12 }}>
              <div><label className="label">Port</label><input type="text" value={port} onChange={(e) => setPort(e.target.value)} style={{ width: 90 }} /></div>
            </div>
          </>
        ) : (
          <>
            <div className="row">
              <button className="btn-secondary" onClick={onDiscover} disabled={scanning}>
                {scanning ? "Searching the network…" : "🔍 Find devices on this Wi-Fi"}
              </button>
              {selDev && <span className="small" style={{ color: "var(--ok)" }}>→ {selDev.name} selected ({selDev.shown || selDev.ip}:{selDev.port || port})</span>}
            </div>
            {found.length > 0 && (
              <div className="net-list" style={{ marginTop: 10 }}>
                {found.map((d: any, i: number) => (
                  <div key={i} className={"nrow " + (selDev === d ? "sel" : "")} onClick={() => onPickDev(d)}>
                    <span>{d.name} · {d.role}</span>
                    <span>{d.shown || d.ip}:{d.port || ""}</span>
                  </div>
                ))}
              </div>
            )}
            {found.length === 0 && !scanning && (
              <div className="small" style={{ marginTop: 8, color: "var(--muted)" }}>
                Nothing found yet — make sure the Receiver is running and listening, then search again.
              </div>
            )}
            <div className="row" style={{ marginTop: 14 }}>
              <div><label className="label">…or type an IP manually</label>
                <input type="text" value={host} onChange={(e) => { setHost(e.target.value); }} style={{ width: 200 }} placeholder="192.168.x.x" /></div>
              <div><label className="label">Port</label><input type="text" value={port} onChange={(e) => setPort(e.target.value)} style={{ width: 90 }} /></div>
            </div>
          </>
        )}
        <div className="small" style={{ marginTop: 10 }}>This laptop: {myIp}</div>
      </div>
      <div className="card">
        <h3>Verify the other laptop (optional, recommended)</h3>
        <div className="desc">Paste the fingerprint shown on the other laptop. If an attacker swaps the keys, the connection is refused instead of silently intercepted.</div>
        <input type="text" value={pin} onChange={(e) => setPin(e.target.value)} style={{ width: "100%" }} placeholder="XXXX-XXXX-XXXX-…" />
        <div className="small" style={{ marginTop: 8 }}>This laptop&apos;s fingerprint: <b style={{ color: "var(--gold)" }}>{fingerprint}</b></div>
      </div>
      <div className="nav">
        <button className="btn-ghost" onClick={onBack}>← Back</button>
        <button className="btn-primary" disabled={!isRecv && !host.trim() && !selDev} onClick={onStart}>{isRecv ? "Start listening →" : "Connect securely →"}</button>
      </div>
    </>
  );
}

function SecureView({ peer, verified, onTalk, onCancel }: any) {
  const done = !!peer;
  return (
    <>
      <h1 className="page-title">{done ? "Secure channel established" : "Waiting / connecting…"}</h1>
      <div className="page-sub">The secure handshake runs automatically as soon as the two laptops meet.</div>
      <div className="card">
        <h3>Secure handshake</h3>
        {[["Laptops connected", "TCP connection on the local network"],
          ["Public keys exchanged", "each side sends its RSA-2048 public key + nonce"],
          ["Session secret delivered", "256-bit secret via RSA-OAEP, signed with RSA-PSS"],
          ["Keys confirmed", "both sides derived identical AES-256 + HMAC keys (HKDF)"]].map(([t, d], i) => (
          <div key={i} className="auto-row">
            <span className="ic" style={{ color: done ? "var(--ok)" : "var(--muted)" }}>{done ? "✓" : "○"}</span>
            <div><div className="t">{t}</div><div className="d">{d}</div></div>
          </div>
        ))}
      </div>
      {peer && (
        <div className="card">
          <h3>Other laptop</h3>
          <div style={{ fontSize: 15, fontWeight: 700 }}>{peer.peer_name}</div>
          <div className="ip-big" style={{ fontSize: 18, color: "var(--gold)" }}>{peer.peer_fingerprint}</div>
          <div className="small" style={{ color: verified ? "var(--ok)" : "var(--warn)", marginTop: 6 }}>
            {verified ? "✓ Fingerprint matches — no attacker can be in the middle." : "! Not verified. Compare this fingerprint with the other laptop. If they differ, someone is in the middle."}
          </div>
        </div>
      )}
      <div className="nav">
        <button className="btn-ghost" onClick={onCancel}>← Back</button>
        <button className="btn-primary" disabled={!done} onClick={onTalk}>Start talking →</button>
      </div>
    </>
  );
}

function TalkView({ peer, inbox, recording, sending, progress, onRecord, onTest, onFile, onDisconnect }: any) {
  return (
    <>
      <h1 className="page-title">Voice messages {peer && <span style={{ color: "var(--accent)", fontSize: 18 }}>with {peer.peer_name}</span>}</h1>
      <div className="page-sub">Messages are encrypted automatically. Both laptops can send and receive.</div>
      <div className="grid2">
        <div className="card">
          <h3>1 · Prepare a message</h3>
          <div className="row" style={{ margin: "10px 0" }}>
            <button className={"rec-btn " + (recording ? "recording" : "")} onClick={onRecord}><span className="rec-dot" /></button>
            <div>
              <div className="small">{recording ? "Recording… tap to stop & send" : "Tap to record from the microphone"}</div>
            </div>
          </div>
          <div className="row">
            <label className="btn-secondary" style={{ display: "inline-block" }}>
              Choose audio file<input type="file" accept="audio/*" style={{ display: "none" }} onChange={onFile} />
            </label>
            <button className="btn-secondary" onClick={onTest} disabled={sending}>Send 60 s test voice</button>
          </div>
          {progress && <div className="small" style={{ marginTop: 10 }}>Encrypting & sending: {progress.sent}/{progress.total} records</div>}
          {sending && <div className="small" style={{ color: "var(--warn)", marginTop: 6 }}>Encrypting in 32 KB chunks, each with its own IV + HMAC…</div>}
        </div>
        <div className="card">
          <h3>2 · Received messages</h3>
          <div className="desc">Only messages that pass every security check appear here.</div>
          <ul className="list">
            {inbox.length === 0 && <li className="small">Nothing received yet.</li>}
            {inbox.map((m: any, i: number) => (
              <li key={i}>
                <span style={{ flex: 1 }}>{m.from} · {(m.size / 1048576).toFixed(2)} MB <span className="badge-ok">✓ verified</span></span>
                <audio controls src={audioUrl(m.id)} style={{ height: 30 }} />
              </li>
            ))}
          </ul>
        </div>
      </div>
      <div className="nav"><span /><button className="btn-danger" onClick={onDisconnect}>Disconnect</button></div>
    </>
  );
}

function AutoPanel({ role, fingerprint, counters, mstats, log }: any) {
  const peerRows: [string, string, boolean][] = [
    ["RSA-2048 identity key", fingerprint, true],
    ["Session key exchange (RSA-OAEP)", "fresh 256-bit secret", false],
    ["AES-256-CBC on every chunk", "random IV per 32 KB", false],
    ["HMAC-SHA256 + sequence", "drops modified / replayed data", false],
    ["Auto-save received audio", "received/", false],
  ];
  return (
    <div className="auto">
      <h3>⚙ AUTOMATIC</h3>
      <div className="sub">Handled by AegisVox — no action needed</div>
      {role !== "mitm" ? peerRows.map(([t, d, ok], i) => (
        <div key={i} className="auto-row"><span className="ic" style={{ color: ok ? "var(--ok)" : "var(--accent)" }}>{ok ? "✓" : "●"}</span><div><div className="t">{t}</div><div className="d">{d}</div></div></div>
      )) : (
        <>
          <div className="auto-row"><span className="ic" style={{ color: "var(--ok)" }}>✓</span><div><div className="t">Attacker RSA key ready</div><div className="d">{fingerprint}</div></div></div>
          <div className="auto-row"><span className="ic" style={{ color: "var(--accent)" }}>●</span><div><div className="t">Packet capture</div><div className="d">records every frame in both directions</div></div></div>
        </>
      )}
      <div className="sec-head">{role === "mitm" ? "LIVE CAPTURE" : "THREATS BLOCKED"}</div>
      {role === "mitm" ? (
        <>
          <Counter l="Frames" v={mstats.frames} />
          <Counter l="Encrypted records" v={mstats.records} />
          <Counter l="Bytes captured" v={mstats.bytes.toLocaleString()} />
          <Counter l="Avg. entropy (bits/byte)" v={mstats.records ? (mstats.ent / mstats.records).toFixed(3) : "-"} />
          <Counter l="Attacks launched" v={mstats.attacks} danger={mstats.attacks > 0} />
        </>
      ) : (
        <>
          <Counter l="Authentic records" v={counters.authentic} ok={counters.authentic > 0} />
          <Counter l="Tampered / forged" v={counters.tampered} danger={counters.tampered > 0} />
          <Counter l="Replayed" v={counters.replay} danger={counters.replay > 0} />
          <Counter l="Rejected messages" v={counters.rejected} danger={counters.rejected > 0} />
        </>
      )}
      <div className="sec-head">TECHNICAL LOG</div>
      <div className="logbox">
        {log.slice(-120).map((l: LogLine, i: number) => (
          <div key={i} className={"lv-" + (l.level === "crypto" ? "crypto" : l.level === "ok" ? "ok" : l.level === "alert" ? "alert" : "")}>{l.text}</div>
        ))}
      </div>
    </div>
  );
}
function Counter({ l, v, ok, danger }: any) {
  return <div className="counter"><span>{l}</span><span className="v" style={{ color: danger ? "var(--danger)" : ok ? "var(--ok)" : "var(--text)" }}>{v}</span></div>;
}

function MitmSetup(props: any) {
  const { myIp, lport, setLport, target, setTarget, tport, setTport, devices, onScanDevices,
    victim, wifiNets, wifiNote, selNet, onScanWifi, onPickNet, wifiOut, onBrute,
    mode, setMode, onStart, onBack } = props;
  return (
    <>
      <h1 className="page-title">Position yourself in the middle</h1>
      <div className="page-sub">The sender finds the receiver by itself — this laptop answers as the receiver and relays everything. Nobody ever types your IP.</div>
      <div className="grid2">
        <div className="card">
          <h3>① Stay invisible</h3>
          <div className="desc">Device discovery is answered AS the receiver: the sender picks &quot;Laptop B&quot; and connects here, believing it reached the real receiver. Your real IP is never shown to it — like ARP spoofing, but at the discovery layer.</div>
          <div className="row" style={{ marginTop: 10 }}>
            <div><label className="label">Listen port (match the receiver&apos;s)</label><input type="text" value={lport} onChange={(e) => setLport(e.target.value)} style={{ width: 90 }} /></div>
          </div>
          <div className="small" style={{ marginTop: 8 }}>This laptop: {myIp} — hidden from the sender.</div>
        </div>
        <div className="card">
          <h3>② Real receiver — auto-detected</h3>
          {victim ? (
            <div className="lv-ok" style={{ marginBottom: 8 }}>Victim found: <b>{victim.name}</b> @ {victim.ip}:{victim.port} — impersonating it on the network, relaying to it.</div>
          ) : (
            <div className="note-warn" style={{ marginBottom: 8 }}>Waiting for the receiver to announce itself — start the Receiver laptop first. Its name/IP are learned silently.</div>
          )}
          <div className="row">
            <input type="text" value={target} onChange={(e) => setTarget(e.target.value)} style={{ width: 170 }} placeholder="receiver IP (auto)" />
            <span>:</span>
            <input type="text" value={tport} onChange={(e) => setTport(e.target.value)} style={{ width: 80 }} />
          </div>
          <button className="btn-secondary" style={{ marginTop: 10 }} onClick={onScanDevices}>🔍 Scan this network for devices</button>
          <div className="mono-out" style={{ marginTop: 10, maxHeight: 150 }}>
            {!devices ? "The scan tries the AegisVox port on every IP; the device that answers is the receiver. You don't need to know its IP in advance." :
              <>
                <div>Network {devices.subnet} (this laptop = {devices.my_ip})</div>
                {devices.hosts.map((h: any, i: number) => (
                  <div key={i} className={h.listening && !h.is_self ? "lv-ok" : ""}>
                    {h.listening && !h.is_self ? "► " : "• "}{h.ip} [{h.is_self ? "active (you)" : h.listening ? "ACTIVE · LISTENING" : "active"}] {h.role}
                  </div>
                ))}
                {devices.receiver ? <div className="lv-ok">→ DESTINATION = {devices.receiver} (filled in). The sender is the other device that connects to you.</div>
                  : <div className="note-warn">→ No device is listening yet. Start the Receiver (Listen) first, then scan again.</div>}
              </>}
          </div>
        </div>
      </div>

      <div className="card">
        <h3>③ Get onto the Wi-Fi — real WPA2 dictionary attack</h3>
        <div className="desc">To intercept you must first be ON the victims&apos; Wi-Fi. Scan the networks around you, pick one, and hit <b>Crack</b> — this laptop will genuinely try to JOIN it with every password in the wordlist. No password input: a reported password is one that <b>really connected</b>. Warning: each attempt drops your Wi-Fi for a few seconds — the UI reconnects by itself.</div>
        <button className="btn-secondary" onClick={onScanWifi}>📶 Scan Wi-Fi networks around you</button>
        {wifiNote && <div className="note-warn" style={{ marginTop: 8 }}>⚠ {wifiNote}</div>}
        <div className="net-list" style={{ marginTop: 8 }}>
          {wifiNets.map((n: any, i: number) => (
            <div key={i} className={"nrow " + (selNet === i ? "sel" : "")} onClick={() => onPickNet(i)}>
              <span>{n.ssid}</span>
              <span>{n.auth} · {n.signal}% {n.crackable ? "" : "· (not PSK)"}</span>
              {n.crackable && (
                <button className="btn-danger" style={{ padding: "2px 12px", fontSize: 12 }}
                  onClick={(e) => { e.stopPropagation(); onBrute(n.ssid, n.auth); }}>⚔ Crack</button>
              )}
            </div>
          ))}
        </div>
        <div className="mono-out" style={{ marginTop: 10 }}>
          {wifiOut.length === 0 ? "Scan, then press Crack on a WPA2 network — every password is tried as a real connection." :
            wifiOut.map((l: string, i: number) => <div key={i} className={l.includes("CRACKED") || l.includes("ACCEPTED") ? "lv-alert" : l.includes("rejected") || l.includes("restoring") || l.includes("unavailable") ? "lv-ok" : ""}>{l}</div>)}
        </div>
      </div>

      <h3 style={{ margin: "6px 0 10px" }}>④ Attack mode</h3>
      <div className="grid2">
        {[["relay", "Eavesdrop & attack traffic", "Passive: capture + cryptanalysis. Active: tamper, drop, replay, inject."],
          ["keysub", "Key substitution (impersonation)", "Replace both public keys with the attacker's key. Works only if the victims do NOT verify fingerprints."]].map(([k, t, d]) => (
          <div key={k} className={"role-card " + (mode === k ? "sel mitm" : "")} onClick={() => setMode(k)}>
            <h4>{t}</h4><p style={{ marginTop: 6 }}>{d}</p>
          </div>
        ))}
      </div>
      <div className="nav">
        <button className="btn-ghost" onClick={onBack}>← Back</button>
        <button className="btn-danger" onClick={onStart}>Start intercepting →</button>
      </div>
    </>
  );
}

function MitmConsole({ state, mode, tab, setTab, traffic, direction, setDirection, arm, replay, inject, passive, stolen, onStop }: any) {
  return (
    <>
      <h1 className="page-title">Interception console <span style={{ color: "var(--danger)", fontSize: 16 }}>{mode === "keysub" ? "Key substitution" : "Eavesdrop & attack"}</span></h1>
      <div className="page-sub" style={{ color: "var(--warn)" }}>{state}</div>
      <div className="tabs">
        {["traffic", "passive", "active", "stolen"].map((t) => (
          <div key={t} className={"tab " + (tab === t ? "active" : "")} onClick={() => setTab(t)}>
            {t === "traffic" ? "Live traffic" : t === "passive" ? "Passive attacks" : t === "active" ? "Active attacks" : "Stolen audio"}
          </div>
        ))}
      </div>

      {tab === "traffic" && (
        <div className="card" style={{ maxHeight: 460, overflow: "auto" }}>
          <table className="tbl">
            <thead><tr><th>#</th><th>Dir</th><th>Type</th><th>Size</th><th>Seq</th><th>Entropy</th><th>Action</th></tr></thead>
            <tbody>
              {traffic.slice(-200).map((f: any, i: number) => (
                <tr key={i} className={f.action !== "forwarded" && !String(f.action).startsWith("DECRYPTED") ? "attack" : (["HELLO", "KEYX", "FINISHED"].includes(f.type) ? "hs" : "")}>
                  <td>{i + 1}</td><td>{f.direction}</td><td>{f.type}</td><td>{f.size}</td><td>{f.seq ?? ""}</td><td>{f.entropy}</td><td>{f.action}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {tab === "passive" && (
        <div className="card">
          <div className="row">
            <button className="btn-primary" onClick={() => passive.run("analyse")}>Statistical attack</button>
            <button className="btn-primary" onClick={() => passive.run("listen_cipher")}>Listen to the capture</button>
            <button className="btn-primary" onClick={() => passive.run("brute")}>Brute-force (AES key)</button>
          </div>
          <div className="mono-out" style={{ marginTop: 12 }}>
            {passive.out.length === 0 ? "Results of passive attacks appear here." : passive.out.map((l: string, i: number) => <div key={i} className={l.startsWith("■") ? "lv-crypto" : l.includes("FAILED") || l.includes("infeasible") ? "lv-ok" : ""}>{l}</div>)}
          </div>
        </div>
      )}

      {tab === "active" && (
        <div className="card">
          <div className="row" style={{ marginBottom: 12 }}>
            <span className="small">Target direction:</span>
            {["A->B", "B->A"].map((d) => (
              <button key={d} className={direction === d ? "btn-danger" : "btn-secondary"} onClick={() => setDirection(d)}>
                {d === "A->B" ? "Sender → Receiver" : "Receiver → Sender"}
              </button>
            ))}
          </div>
          <div className="grid2">
            {[["Tamper", () => arm("tamper"), "Flip bits in the next record"],
              ["Drop", () => arm("drop"), "Delete the next record"],
              ["Replay", replay, "Re-send an old captured record"],
              ["Inject", inject, "Send a forged record with a fake MAC"]].map(([t, fn, d]: any) => (
              <div key={t} className="stat-tile">
                <div style={{ fontWeight: 700, marginBottom: 4 }}>{t}</div>
                <div className="small" style={{ marginBottom: 8 }}>{d}</div>
                <button className="btn-danger" onClick={fn}>Launch</button>
              </div>
            ))}
          </div>
          <div className="small" style={{ marginTop: 10 }}>Expected: the victim detects every attack (HMAC / sequence / missing chunk) and rejects the message.</div>
        </div>
      )}

      {tab === "stolen" && (
        <div className="card">
          <div className="desc">Only filled in key-substitution mode when the victims skip fingerprint verification.</div>
          <ul className="list">
            {stolen.length === 0 && <li className="small">Nothing stolen yet.</li>}
            {stolen.map((s: any, i: number) => (
              <li key={i}><span style={{ flex: 1 }}>{s.label}</span><audio controls src={audioUrl(s.id)} style={{ height: 30 }} /></li>
            ))}
          </ul>
        </div>
      )}

      <div className="nav"><span /><button className="btn-danger" onClick={onStop}>Stop</button></div>
    </>
  );
}
