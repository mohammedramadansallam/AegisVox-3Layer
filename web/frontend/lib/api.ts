// WebSocket + HTTP client to the AegisVox-3L Python backend.

export function backendHost(): string {
  if (typeof window === "undefined") return "localhost:8000";
  const override = window.localStorage.getItem("aegis_backend");
  if (override) return override;
  const env = process.env.NEXT_PUBLIC_BACKEND;
  if (env) return env;
  return `${window.location.hostname}:8000`;
}

export function httpBase(): string {
  return `http://${backendHost()}`;
}

export type Evt = { event: string; payload: any };
type Handler = (e: Evt) => void;

export class Conn {
  private ws: WebSocket | null = null;
  private handlers = new Set<Handler>();
  private queue: any[] = [];
  private closedByUser = false;
  ready = false;
  onStatus: (s: "connecting" | "open" | "closed") => void = () => {};

  connect() {
    const url = `ws://${backendHost()}/ws`;
    this.onStatus("connecting");
    const ws = new WebSocket(url);
    this.ws = ws;
    ws.onopen = () => {
      this.ready = true;
      this.onStatus("open");
      this.queue.forEach((m) => ws.send(JSON.stringify(m)));
      this.queue = [];
    };
    ws.onclose = () => {
      this.ready = false;
      this.ws = null;
      this.onStatus("closed");
      // the Wi-Fi attack makes the laptop roam between networks - come back by ourselves
      if (!this.closedByUser) {
        setTimeout(() => { if (!this.closedByUser) this.connect(); }, 3000);
      }
    };
    ws.onmessage = (ev) => {
      let msg: Evt;
      try {
        msg = JSON.parse(ev.data);
      } catch {
        return;
      }
      this.handlers.forEach((h) => h(msg));
    };
  }

  send(action: string, params: Record<string, any> = {}) {
    const msg = { action, ...params };
    if (this.ws && this.ready) this.ws.send(JSON.stringify(msg));
    else this.queue.push(msg);
  }

  on(h: Handler): () => void {
    this.handlers.add(h);
    return () => {
      this.handlers.delete(h);
    };
  }

  close() {
    this.closedByUser = true;
    this.ws?.close();
  }
}

export async function testVoiceId(seconds: number): Promise<string> {
  const r = await fetch(`${httpBase()}/api/test_voice?seconds=${seconds}`);
  const j = await r.json();
  return j.audio_id;
}

export async function uploadAudio(data: Blob): Promise<string> {
  const r = await fetch(`${httpBase()}/api/upload`, { method: "POST", body: data });
  const j = await r.json();
  return j.audio_id;
}

export function audioUrl(id: string): string {
  return `${httpBase()}/api/audio/${id}`;
}
