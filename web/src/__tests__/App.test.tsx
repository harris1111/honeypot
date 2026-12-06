import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import App from "../App";

function mockJsonResponse(body: unknown, status = 200) {
  return Promise.resolve(
    new Response(JSON.stringify(body), {
      status,
      headers: { "Content-Type": "application/json" },
    })
  );
}

describe("Hive Admin Console UI & XSS Safety", () => {
  beforeEach(() => {
    const store = new Map<string, string>();
    const memoryStorage: Storage = {
      get length() {
        return store.size;
      },
      clear: () => store.clear(),
      getItem: (k: string) => store.get(k) ?? null,
      key: (i: number) => Array.from(store.keys())[i] ?? null,
      removeItem: (k: string) => {
        store.delete(k);
      },
      setItem: (k: string, v: string) => {
        store.set(k, String(v));
      },
    };
    Object.defineProperty(globalThis, "localStorage", { value: memoryStorage, configurable: true, writable: true });
    Object.defineProperty(window, "localStorage", { value: memoryStorage, configurable: true, writable: true });
    document.documentElement.classList.remove("dark");
    vi.restoreAllMocks();
    (globalThis as any).WebSocket = class {
      close() {}
    };
  });

  afterEach(() => {
    cleanup();
  });

  function installAuthenticatedFetchMock(opts: { loggedIn?: boolean; publicReadonly?: boolean } = {}) {
    const loggedIn = opts.loggedIn ?? true;
    const publicReadonly = opts.publicReadonly ?? false;
    vi.spyOn(globalThis, "fetch").mockImplementation((input: RequestInfo | URL) => {
      const url = typeof input === "string" ? input : input.toString();
      if (url.includes("/api/admin/auth/status")) {
        return mockJsonResponse({
          initialized: true,
          logged_in: loggedIn,
          public_readonly: publicReadonly,
          username: loggedIn ? "operator" : "",
          csrf_token: loggedIn ? "test-csrf-token" : "",
        });
      }
      if (url.includes("/api/admin/overview")) {
        return mockJsonResponse({
          events_24h: 42,
          ssh_sessions_24h: 3,
          open_incidents: 2,
          pending_triage: 1,
          malware_count: 1,
          canary_hits: 3,
          llm_spent_usd: 0.12,
          top_cves: [{ cve_id: "CVE-2025-29927", count: 14 }],
          events_by_trap: [
            { trap_kind: "cowrie", count: 28 },
            { trap_kind: "webcve", count: 14 },
          ],
          top_ips: [{ ip: "198.51.100.77", count: 28, country_code: "US" }],
          recent_ssh_sessions: [
            {
              id: "r1",
              source_ip: "198.51.100.77",
              username: "root",
              auth_succeeded: true,
              commands: ["uname -a", "cat /var/www/app/.env"],
              duration_ms: 1400,
              started_at: "2026-11-16T10:00:00Z",
            },
          ],
          recent_service_events: [
            {
              id: "svc-1",
              source_ip: "203.0.113.5",
              dest_port: 11434,
              protocol: "http",
              trap_kind: "llmproxy",
              persona: "ollama:tags",
              cve_id: "OLLAMA-MODEL-ENUM",
              http_method: "GET",
              http_path: "/api/tags",
              response_summary: "Returned decoy Ollama models",
              severity_score: 45,
              observed_at: "2026-11-16T10:05:00Z",
            },
          ],
        });
      }
      if (url.includes("/api/admin/replays/r1")) {
        return mockJsonResponse({
          id: "r1",
          source_ip: "198.51.100.77",
          hassh: "abc123",
          username: "root",
          auth_succeeded: true,
          commands: ["uname -a", "nvidia-smi"],
          asciicast_v2:
            '{"version":2,"width":100,"height":30,"timestamp":1794846622}\n[0,"o","root@prod-ai-gw-01:~# uname -a\\r\\n"]\n[0.4,"o","Linux prod-ai-gw-01\\r\\n"]\n',
          duration_ms: 1400,
          started_at: "2026-11-16T10:00:00Z",
        });
      }
      if (url.includes("/api/admin/live-radar")) {
        return mockJsonResponse({
          window: "60m",
          kpis: {
            events_24h: 42,
            events_60m: 12,
            events_5m: 5,
            events_per_min: 1.0,
            unique_ips_24h: 9,
            critical_events_24h: 6,
            ssh_intrusions_24h: 3,
            active_bans: 2,
            online_sensors: 1,
          },
          sensor_nodes: [
            {
              id: "node-1",
              name: "vps-sg-1",
              region: "sg",
              public_ip: "198.51.100.1",
              status: "online",
              geo: { lat: 1.35, lon: 103.82, country_code: "SG", region_label: "Sensor · Singapore", approximate: false },
            },
          ],
          timeline: [
            { bucket_iso: "2026-11-17T00:50:00Z", label: "00:50", cowrie: 4, webcve: 2, llmproxy: 1, infratrap: 0, heralding: 1, total: 8 },
            { bucket_iso: "2026-11-17T00:52:00Z", label: "00:52", cowrie: 2, webcve: 1, llmproxy: 1, infratrap: 0, heralding: 0, total: 4 },
          ],
          kill_chain: [
            { stage: "recon", label: "Recon & Service Scans", description: "Port & banner scans", count: 42 },
            { stage: "bruteforce", label: "Credential & Auth Probes", description: "SSH & FTP brute-force", count: 18 },
            { stage: "exploitation", label: "Shell & Exploit Attempts", description: "CVE payloads", count: 7 },
            { stage: "credential_abuse", label: "Canary & AI Gateway Abuse", description: "Stolen keys", count: 3 },
            { stage: "containment", label: "Quarantined & Mitigated", description: "Guard rules", count: 2 },
          ],
          vector_matrix: [
            { dest_port: 22, protocol: "ssh", trap_kind: "cowrie", count: 28, unique_ips: 6, max_severity: 85 },
            { dest_port: 11434, protocol: "http", trap_kind: "llmproxy", count: 6, unique_ips: 2, max_severity: 70 },
          ],
          attack_origins: [
            {
              ip: "198.51.100.77",
              count: 28,
              distinct_traps: 2,
              top_trap: "cowrie",
              top_port: 22,
              max_severity: 85,
              last_seen_at: "2026-11-17T00:52:00Z",
              greynoise: "malicious",
              asn: 64512,
              abuse_score: 90,
              geo: { lat: 50.11, lon: 8.68, country_code: "DE", region_label: "Germany", approximate: false },
            },
          ],
          top_commands: [{ command: "nvidia-smi", count: 4 }],
          recent_feed: [
            {
              id: "ev-radar-1",
              source_ip: "198.51.100.77",
              dest_port: 22,
              protocol: "ssh",
              trap_kind: "cowrie",
              persona: "ssh",
              cve_id: "",
              is_kev: false,
              http_method: "",
              http_path: "",
              raw_payload: "uname -a",
              response_summary: "SSH session closed after GPU probe",
              severity_score: 85,
              canary_hit: false,
              observed_at: "2026-11-17T00:52:00Z",
              ssh_replay_id: "r1",
              geo: { lat: 50.11, lon: 8.68, country_code: "DE", region_label: "Germany", approximate: false },
            },
          ],
        });
      }
      if (url.includes("/api/admin/nodes")) return mockJsonResponse({ nodes: [] });
      if (url.includes("/api/admin/traps")) return mockJsonResponse({ traps: [] });
      if (url.includes("/api/admin/guard/decisions")) return mockJsonResponse({ decisions: [] });
      if (url.includes("/api/admin/guard/allowlist")) return mockJsonResponse({ allowlist: [] });
      if (url.includes("/api/admin/guard/rules")) return mockJsonResponse({ rules: [] });
      if (url.includes("/api/admin/guard/waf-expr")) return mockJsonResponse({ expression: "", enterprise_enabled: false });
      if (url.includes("/api/admin/audit-logs")) return mockJsonResponse({ logs: [] });
      if (url.includes("/api/admin/incidents")) return mockJsonResponse({ incidents: [] });
      if (url.includes("/api/admin/telemetry")) {
        return mockJsonResponse({
          events: [
            {
              id: "ev1",
              source_ip: "203.0.113.9",
              dest_port: 80,
              protocol: "http",
              trap_kind: "webcve",
              persona: "nextjs",
              cve_id: "CVE-2025-29927",
              is_kev: true,
              ja4: "t13d00_test",
              hassh: "",
              http_method: "GET",
              http_path: "<img src=x onerror=alert(1)>",
              raw_payload: "GET <img src=x onerror=alert(1)> HTTP/1.1",
              response_summary: "trapped",
              severity_score: 90,
              observed_at: "2026-11-16T10:00:00Z",
            },
          ],
          replays: [],
          counts_by_trap: { cowrie: 28, llmproxy: 4, webcve: 14 },
        });
      }
      if (url.includes("/api/admin/llm/conversations")) return mockJsonResponse({ conversations: [] });
      if (url.includes("/api/admin/llm/personas")) return mockJsonResponse({ personas: [] });
      if (url.includes("/api/admin/llm/budget")) return mockJsonResponse({ spent_today_usd: 0, cap_usd: 0 });
      if (url.includes("/api/admin/llm/settings")) {
        return mockJsonResponse({
          base_url: "",
          model: "deepseek-v4",
          has_api_key: false,
          api_key_masked: "",
          max_daily_usd: 0,
          allow_unauthenticated_chat: false,
          spent_today_usd: 0,
          active_mode: "builtin_free",
        });
      }
      if (url.includes("/api/admin/canaries")) return mockJsonResponse({ canaries: [] });
      if (url.includes("/api/admin/malware")) {
        return mockJsonResponse({
          artifacts: [
            {
              sha256: "a".repeat(64),
              md5: "b".repeat(32),
              file_size: 128,
              mime_type: "text/x-sh",
              source_urls: ["http://evil.c2.invalid/kinsing.sh"],
              yara_matches: ["Shell_Payload"],
              vt_malicious: 0,
              vt_total: 0,
              seen_count: 1,
              first_seen_at: "2026-11-16T10:00:00Z",
              last_seen_at: "2026-11-16T10:00:00Z",
            },
          ],
        });
      }
      return mockJsonResponse({});
    });
  }

  it("renders navigation, opens native SSH terminal replay, configures LLM, escapes XSS, and toggles Light/Dark theme", async () => {
    installAuthenticatedFetchMock();
    render(<App />);

    await waitFor(() => expect(screen.getByText("DECEPTION HIVE")).toBeInTheDocument());
    await waitFor(() => expect(screen.getByText(/uname -a/)).toBeInTheDocument());
    expect(screen.getByText(/OLLAMA-MODEL-ENUM/)).toBeInTheDocument();

    // Open Watch Replay modal
    fireEvent.click(screen.getByText("Watch Replay"));
    await waitFor(() => expect(screen.getByTestId("terminal-replay-modal")).toBeInTheDocument());
    await waitFor(() => expect(screen.getByText(/SSH \/ Telnet Terminal Replay/)).toBeInTheDocument());
    fireEvent.click(screen.getByText("Close"));
    await waitFor(() => expect(screen.queryByTestId("terminal-replay-modal")).toBeNull());

    // Light / Dark theme toggle
    const toggleBtn = screen.getByTestId("theme-toggle");
    expect(document.documentElement.classList.contains("dark")).toBe(false);
    fireEvent.click(toggleBtn);
    expect(document.documentElement.classList.contains("dark")).toBe(true);
    expect(localStorage.getItem("hp_theme")).toBe("dark");
    fireEvent.click(toggleBtn);
    expect(document.documentElement.classList.contains("dark")).toBe(false);
    expect(localStorage.getItem("hp_theme")).toBe("light");

    fireEvent.click(screen.getByText("Nodes & Traps"));
    await waitFor(() => expect(screen.getByText("Enroll Remote Node")).toBeInTheDocument());

    fireEvent.click(screen.getByText("Active Guard"));
    await waitFor(() => expect(screen.getByText(/Zero Blind Auto-Ban Default/)).toBeInTheDocument());

    fireEvent.click(screen.getByText("Incidents & Replays"));
    await waitFor(() => expect(screen.getByText(/<img src=x onerror=alert\(1\)>/i)).toBeInTheDocument());
    expect(document.querySelectorAll("img").length).toBe(0);

    fireEvent.click(screen.getByText("LLM Spy & Studio"));
    await waitFor(() => expect(screen.getByText(/Chameleon Persona Studio/)).toBeInTheDocument());
    expect(screen.getByText("Upstream LLM Provider Configuration")).toBeInTheDocument();
    expect(screen.getByText("DeepSeek V4")).toBeInTheDocument();
    expect(screen.getByText("OpenAI (GPT-6)")).toBeInTheDocument();

    fireEvent.click(screen.getByText("Live Threat Radar"));
    await waitFor(() => expect(screen.getByTestId("world-threat-map")).toBeInTheDocument());
    await waitFor(() => expect(screen.getByText(/Global Live Attack Vector Radar/)).toBeInTheDocument());
    expect(screen.getByText(/24h Attack Kill-Chain Funnel/)).toBeInTheDocument();
    expect(document.querySelectorAll("img").length).toBe(0);

    fireEvent.click(screen.getByText("Canary Factory"));
    await waitFor(() => expect(screen.getByText(/Mint Signed Traceable Canary Keys/)).toBeInTheDocument());

    fireEvent.click(screen.getByText("Malware Vault"));
    await waitFor(() => expect(screen.getByText("http://evil.c2.invalid/kinsing.sh")).toBeInTheDocument());
    const urlEl = screen.getByText("http://evil.c2.invalid/kinsing.sh");
    expect(urlEl.closest("a")).toBeNull();
  });

  it("supports public read-only showcase mode and opens on-demand Admin Login modal", async () => {
    installAuthenticatedFetchMock({ loggedIn: false, publicReadonly: true });
    render(<App />);

    await waitFor(() => expect(screen.getByText("Read-Only")).toBeInTheDocument());
    expect(screen.getByText(/Public Read-Only Showcase/)).toBeInTheDocument();
    await waitFor(() => expect(screen.getByText(/uname -a/)).toBeInTheDocument());

    // Mutation controls hidden in read-only pages
    fireEvent.click(screen.getByText("Canary Factory"));
    await waitFor(() => expect(screen.getByText("Canary Key Minting")).toBeInTheDocument());
    expect(screen.queryByText("Mint Canary Key")).toBeNull();

    // Open Admin Login modal
    const loginBtns = screen.getAllByRole("button", { name: /Admin Login/i });
    fireEvent.click(loginBtns[0]);
    await waitFor(() => expect(screen.getByRole("dialog", { name: "Admin Login" })).toBeInTheDocument());
    expect(screen.getByText("Operator Admin Login")).toBeInTheDocument();
  });
});
