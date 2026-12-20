// Terminal yetkisi zorlaması (PR-3).
//   normal          → mevcut davranış (işletim sistemi kullanıcısı, host kabuğu; uyarılı).
//   custom / root   → Linux'ta bwrap izole çalışma alanı; ağ terminal.network'e göre.
//                     Linux dışında kabuk KAPALI (sessizce host'a düşmez).
// Karar saf bir fonksiyondur (platform parametresi), böylece her platform matrisi test edilebilir.
import type { Policy, ResolvedTerminal } from "./config.js";
import { terminalWarnings } from "./config.js";
import { probeWorkspaceHttps, probeWorkspaceShell } from "./workspace-shell.js";

export type NetworkMode = "none" | "allowlist" | "open" | "inherit";
export interface TerminalDecision { mode: "host" | "isolated" | "refused"; network: NetworkMode; reason?: string }

export function decideTerminal(t: ResolvedTerminal | undefined, platform: string = process.platform): TerminalDecision {
  if (!t || t.level === "normal") return { mode: "host", network: "open" };
  if (platform !== "linux") {
    return { mode: "refused", network: "none", reason: `terminal '${t.level}' bu platformda (${platform}) zorlanamaz; kabuk kapalı` };
  }
  const n = t.network;
  if (n.mode === "inherit") return { mode: "isolated", network: "inherit" };
  if (n.mode === "none" || (n.mode === "allowlist" && n.allowDomains.length === 0)) return { mode: "isolated", network: "none" };
  if (n.allowPorts.length > 0 && !n.allowPorts.includes(443)) {
    return { mode: "refused", network: "none", reason: "terminal ağ: allowPorts 443 içermeli (HTTPS proxy)" };
  }
  return { mode: "isolated", network: n.mode === "open" ? "open" : "allowlist" };
}

/** Kararı politikaya uygular. Yalnız HTTP çalışma alanı kabuğunun mevcut alanlarını kullanır; yeni yol açmaz. */
export function applyTerminal(p: Policy, d: TerminalDecision, t: ResolvedTerminal): Policy {
  if (d.mode === "host") return p;
  if (d.mode === "refused") return { ...p, shell: { ...p.shell, enabled: false }, workspaceHttps: false };
  // inherit: ağ politikası olduğu gibi kalır (operatörün HARDTOOLS_WORKSPACE_HTTPS ayarı dahil).
  if (d.network === "inherit") return { ...p, shellWorker: "workspace" };
  const net: Policy["net"] = d.network === "none" ? p.net : {
    ...p.net,
    enabled: true,
    schemes: ["https"],
    ports: [443],
    allowDomains: d.network === "allowlist" ? [...t.network.allowDomains] : [],
    denyDomains: [...t.network.denyDomains],
    requireAllowDomains: d.network === "allowlist",
  };
  return { ...p, shellWorker: "workspace", workspaceHttps: d.network !== "none", net };
}

/** Başlangıçta çağrılır. Dönen politika kullanılmalı; notlar konsola yazılır. Hata olursa kabuk kapanır, sunucu değil. */
export async function enforceTerminal(p: Policy): Promise<{ policy: Policy; notes: string[] }> {
  const notes = terminalWarnings(p.terminal);
  if (!p.terminal || !p.shell.enabled) return { policy: p, notes };
  const d = decideTerminal(p.terminal);
  if (d.mode === "host") return { policy: p, notes };
  if (d.mode === "refused") {
    notes.push(`uyarı: ${d.reason}`);
    return { policy: applyTerminal(p, d, p.terminal), notes };
  }
  let next = applyTerminal(p, d, p.terminal);
  try {
    probeWorkspaceShell(next);
    if (next.workspaceHttps) await probeWorkspaceHttps(next);
    notes.push(`terminal: '${p.terminal.level}' izole çalışma alanında (ağ: ${d.network})`);
  } catch (e) {
    notes.push(`uyarı: terminal izole çalıştırılamadı, kabuk kapalı: ${(e as Error).message}`);
    next = { ...next, shell: { ...next.shell, enabled: false }, workspaceHttps: false, shellWorker: undefined };
  }
  return { policy: next, notes };
}
