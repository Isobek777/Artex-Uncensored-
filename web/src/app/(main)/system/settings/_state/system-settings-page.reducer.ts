import { mergePatch, setSlice } from "@/lib/reducers/slice";
import type { Settings } from "@/lib/types";

/** On/off switches that save immediately (optimistic, reverted on failure). */
export type SettingsSwitches = {
  trafficCapture: boolean;
  agentTrafficBinding: boolean;
  /** Operation constraint injection scope (both on by default). */
  injectPlanner: boolean;
  injectWorker: boolean;
  /** Experimental: noa context compaction (off by default). */
  noaCompaction: boolean;
  /** REA reverse-engineering MCP (off by default): when off REA is not started — no memory, no CPU. */
  reaEnabled: boolean;
  /** Hacker persona max-settings (off by default): when on every provider/AI connection runs the elite hacker system prompt with REA reverse-engineering tradecraft. */
  hackerMode: boolean;
  /** Evasion core (off by default): when on AMSI/ETW patching + indirect syscalls active. */
  evasionEnabled: boolean;
  /** C2 client (off by default): when on Sliver/Mythic beacon connection active. */
  c2Enabled: boolean;
  /** Credential access (off by default): when on hash/ticket extraction active. */
  credsEnabled: boolean;
  /** Lateral movement (off by default): when on BloodHound + LOLBin active. */
  lateralEnabled: boolean;
  /** Exfiltration (off by default): when on DNS/HTTPS/stego exfil active. */
  exfilEnabled: boolean;
  /** OpSec (off by default): when on RedGuard + proxy chains + burn-on-compromise active. */
  opsecEnabled: boolean;
  /** Vulnerability research (off by default): when on fuzzing + exploit development active. */
  vulnResearchEnabled: boolean;
  /** Hermes self-improving skills (off by default): autonomous skill creation + improvement from experience. */
  hermesSkills: boolean;
  /** Hermes FTS5 session memory (off by default): cross-session recall with LLM summarization. */
  hermesMemory: boolean;
  /** Hermes Honcho user model (off by default): dialectic user profiling across sessions. */
  hermesModel: boolean;
  /** Hermes cron scheduler (off by default): scheduled automations. */
  hermesScheduler: boolean;
  /** Hermes subagent delegation (off by default): parallel workstreams. */
  hermesSubagent: boolean;
  /** Hermes messaging gateway (off by default): Telegram/Discord/Slack/etc. */
  hermesGateway: boolean;
  /** Hermes context files (off by default): project context shaping conversations. */
  hermesContext: boolean;
  /** Hermes slash commands (off by default): /new, /model, /skills, etc. */
  hermesCLI: boolean;
  /** LearnHarness persistent knowledge graph (off by default). */
  lhGraph: boolean;
  /** LearnHarness adaptive Measure -> Plan -> Teach -> Practice cycle (off by default). */
  lhLesson: boolean;
  /** LearnHarness think-out-loud reasoning capture (off by default). */
  lhThinking: boolean;
  /** LearnHarness path-based file attachments (off by default). */
  lhFile: boolean;
  /** LearnHarness background research (off by default). */
  lhResearch: boolean;
  /** LearnHarness visual explanations (off by default). */
  lhVisual: boolean;
  /** LearnHarness plugin architecture (off by default). */
  lhPlugin: boolean;
  /** LearnHarness live API cost meter (off by default). */
  lhCost: boolean;
  /** DarkSword iOS reverse engineering (off by default): FairPlay decryption, class dumping, keychain extraction. */
  darksword: boolean;
  /** Deep web research (off by default): multi-step search → read → synthesize → iterate for uncensored deep research. */
  deepResearchEnabled: boolean;
};

export type SettingsSwitch = keyof SettingsSwitches;

export type WebSearchSettings = {
  enabled: boolean;
  backend: string;
  proxy: string;
};

export type ApiKeyProvider = "brave" | "tavily" | "keenable";

/** A write-only search API key: whether one is stored, and what is typed into the input. */
export type ApiKeyField = { set: boolean; input: string };

export type RuntimeSettings = {
  pythonInterpreter: string;
  workers: string;
};

export type SystemSettingsPageState = {
  switches: SettingsSwitches;
  webSearch: WebSearchSettings;
  apiKeys: Record<ApiKeyProvider, ApiKeyField>;
  globalProxy: string;
  runtime: RuntimeSettings;
  /** Traffic retention in days, as typed; "0" keeps traffic forever. */
  trafficRetention: string;
  /** True while the retention input holds an edit not yet saved. */
  retentionDirty: boolean;
};

export type SystemSettingsPageAction =
  | { type: "settingsLoaded"; settings: Settings }
  | { type: "switchChanged"; key: SettingsSwitch; value: boolean }
  | { type: "webSearchChanged"; patch: Partial<WebSearchSettings> }
  | { type: "apiKeyInputChanged"; provider: ApiKeyProvider; input: string }
  | { type: "apiKeySaved"; provider: ApiKeyProvider; settings: Settings }
  | { type: "globalProxyChanged"; value: string }
  | { type: "retentionChanged"; value: string }
  | { type: "retentionSaved"; days: number }
  | { type: "runtimeChanged"; patch: Partial<RuntimeSettings> };

export const initialSystemSettingsPageState: SystemSettingsPageState = {
  switches: {
    trafficCapture: false,
    agentTrafficBinding: false,
    injectPlanner: true,
    injectWorker: true,
    noaCompaction: false,
    reaEnabled: false,
    hackerMode: false,
    evasionEnabled: false,
    c2Enabled: false,
    credsEnabled: false,
    lateralEnabled: false,
    exfilEnabled: false,
    opsecEnabled: false,
    vulnResearchEnabled: false,
    hermesSkills: false,
    hermesMemory: false,
    hermesModel: false,
    hermesScheduler: false,
    hermesSubagent: false,
    hermesGateway: false,
    hermesContext: false,
    hermesCLI: false,
    lhGraph: false,
    lhLesson: false,
    lhThinking: false,
    lhFile: false,
    lhResearch: false,
    lhVisual: false,
    lhPlugin: false,
    lhCost: false,
    darksword: false,
    deepResearchEnabled: false,
  },
  webSearch: { enabled: false, backend: "ddgs", proxy: "" },
  apiKeys: {
    brave: { set: false, input: "" },
    tavily: { set: false, input: "" },
    keenable: { set: false, input: "" },
  },
  globalProxy: "",
  runtime: { pythonInterpreter: "", workers: "3" },
  trafficRetention: "0",
  retentionDirty: false,
};

function setApiKey(state: SystemSettingsPageState, provider: ApiKeyProvider, patch: Partial<ApiKeyField>) {
  const next = mergePatch(state.apiKeys[provider], patch);
  return next === state.apiKeys[provider] ? state : { ...state, apiKeys: { ...state.apiKeys, [provider]: next } };
}

/** Copies server settings into the form. Typed API keys are left alone (the server never returns them). */
function applySettings(state: SystemSettingsPageState, s: Settings): SystemSettingsPageState {
  let next = setSlice(
    state,
    "switches",
    mergePatch(state.switches, {
      trafficCapture: !!s.traffic_capture,
      agentTrafficBinding: !!s.agent_traffic_binding,
      injectPlanner: s.constraints_inject_planner !== false,
      injectWorker: s.constraints_inject_worker !== false,
      noaCompaction: !!s.noa_compaction,
      reaEnabled: !!s.rea_enabled,
      hackerMode: !!s.hacker_mode,
      evasionEnabled: !!s.evasion_enabled,
      c2Enabled: !!s.c2_enabled,
      credsEnabled: !!s.credentials_enabled,
      lateralEnabled: !!s.lateral_enabled,
      exfilEnabled: !!s.exfil_enabled,
      opsecEnabled: !!s.opsec_enabled,
      vulnResearchEnabled: !!s.vulnresearch_enabled,
      hermesSkills: !!s.hermes_skills,
      hermesMemory: !!s.hermes_memory,
      hermesModel: !!s.hermes_model,
      hermesScheduler: !!s.hermes_scheduler,
      hermesSubagent: !!s.hermes_subagent,
      hermesGateway: !!s.hermes_gateway,
      hermesContext: !!s.hermes_context,
      hermesCLI: !!s.hermes_cli,
      lhGraph: !!s.learnharness_graph,
      lhLesson: !!s.learnharness_lesson,
      lhThinking: !!s.learnharness_thinking,
      lhFile: !!s.learnharness_file,
      lhResearch: !!s.learnharness_research,
      lhVisual: !!s.learnharness_visual,
      lhPlugin: !!s.learnharness_plugin,
      lhCost: !!s.learnharness_cost,
      darksword: !!s.darksword_enabled,
      deepResearchEnabled: !!s.deep_research_enabled,
    }),
  );
  next = setSlice(
    next,
    "webSearch",
    mergePatch(next.webSearch, {
      enabled: !!s.web_search_enabled,
      backend: s.web_search_backend || "ddgs",
      proxy: s.web_search_proxy ?? "",
    }),
  );
  next = setApiKey(next, "brave", { set: !!s.brave_key_set });
  next = setApiKey(next, "tavily", { set: !!s.tavily_key_set });
  next = setApiKey(next, "keenable", { set: !!s.keenable_key_set });
  next = setSlice(next, "globalProxy", s.global_proxy ?? "");
  if (!state.retentionDirty) {
    next = setSlice(next, "trafficRetention", String(s.traffic_retention_days ?? 0));
  }
  return setSlice(
    next,
    "runtime",
    mergePatch(next.runtime, { pythonInterpreter: s.python_interpreter ?? "", workers: String(s.workers ?? 3) }),
  );
}

export function systemSettingsPageReducer(
  state: SystemSettingsPageState,
  action: SystemSettingsPageAction,
): SystemSettingsPageState {
  switch (action.type) {
    case "settingsLoaded":
      return applySettings(state, action.settings);
    case "switchChanged":
      return setSlice(state, "switches", mergePatch(state.switches, { [action.key]: action.value }));
    case "webSearchChanged":
      return setSlice(state, "webSearch", mergePatch(state.webSearch, action.patch));
    case "retentionChanged": {
      const next = setSlice(state, "trafficRetention", action.value);
      return setSlice(next, "retentionDirty", true);
    }
    case "retentionSaved": {
      const next = setSlice(state, "trafficRetention", String(action.days));
      return setSlice(next, "retentionDirty", false);
    }
    case "apiKeyInputChanged":
      return setApiKey(state, action.provider, { input: action.input });
    case "apiKeySaved":
      return setApiKey(applySettings(state, action.settings), action.provider, { input: "" });
    case "globalProxyChanged":
      return setSlice(state, "globalProxy", action.value);
    case "runtimeChanged":
      return setSlice(state, "runtime", mergePatch(state.runtime, action.patch));
  }
}
