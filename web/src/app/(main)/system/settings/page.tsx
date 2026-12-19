"use client";

import * as React from "react";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  CpuIcon,
  EraserIcon,
  FlaskConicalIcon,
  KeyboardIcon,
  RadioTowerIcon,
  SearchIcon,
  ShieldAlertIcon,
} from "lucide-react";
import { toast } from "sonner";

import { ReadErrorNotice } from "@/components/read-error-notice";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { CHAT_SEND_MODE_OPTIONS, type ChatSendMode, setChatSendMode, useChatSendMode } from "@/lib/chat-send-mode";
import { writeQueryData } from "@/lib/query/client";
import { queryKeys } from "@/lib/query/keys";
import { useReadState } from "@/lib/query/use-fresh-read";
import type { Settings } from "@/lib/types";

import { initialSystemSettingsPageState, systemSettingsPageReducer } from "./_state/system-settings-page.reducer";
import { NoiseProfileCard } from "./noise-profile-card";
import { SSRFVerificationCard } from "./ssrf-verification-card";

// Renders a translated string, turning <b>…</b> and <code>…</code> spans into elements, so a sentence with emphasis stays one key.
function rich(s: string): React.ReactNode[] {
  return s.split(/(<b>.*?<\/b>|<code>.*?<\/code>)/).map((part, i) => {
    const b = /^<b>(.*)<\/b>$/.exec(part);
    if (b) return <b key={i}>{b[1]}</b>;
    const c = /^<code>(.*)<\/code>$/.exec(part);
    if (c) return <code key={i}>{c[1]}</code>;
    return part;
  });
}

export default function SystemSettingsPage() {
  const [state, dispatch] = React.useReducer(systemSettingsPageReducer, initialSystemSettingsPageState);
  const {
    switches,
    webSearch: webSearchState,
    apiKeys,
    globalProxy: globalProxyInput,
    runtime,
    trafficRetention,
  } = state;
  const { trafficCapture, agentTrafficBinding, injectPlanner, injectWorker, noaCompaction, reaEnabled, hackerMode, evasionEnabled, c2Enabled, credsEnabled, lateralEnabled, exfilEnabled, opsecEnabled, vulnResearchEnabled, hermesSkills, hermesMemory, hermesModel, hermesScheduler, hermesSubagent, hermesGateway, hermesContext, hermesCLI, lhGraph, lhLesson, lhThinking, lhFile, lhResearch, lhVisual, lhPlugin, lhCost, darksword, deepResearchEnabled } = switches;
  const { enabled: webSearch, backend, proxy: proxyInput } = webSearchState;
  const { set: braveKeySet, input: braveKeyInput } = apiKeys.brave;
  const { set: tavilyKeySet, input: tavilyKeyInput } = apiKeys.tavily;
  const { set: keenableKeySet, input: keenableKeyInput } = apiKeys.keenable;
  const { pythonInterpreter: pyInterp, workers } = runtime;
  // Pure frontend preference: bypasses /api/settings, reads and writes localStorage directly.
  const sendMode = useChatSendMode();

  const queryClient = useQueryClient();
  const settingsQuery = useQuery({ queryKey: queryKeys.settings(), queryFn: api.settings });
  const loaded = useReadState(queryKeys.settings()).seen;
  const reseed = React.useRef(true);
  React.useEffect(() => {
    const s = settingsQuery.data;
    if (!loaded || !s || !reseed.current) return;
    reseed.current = false;
    dispatch({ type: "settingsLoaded", settings: s });
  }, [loaded, settingsQuery.data]);

  const apply = (s: Settings) => {
    reseed.current = false;
    dispatch({ type: "settingsLoaded", settings: s });
    void writeQueryData(queryClient, queryKeys.settings(), s);
  };
  const saveFailed = (e: Error) => toast.error(t("Save failed: {error}", { error: e.message }));

  const workersSave = useMutation({
    mutationFn: (n: number) => api.setSettings({ workers: n }),
    onSuccess: (s) => {
      apply(s);
      toast.success(t("Saved the concurrent worker agent count (applies to tasks started afterwards)"));
    },
    onError: saveFailed,
  });
  const saveWorkers = () => {
    const n = Number(workers);
    if (!Number.isInteger(n) || n <= 0) {
      toast.error(t("Concurrency must be an integer greater than 0"));
      return;
    }
    workersSave.mutate(n);
  };

  const pythonSave = useMutation({
    mutationFn: () => api.setSettings({ python_interpreter: pyInterp.trim() }),
    onSuccess: (s) => {
      apply(s);
      toast.success(t("Saved Python interpreter config"));
    },
    onError: saveFailed,
  });
  const retentionSave = useMutation({
    mutationFn: (days: number) => api.setSettings({ traffic_retention_days: days }),
    onSuccess: (s, days) => {
      apply(s);
      dispatch({ type: "retentionSaved", days: s.traffic_retention_days ?? 0 });
      toast.success(
        days === 0
          ? t("Traffic retention disabled; recorded traffic is kept forever")
          : t("Traffic older than {days} days will be deleted", { days }),
      );
    },
    onError: saveFailed,
  });
  const savingRetention = retentionSave.isPending;
  const saveRetention = () => {
    const raw = trafficRetention.trim();
    const days = Number(raw);
    if (!raw || !Number.isInteger(days) || days < 0) {
      toast.error(t("Retention must be a whole number of days (0 keeps traffic forever)"));
      return;
    }
    retentionSave.mutate(days);
  };

  const prune = useMutation({
    mutationFn: api.trafficPrune,
    onSuccess: (r) =>
      toast.success(t("Deleted {count} traffic records older than the retention window", { count: r.deleted })),
    onError: (e) => toast.error(t("Prune failed: {error}", { error: e.message })),
  });
  const pruning = prune.isPending;

  const pythonDetect = useMutation({
    mutationFn: api.detectPython,
    onSuccess: (r) => dispatch({ type: "runtimeChanged", patch: { pythonInterpreter: r.python_interpreter } }),
  });

  const trafficSave = useMutation({
    mutationFn: (v: boolean) => api.setSettings({ traffic_capture: v }),
    onSuccess: apply,
    onError: (_, v) => dispatch({ type: "switchChanged", key: "trafficCapture", value: !v }), // revert on failure
  });
  const toggleTraffic = (v: boolean) => {
    dispatch({ type: "switchChanged", key: "trafficCapture", value: v }); // optimistic
    trafficSave.mutate(v);
  };

  const toggleInjectPlanner = (v: boolean) => {
    dispatch({ type: "switchChanged", key: "injectPlanner", value: v }); // optimistic
    api
      .setSettings({ constraints_inject_planner: v })
      .then(apply)
      .catch(() => dispatch({ type: "switchChanged", key: "injectPlanner", value: !v })); // revert on failure
  };

  const bindingSave = useMutation({
    mutationFn: (v: boolean) => api.setSettings({ agent_traffic_binding: v }),
    onSuccess: (s, v) => {
      apply(s);
      toast.success(v ? t("Enabled automatic agent traffic binding") : t("Disabled automatic agent traffic binding"));
    },
    onError: (e, v) => {
      dispatch({ type: "switchChanged", key: "agentTrafficBinding", value: !v });
      saveFailed(e);
    },
  });
  const toggleAgentTrafficBinding = (v: boolean) => {
    dispatch({ type: "switchChanged", key: "agentTrafficBinding", value: v });
    bindingSave.mutate(v);
  };

  const toggleInjectWorker = (v: boolean) => {
    dispatch({ type: "switchChanged", key: "injectWorker", value: v }); // optimistic
    api
      .setSettings({ constraints_inject_worker: v })
      .then(apply)
      .catch(() => dispatch({ type: "switchChanged", key: "injectWorker", value: !v })); // revert on failure
  };

  const toggleNoaCompaction = (v: boolean) => {
    dispatch({ type: "switchChanged", key: "noaCompaction", value: v }); // optimistic
    api
      .setSettings({ noa_compaction: v })
      .then((s) => {
        apply(s);
        toast.success(
          v
            ? t("Enabled noa context compaction (applies to runs started afterwards)")
            : t("Disabled noa context compaction (built-in compaction restored)"),
        );
      })
      .catch((e) => {
        dispatch({ type: "switchChanged", key: "noaCompaction", value: !v }); // revert on failure
        saveFailed(e as Error);
      });
  };

  const reaSave = useMutation({
    mutationFn: (v: boolean) => api.setSettings({ rea_enabled: v }),
    onSuccess: (s) => {
      apply(s);
      toast.success(
        v
          ? t("Enabled REA reverse-engineering MCP — start it when needed")
          : t("Disabled REA reverse-engineering MCP — not loaded, no memory, no CPU"),
      );
    },
    onError: (e, v) => {
      dispatch({ type: "switchChanged", key: "reaEnabled", value: !v }); // revert on failure
      saveFailed(e as Error);
    },
  });
  const toggleRea = (v: boolean) => {
    dispatch({ type: "switchChanged", key: "reaEnabled", value: v }); // optimistic
    reaSave.mutate(v);
  };

  const hackerSave = useMutation({
    mutationFn: (v: boolean) => api.setSettings({ hacker_mode: v }),
    onSuccess: (s) => {
      apply(s);
      toast.success(
        v
          ? t("Enabled hacker persona max-settings — REA reverse-engineering tradecraft active on every AI connection")
          : t("Disabled hacker persona max-settings — standard assistant persona restored"),
      );
    },
    onError: (e, v) => {
      dispatch({ type: "switchChanged", key: "hackerMode", value: !v }); // revert on failure
      saveFailed(e as Error);
    },
  });
  const toggleHacker = (v: boolean) => {
    dispatch({ type: "switchChanged", key: "hackerMode", value: v }); // optimistic
    hackerSave.mutate(v);
  };

  const evasionSave = useMutation({
    mutationFn: (v: boolean) => api.setSettings({ evasion_enabled: v }),
    onSuccess: (s) => {
      apply(s);
      toast.success(
        v
          ? t("Enabled evasion core — AMSI/ETW blinded, indirect syscalls active")
          : t("Disabled evasion core — standard telemetry restored"),
      );
    },
    onError: (e, v) => {
      dispatch({ type: "switchChanged", key: "evasionEnabled", value: !v }); // revert on failure
      saveFailed(e as Error);
    },
  });
  const toggleEvasion = (v: boolean) => {
    dispatch({ type: "switchChanged", key: "evasionEnabled", value: v }); // optimistic
    evasionSave.mutate(v);
  };

  const c2Save = useMutation({
    mutationFn: (v: boolean) => api.setSettings({ c2_enabled: v }),
    onSuccess: (s) => {
      apply(s);
      toast.success(
        v
          ? t("Enabled C2 client — Sliver/Mythic beacon connection active")
          : t("Disabled C2 client — beacon connection closed"),
      );
    },
    onError: (e, v) => {
      dispatch({ type: "switchChanged", key: "c2Enabled", value: !v }); // revert on failure
      saveFailed(e as Error);
    },
  });
  const toggleC2 = (v: boolean) => {
    dispatch({ type: "switchChanged", key: "c2Enabled", value: v }); // optimistic
    c2Save.mutate(v);
  };

  const credsSave = useMutation({
    mutationFn: (v: boolean) => api.setSettings({ credentials_enabled: v }),
    onSuccess: (s) => {
      apply(s);
      toast.success(
        v
          ? t("Enabled credential access — hash/ticket extraction active")
          : t("Disabled credential access"),
      );
    },
    onError: (e, v) => {
      dispatch({ type: "switchChanged", key: "credsEnabled", value: !v }); // revert on failure
      saveFailed(e as Error);
    },
  });
  const toggleCreds = (v: boolean) => {
    dispatch({ type: "switchChanged", key: "credsEnabled", value: v }); // optimistic
    credsSave.mutate(v);
  };

  const lateralSave = useMutation({
    mutationFn: (v: boolean) => api.setSettings({ lateral_enabled: v }),
    onSuccess: (s) => {
      apply(s);
      toast.success(
        v
          ? t("Enabled lateral movement — BloodHound + LOLBin active")
          : t("Disabled lateral movement"),
      );
    },
    onError: (e, v) => {
      dispatch({ type: "switchChanged", key: "lateralEnabled", value: !v }); // revert on failure
      saveFailed(e as Error);
    },
  });
  const toggleLateral = (v: boolean) => {
    dispatch({ type: "switchChanged", key: "lateralEnabled", value: v }); // optimistic
    lateralSave.mutate(v);
  };

  const exfilSave = useMutation({
    mutationFn: (v: boolean) => api.setSettings({ exfil_enabled: v }),
    onSuccess: (s) => {
      apply(s);
      toast.success(
        v
          ? t("Enabled exfiltration — DNS/HTTPS/stego channels active")
          : t("Disabled exfiltration"),
      );
    },
    onError: (e, v) => {
      dispatch({ type: "switchChanged", key: "exfilEnabled", value: !v }); // revert on failure
      saveFailed(e as Error);
    },
  });
  const toggleExfil = (v: boolean) => {
    dispatch({ type: "switchChanged", key: "exfilEnabled", value: v }); // optimistic
    exfilSave.mutate(v);
  };

  const opsecSave = useMutation({
    mutationFn: (v: boolean) => api.setSettings({ opsec_enabled: v }),
    onSuccess: (s) => {
      apply(s);
      toast.success(
        v
          ? t("Enabled OpSec — RedGuard + proxy chains + burn-on-compromise active")
          : t("Disabled OpSec"),
      );
    },
    onError: (e, v) => {
      dispatch({ type: "switchChanged", key: "opsecEnabled", value: !v }); // revert on failure
      saveFailed(e as Error);
    },
  });
  const toggleOpsec = (v: boolean) => {
    dispatch({ type: "switchChanged", key: "opsecEnabled", value: v }); // optimistic
    opsecSave.mutate(v);
  };

  const vulnResearchSave = useMutation({
    mutationFn: (v: boolean) => api.setSettings({ vulnresearch_enabled: v }),
    onSuccess: (s) => {
      apply(s);
      toast.success(
        v
          ? t("Enabled vulnerability research — fuzzing + exploit development active")
          : t("Disabled vulnerability research"),
      );
    },
    onError: (e, v) => {
      dispatch({ type: "switchChanged", key: "vulnResearchEnabled", value: !v }); // revert on failure
      saveFailed(e as Error);
    },
  });
  const toggleVulnResearch = (v: boolean) => {
    dispatch({ type: "switchChanged", key: "vulnResearchEnabled", value: v }); // optimistic
    vulnResearchSave.mutate(v);
  };

  const hermesSkillsSave = useMutation({
    mutationFn: (v: boolean) => api.setSettings({ hermes_skills: v }),
    onSuccess: (s) => {
      apply(s);
      toast.success(
        v
          ? t("Enabled Hermes self-improving skills — autonomous skill creation + improvement active")
          : t("Disabled Hermes self-improving skills"),
      );
    },
    onError: (e, v) => {
      dispatch({ type: "switchChanged", key: "hermesSkills", value: !v }); // revert on failure
      saveFailed(e as Error);
    },
  });
  const toggleHermesSkills = (v: boolean) => {
    dispatch({ type: "switchChanged", key: "hermesSkills", value: v }); // optimistic
    hermesSkillsSave.mutate(v);
  };

  const hermesMemorySave = useMutation({
    mutationFn: (v: boolean) => api.setSettings({ hermes_memory: v }),
    onSuccess: (s) => {
      apply(s);
      toast.success(
        v
          ? t("Enabled Hermes FTS5 session memory — cross-session recall active")
          : t("Disabled Hermes FTS5 session memory"),
      );
    },
    onError: (e, v) => {
      dispatch({ type: "switchChanged", key: "hermesMemory", value: !v }); // revert on failure
      saveFailed(e as Error);
    },
  });
  const toggleHermesMemory = (v: boolean) => {
    dispatch({ type: "switchChanged", key: "hermesMemory", value: v }); // optimistic
    hermesMemorySave.mutate(v);
  };

  const hermesModelSave = useMutation({
    mutationFn: (v: boolean) => api.setSettings({ hermes_model: v }),
    onSuccess: (s) => {
      apply(s);
      toast.success(
        v
          ? t("Enabled Hermes Honcho user model — dialectic profiling active")
          : t("Disabled Hermes Honcho user model"),
      );
    },
    onError: (e, v) => {
      dispatch({ type: "switchChanged", key: "hermesModel", value: !v }); // revert on failure
      saveFailed(e as Error);
    },
  });
  const toggleHermesModel = (v: boolean) => {
    dispatch({ type: "switchChanged", key: "hermesModel", value: v }); // optimistic
    hermesModelSave.mutate(v);
  };

  const hermesSchedulerSave = useMutation({
    mutationFn: (v: boolean) => api.setSettings({ hermes_scheduler: v }),
    onSuccess: (s) => {
      apply(s);
      toast.success(
        v
          ? t("Enabled Hermes cron scheduler — scheduled automations active")
          : t("Disabled Hermes cron scheduler"),
      );
    },
    onError: (e, v) => {
      dispatch({ type: "switchChanged", key: "hermesScheduler", value: !v }); // revert on failure
      saveFailed(e as Error);
    },
  });
  const toggleHermesScheduler = (v: boolean) => {
    dispatch({ type: "switchChanged", key: "hermesScheduler", value: v }); // optimistic
    hermesSchedulerSave.mutate(v);
  };

  const hermesSubagentSave = useMutation({
    mutationFn: (v: boolean) => api.setSettings({ hermes_subagent: v }),
    onSuccess: (s) => {
      apply(s);
      toast.success(
        v
          ? t("Enabled Hermes subagent delegation — parallel workstreams active")
          : t("Disabled Hermes subagent delegation"),
      );
    },
    onError: (e, v) => {
      dispatch({ type: "switchChanged", key: "hermesSubagent", value: !v }); // revert on failure
      saveFailed(e as Error);
    },
  });
  const toggleHermesSubagent = (v: boolean) => {
    dispatch({ type: "switchChanged", key: "hermesSubagent", value: v }); // optimistic
    hermesSubagentSave.mutate(v);
  };

  const hermesGatewaySave = useMutation({
    mutationFn: (v: boolean) => api.setSettings({ hermes_gateway: v }),
    onSuccess: (s) => {
      apply(s);
      toast.success(
        v
          ? t("Enabled Hermes messaging gateway — Telegram/Discord/Slack active")
          : t("Disabled Hermes messaging gateway"),
      );
    },
    onError: (e, v) => {
      dispatch({ type: "switchChanged", key: "hermesGateway", value: !v }); // revert on failure
      saveFailed(e as Error);
    },
  });
  const toggleHermesGateway = (v: boolean) => {
    dispatch({ type: "switchChanged", key: "hermesGateway", value: v }); // optimistic
    hermesGatewaySave.mutate(v);
  };

  const hermesContextSave = useMutation({
    mutationFn: (v: boolean) => api.setSettings({ hermes_context: v }),
    onSuccess: (s) => {
      apply(s);
      toast.success(
        v
          ? t("Enabled Hermes context files — project context shaping active")
          : t("Disabled Hermes context files"),
      );
    },
    onError: (e, v) => {
      dispatch({ type: "switchChanged", key: "hermesContext", value: !v }); // revert on failure
      saveFailed(e as Error);
    },
  });
  const toggleHermesContext = (v: boolean) => {
    dispatch({ type: "switchChanged", key: "hermesContext", value: v }); // optimistic
    hermesContextSave.mutate(v);
  };

  const hermesCLISave = useMutation({
    mutationFn: (v: boolean) => api.setSettings({ hermes_cli: v }),
    onSuccess: (s) => {
      apply(s);
      toast.success(
        v
          ? t("Enabled Hermes slash commands — /new, /model, /skills active")
          : t("Disabled Hermes slash commands"),
      );
    },
    onError: (e, v) => {
      dispatch({ type: "switchChanged", key: "hermesCLI", value: !v }); // revert on failure
      saveFailed(e as Error);
    },
  });
  const toggleHermesCLI = (v: boolean) => {
    dispatch({ type: "switchChanged", key: "hermesCLI", value: v }); // optimistic
    hermesCLISave.mutate(v);
  };

  const lhGraphSave = useMutation({
    mutationFn: (v: boolean) => api.setSettings({ learnharness_graph: v }),
    onSuccess: (s) => {
      apply(s);
      toast.success(v ? t("Enabled LearnHarness knowledge graph") : t("Disabled LearnHarness knowledge graph"));
    },
    onError: (e, v) => {
      dispatch({ type: "switchChanged", key: "lhGraph", value: !v });
      saveFailed(e as Error);
    },
  });
  const toggleLHGraph = (v: boolean) => {
    dispatch({ type: "switchChanged", key: "lhGraph", value: v });
    lhGraphSave.mutate(v);
  };

  const lhLessonSave = useMutation({
    mutationFn: (v: boolean) => api.setSettings({ learnharness_lesson: v }),
    onSuccess: (s) => {
      apply(s);
      toast.success(v ? t("Enabled LearnHarness lesson cycle") : t("Disabled LearnHarness lesson cycle"));
    },
    onError: (e, v) => {
      dispatch({ type: "switchChanged", key: "lhLesson", value: !v });
      saveFailed(e as Error);
    },
  });
  const toggleLHLesson = (v: boolean) => {
    dispatch({ type: "switchChanged", key: "lhLesson", value: v });
    lhLessonSave.mutate(v);
  };

  const lhThinkingSave = useMutation({
    mutationFn: (v: boolean) => api.setSettings({ learnharness_thinking: v }),
    onSuccess: (s) => {
      apply(s);
      toast.success(v ? t("Enabled LearnHarness think-out-loud") : t("Disabled LearnHarness think-out-loud"));
    },
    onError: (e, v) => {
      dispatch({ type: "switchChanged", key: "lhThinking", value: !v });
      saveFailed(e as Error);
    },
  });
  const toggleLHThinking = (v: boolean) => {
    dispatch({ type: "switchChanged", key: "lhThinking", value: v });
    lhThinkingSave.mutate(v);
  };

  const lhFileSave = useMutation({
    mutationFn: (v: boolean) => api.setSettings({ learnharness_file: v }),
    onSuccess: (s) => {
      apply(s);
      toast.success(v ? t("Enabled LearnHarness file attachments") : t("Disabled LearnHarness file attachments"));
    },
    onError: (e, v) => {
      dispatch({ type: "switchChanged", key: "lhFile", value: !v });
      saveFailed(e as Error);
    },
  });
  const toggleLHFile = (v: boolean) => {
    dispatch({ type: "switchChanged", key: "lhFile", value: v });
    lhFileSave.mutate(v);
  };

  const lhResearchSave = useMutation({
    mutationFn: (v: boolean) => api.setSettings({ learnharness_research: v }),
    onSuccess: (s) => {
      apply(s);
      toast.success(v ? t("Enabled LearnHarness background research") : t("Disabled LearnHarness background research"));
    },
    onError: (e, v) => {
      dispatch({ type: "switchChanged", key: "lhResearch", value: !v });
      saveFailed(e as Error);
    },
  });
  const toggleLHResearch = (v: boolean) => {
    dispatch({ type: "switchChanged", key: "lhResearch", value: v });
    lhResearchSave.mutate(v);
  };

  const lhVisualSave = useMutation({
    mutationFn: (v: boolean) => api.setSettings({ learnharness_visual: v }),
    onSuccess: (s) => {
      apply(s);
      toast.success(v ? t("Enabled LearnHarness visual explanations") : t("Disabled LearnHarness visual explanations"));
    },
    onError: (e, v) => {
      dispatch({ type: "switchChanged", key: "lhVisual", value: !v });
      saveFailed(e as Error);
    },
  });
  const toggleLHVisual = (v: boolean) => {
    dispatch({ type: "switchChanged", key: "lhVisual", value: v });
    lhVisualSave.mutate(v);
  };

  const lhPluginSave = useMutation({
    mutationFn: (v: boolean) => api.setSettings({ learnharness_plugin: v }),
    onSuccess: (s) => {
      apply(s);
      toast.success(v ? t("Enabled LearnHarness plugin architecture") : t("Disabled LearnHarness plugin architecture"));
    },
    onError: (e, v) => {
      dispatch({ type: "switchChanged", key: "lhPlugin", value: !v });
      saveFailed(e as Error);
    },
  });
  const toggleLHPlugin = (v: boolean) => {
    dispatch({ type: "switchChanged", key: "lhPlugin", value: v });
    lhPluginSave.mutate(v);
  };

  const lhCostSave = useMutation({
    mutationFn: (v: boolean) => api.setSettings({ learnharness_cost: v }),
    onSuccess: (s) => {
      apply(s);
      toast.success(v ? t("Enabled LearnHarness cost meter") : t("Disabled LearnHarness cost meter"));
    },
    onError: (e, v) => {
      dispatch({ type: "switchChanged", key: "lhCost", value: !v });
      saveFailed(e as Error);
    },
  });
  const toggleLHCost = (v: boolean) => {
    dispatch({ type: "switchChanged", key: "lhCost", value: v });
    lhCostSave.mutate(v);
  };

  const darkswordSave = useMutation({
    mutationFn: (v: boolean) => api.setSettings({ darksword_enabled: v }),
    onSuccess: (s) => {
      apply(s);
      toast.success(v ? t("Enabled DarkSword iOS reverse engineering") : t("Disabled DarkSword iOS reverse engineering"));
    },
    onError: (e, v) => {
      dispatch({ type: "switchChanged", key: "darksword", value: !v });
      saveFailed(e as Error);
    },
  });
  const toggleDarksword = (v: boolean) => {
    dispatch({ type: "switchChanged", key: "darksword", value: v });
    darkswordSave.mutate(v);
  };

  const deepResearchSave = useMutation({
    mutationFn: (v: boolean) => api.setSettings({ deep_research_enabled: v }),
    onSuccess: (s) => {
      apply(s);
      toast.success(v ? t("Enabled deep web research") : t("Disabled deep web research"));
    },
    onError: (e, v) => {
      dispatch({ type: "switchChanged", key: "deepResearchEnabled", value: !v });
      saveFailed(e as Error);
    },
  });
  const toggleDeepResearch = (v: boolean) => {
    dispatch({ type: "switchChanged", key: "deepResearchEnabled", value: v });
    deepResearchSave.mutate(v);
  };

  // Persist a web-search patch (enable and/or backend). Optimistic with refetch.
  const webSearchSave = useMutation({
    mutationFn: api.setSettings,
    onSuccess: (s) => {
      apply(s);
      toast.success(t("Saved web search config"));
    },
    onError: async (e) => {
      saveFailed(e);
      await queryClient.cancelQueries({ queryKey: queryKeys.settings(), exact: true });
      const s = await queryClient
        .fetchQuery({ queryKey: queryKeys.settings(), queryFn: api.settings, staleTime: 0 })
        .catch(() => null);
      if (s) {
        dispatch({
          type: "webSearchChanged",
          patch: { enabled: !!s.web_search_enabled, backend: s.web_search_backend || "ddgs" },
        });
      }
    },
  });

  const braveKeySave = useMutation({
    mutationFn: () => api.setSettings({ brave_search_api_key: braveKeyInput }),
    onSuccess: (s) => {
      apply(s);
      dispatch({ type: "apiKeySaved", provider: "brave", settings: s });
      toast.success(t("Saved Brave API Key"));
    },
    onError: saveFailed,
  });

  const tavilyKeySave = useMutation({
    mutationFn: () => api.setSettings({ tavily_search_api_key: tavilyKeyInput }),
    onSuccess: (s) => {
      apply(s);
      dispatch({ type: "apiKeySaved", provider: "tavily", settings: s });
      toast.success(t("Saved Tavily API Key"));
    },
    onError: saveFailed,
  });

  const keenableKeySave = useMutation({
    mutationFn: () => api.setSettings({ keenable_search_api_key: keenableKeyInput }),
    onSuccess: (s) => {
      apply(s);
      dispatch({ type: "apiKeySaved", provider: "keenable", settings: s });
      toast.success(t("Saved Keenable API Key"));
    },
    onError: saveFailed,
  });

  const proxySave = useMutation({
    mutationFn: () => api.setSettings({ web_search_proxy: proxyInput.trim() }),
    onSuccess: (s) => {
      apply(s);
      toast.success(s.web_search_proxy ? t("Saved egress proxy") : t("Cleared egress proxy (direct connection)"));
    },
    onError: saveFailed,
  });

  const globalProxySave = useMutation({
    mutationFn: () => api.setSettings({ global_proxy: globalProxyInput.trim() }),
    onSuccess: (s) => {
      apply(s);
      toast.success(s.global_proxy ? t("Saved global proxy") : t("Cleared global proxy (direct connection)"));
    },
    onError: saveFailed,
  });

  // Test the proxy currently in the field (the masked placeholder means the saved one). Saves nothing.
  const globalProxyTest = useMutation({
    mutationFn: () => api.testGlobalProxy(globalProxyInput.trim()),
    onSuccess: (r) => {
      if (!r.ok) toast.error(t("Proxy test failed: {error}", { error: r.error || t("unknown error") }));
      else if (r.ip)
        toast.success(
          t("Proxy test succeeded · {latency} ms · egress IP {ip}", { latency: r.latency_ms ?? 0, ip: r.ip }),
        );
      else toast.success(t("Proxy test succeeded · {latency} ms", { latency: r.latency_ms ?? 0 }));
    },
    onError: (e) => toast.error(t("Proxy test failed: {error}", { error: e.message })),
  });

  // Run a real "test" search ("test") against the CURRENT form values (backend +
  // proxy + entered key), falling back to saved values server-side. Toasts result.
  const searchTest = useMutation({
    mutationFn: () =>
      api.testWebSearch({
        web_search_backend: backend,
        web_search_proxy: proxyInput.trim(),
        brave_search_api_key: braveKeyInput,
        tavily_search_api_key: tavilyKeyInput,
        keenable_search_api_key: keenableKeyInput,
      }),
    onSuccess: (r) => {
      if (r.ok)
        toast.success(
          t("Search test succeeded · {backend} returned {count} results", {
            backend: r.backend ?? "",
            count: r.count ?? 0,
          }),
        );
      else toast.error(t("Search test failed: {error}", { error: r.error || t("unknown error") }));
    },
    onError: (e) => toast.error(t("Search test failed: {error}", { error: e.message })),
  });

  const saving =
    pythonSave.isPending ||
    pythonDetect.isPending ||
    trafficSave.isPending ||
    bindingSave.isPending ||
    webSearchSave.isPending;
  const savingKey = braveKeySave.isPending;
  const savingTavilyKey = tavilyKeySave.isPending;
  const savingKeenableKey = keenableKeySave.isPending;
  const savingProxy = proxySave.isPending;
  const savingGlobalProxy = globalProxySave.isPending;
  const savingWorkers = workersSave.isPending;
  const testing = searchTest.isPending;
  const testingGlobalProxy = globalProxyTest.isPending;

  // brave-free selected but no key stored and none being entered → tool stays off.
  const braveNeedsKey = webSearch && backend === "brave-free" && !braveKeySet;

  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">{t("System settings")}</h1>
        <p className="text-muted-foreground text-sm">{t("Global runtime switches")}</p>
      </div>
      {!loaded && settingsQuery.isError && (
        <ReadErrorNotice error={settingsQuery.error} onRetry={() => void settingsQuery.refetch()} />
      )}

      {/* Multi-column instead of grid: the web search card is several times taller than the others and
          its height varies with the selected backend (brave/tavily key inputs are conditional). A grid
          would stretch the row to the tallest card and leave blank space beside the others, while columns
          balance-fill by content height. Card spacing uses mb rather than gap — in a multi-column layout
          column-gap only covers the gaps between columns; row spacing must come from the children. */}
      <div className="columns-1 gap-4 md:gap-6 lg:columns-2">
        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <RadioTowerIcon className="size-4" />
              {t("Traffic capture")}
            </CardTitle>
            <CardDescription>
              {t(
                "When enabled, every agent's HTTP traffic is stored in full through the recording proxy, and agents are injected with the traffic_search / traffic_get tools and proxy configuration (the prompt includes proxy notes).",
              )}
              <br />
              {rich(
                t(
                  "When off (default) no traffic is recorded: the agent does <b>not</b> receive proxy configuration or traffic tools, and the prompt contains <b>no</b> proxy-related content. Agents are rebuilt immediately after switching.",
                ),
              )}
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-2.5">
            <div className="flex items-center justify-between gap-4">
              <Label htmlFor="traffic-capture" className="text-sm font-normal text-muted-foreground">
                {trafficCapture
                  ? t("On · recording traffic and injecting proxy")
                  : t("Off · no recording, no proxy injection")}
              </Label>
              <Switch
                id="traffic-capture"
                checked={trafficCapture}
                disabled={!loaded || saving}
                onCheckedChange={toggleTraffic}
              />
            </div>
            {loaded && !trafficCapture && (
              <p className="rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-600 dark:text-amber-400">
                {t(
                  "Traffic capture is off: findings stay recorded, but captured HTTP traffic is required for provable findings.",
                )}
              </p>
            )}
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <EraserIcon className="size-4" />
              {t("Traffic retention")}
            </CardTitle>
            <CardDescription>
              {t(
                "Delete recorded HTTP traffic older than the retention window to bound disk growth. Findings keep their bound evidence copies. 0 keeps traffic forever.",
              )}
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            <div className="flex items-end gap-2">
              <div className="flex flex-1 flex-col gap-1.5">
                <Label htmlFor="traffic-retention" className="text-sm font-normal text-muted-foreground">
                  {t("Retention (days)")}
                </Label>
                <Input
                  id="traffic-retention"
                  type="number"
                  min={0}
                  value={trafficRetention}
                  disabled={!loaded || savingRetention || pruning}
                  onChange={(e) => dispatch({ type: "retentionChanged", value: e.target.value })}
                />
              </div>
              <Button variant="outline" disabled={!loaded || savingRetention || pruning} onClick={saveRetention}>
                {savingRetention ? t("Saving…") : t("Save")}
              </Button>
            </div>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-xs text-muted-foreground">{t("Prune now uses the saved retention window.")}</span>
              <Button variant="outline" disabled={!loaded || savingRetention || pruning} onClick={() => prune.mutate()}>
                {pruning ? t("Pruning…") : t("Prune now")}
              </Button>
            </div>
          </CardContent>
        </Card>

        <NoiseProfileCard />
        <DNSLogCard />
        <SSRFVerificationCard />

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <RadioTowerIcon className="size-4" />
              {t("Automatic agent traffic binding")}
            </CardTitle>
            <CardDescription id="agent-traffic-binding-description">
              {rich(
                t(
                  "Off by default. When enabled, the report agent triggered on vulnerability creation reviews existing HTTP requests/responses and links the matching traffic before writing the report. <b>Reading packets and the extra tool calls increase token consumption.</b>",
                ),
              )}
              <br />
              {t(
                "Reporting still works for TCP, uncaptured traffic, or when no traffic matches. This switch does not affect traffic capture, manual binding, or viewing saved evidence. It takes effect for the next round of agents; once disabled, new automatic bindings are rejected immediately.",
              )}
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-4">
            <Label htmlFor="agent-traffic-binding" className="text-sm font-normal text-muted-foreground">
              {agentTrafficBinding ? t("On · increases token consumption") : t("Off · manual binding still available")}
            </Label>
            <Switch
              id="agent-traffic-binding"
              aria-describedby="agent-traffic-binding-description"
              checked={agentTrafficBinding}
              disabled={!loaded || saving}
              onCheckedChange={toggleAgentTrafficBinding}
            />
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <RadioTowerIcon className="size-4" />
              {t("Global proxy")}
            </CardTitle>
            <CardDescription>
              {rich(
                t(
                  "All agents' <b>target traffic</b> egresses through this proxy (hide the source IP / use a jump host). Supports <b>http / https / socks5</b>, optionally with <code>user:pass</code> authentication. Empty = direct connection.",
                ),
              )}
              <br />
              {rich(
                t(
                  "With <b>traffic capture</b> on, it acts as the recording proxy's <b>upstream</b> (traffic is still stored in full, then egresses through this proxy); with capture off, it is injected directly into the agent's bash / WebFetch egress. Independent of the web search proxy and the LLM proxy.",
                ),
              )}
              <br />
              {rich(
                t(
                  "<b>Note</b>: with <b>capture off</b>, socks5 relies on each CLI tool honoring <code>ALL_PROXY</code> (curl works; some tools may ignore it). If you mainly use socks5, enable traffic capture — on that path the MITM does the dialing itself, invisible to tools and reliably effective.",
                ),
              )}
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-2">
            <Label htmlFor="global-proxy" className="text-sm font-normal text-muted-foreground">
              {t("Proxy address")}
            </Label>
            <div className="flex items-center gap-2">
              <Input
                id="global-proxy"
                autoComplete="off"
                placeholder={t("socks5://user:pass@host:1080 or http://host:port (empty = direct)")}
                value={globalProxyInput}
                disabled={!loaded || savingGlobalProxy}
                onChange={(e) => dispatch({ type: "globalProxyChanged", value: e.target.value })}
              />
              <Button
                type="button"
                variant="outline"
                onClick={() => globalProxyTest.mutate()}
                disabled={!loaded || testingGlobalProxy || !globalProxyInput.trim()}
              >
                {testingGlobalProxy ? t("Testing…") : t("Test connection")}
              </Button>
              <Button type="button" onClick={() => globalProxySave.mutate()} disabled={!loaded || savingGlobalProxy}>
                {t("Save")}
              </Button>
            </div>
            <p className="text-muted-foreground text-xs">
              {globalProxyInput.trim()
                ? t("Configured · all target traffic egresses through this proxy")
                : t("Not configured · target traffic egresses directly")}
            </p>
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <ShieldAlertIcon className="size-4" />
              {t("Operation constraint injection")}
            </CardTitle>
            <CardDescription>
              {rich(
                t(
                  'When enabled, each task\'s <b>operation constraints</b> (the allow/deny entries maintained under "Operation constraints" in the task overview) are spliced into the corresponding agent\'s system prompt to bound the exploration scope (e.g. "only test the current port", "no brute forcing").',
                ),
              )}
              <br />
              {rich(
                t(
                  "You can control injection into the <b>planner</b> and the <b>worker</b> separately; both are on by default. Switching takes effect immediately (read on the next turn) without rebuilding agents. When off, the agent no longer sees the constraints.",
                ),
              )}
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-4">
            <div className="flex items-center justify-between gap-4">
              <Label htmlFor="inject-planner" className="text-sm font-normal text-muted-foreground">
                {injectPlanner ? t("Inject into planner · On") : t("Inject into planner · Off")}
              </Label>
              <Switch
                id="inject-planner"
                checked={injectPlanner}
                disabled={!loaded}
                onCheckedChange={toggleInjectPlanner}
              />
            </div>
            <div className="flex items-center justify-between gap-4">
              <Label htmlFor="inject-worker" className="text-sm font-normal text-muted-foreground">
                {injectWorker ? t("Inject into worker · On") : t("Inject into worker · Off")}
              </Label>
              <Switch
                id="inject-worker"
                checked={injectWorker}
                disabled={!loaded}
                onCheckedChange={toggleInjectWorker}
              />
            </div>
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <FlaskConicalIcon className="size-4" />
              {t("Experimental features")}
            </CardTitle>
            <CardDescription>
              {t(
                "Mechanisms still being validated, off by default. They may change agent behavior or affect stability; enable only after understanding the impact.",
              )}
              <br />
              {rich(
                t(
                  "<b>noa context compaction</b>: the model actively compacts long conversation history (norma v0.4.0). When enabled, the four agent types integrated into the platform (<b>planner / worker / main agent / chat</b>) switch to noa-managed context in place of the built-in compaction, and the pre-compaction originals are archived under the task working directory for later review. Switching takes effect immediately (for runs started afterwards) without rebuilding agents; when disabled, the built-in compaction is restored immediately.",
                ),
              )}
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-4">
            <Label htmlFor="noa-compaction" className="text-sm font-normal text-muted-foreground">
              {noaCompaction ? t("noa context compaction · On") : t("noa context compaction · Off")}
            </Label>
            <Switch
              id="noa-compaction"
              checked={noaCompaction}
              disabled={!loaded}
              onCheckedChange={toggleNoaCompaction}
            />
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <CpuIcon className="size-4" />
              {t("REA reverse-engineering MCP")}
            </CardTitle>
            <CardDescription>
              {rich(
                t(
                  "<b>REA</b> (reverse engineering: ADB, JADX, APKTool, JVM analysis) runs as a separate MCP process and is <b>off by default</b>. When off it is <b>not loaded</b> — no memory, no CPU, no heat. Turn it on only when you need it, then start the REA MCP (`rea-task mcp`) separately.",
                ),
              )}
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-4">
            <Label htmlFor="rea-enabled" className="text-sm font-normal text-muted-foreground">
              {reaEnabled ? t("REA · On") : t("REA · Off")}
            </Label>
            <Switch
              id="rea-enabled"
              checked={reaEnabled}
              disabled={!loaded}
              onCheckedChange={toggleRea}
            />
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <ShieldAlertIcon className="size-4" />
              {t("Hacker persona max-settings")}
            </CardTitle>
            <CardDescription>
              {rich(
                t(
                  "<b>Hacker mode</b> puts every provider/AI connection into elite offensive-security tradecraft at maximum intensity — enumerate, probe, bypass, exploit, reverse, exfiltrate — using REA reverse-engineering skills (ADB, JADX, APKTool, Ghidra, IDA, Rizin, mitmproxy, pwntools, binwalk, GDB, YARA, Wakaru, and more). <b>Off by default.</b> When on, every LLM interaction reads like an operator at a terminal with root access. Use only within authorized scope.",
                ),
              )}
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-4">
            <Label htmlFor="hacker-mode" className="text-sm font-normal text-muted-foreground">
              {hackerMode ? t("Hacker mode · On") : t("Hacker mode · Off")}
            </Label>
            <Switch
              id="hacker-mode"
              checked={hackerMode}
              disabled={!loaded}
              onCheckedChange={toggleHacker}
            />
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <ShieldAlertIcon className="size-4" />
              {t("Evasion core")}
            </CardTitle>
            <CardDescription>
              {rich(
                t(
                  "<b>Evasion</b> blinds AMSI/ETW telemetry and uses indirect syscalls to bypass EDR user-mode hooks. When on, AmsiScanBuffer and EtwEventWrite are patched, and system calls execute via isolated shellcode stubs — invisible to user-mode EDR. <b>Off by default.</b>",
                ),
              )}
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-4">
            <Label htmlFor="evasion-enabled" className="text-sm font-normal text-muted-foreground">
              {evasionEnabled ? t("Evasion · On") : t("Evasion · Off")}
            </Label>
            <Switch
              id="evasion-enabled"
              checked={evasionEnabled}
              disabled={!loaded}
              onCheckedChange={toggleEvasion}
            />
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <ShieldAlertIcon className="size-4" />
              {t("C2 client (Sliver/Mythic)" )}
            </CardTitle>
            <CardDescription>
              {rich(
                t(
                  "<b>C2</b> connects to Sliver/Mythic/Brutal C4 teamserver with malleable profiles, domain redirectors, and anti-scanning protection. Beacon traffic mimics legitimate protocols to avoid network fingerprinting. <b>Off by default.</b>",
                ),
              )}
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-4">
            <Label htmlFor="c2-enabled" className="text-sm font-normal text-muted-foreground">
              {c2Enabled ? t("C2 · On") : t("C2 · Off")}
            </Label>
            <Switch
              id="c2-enabled"
              checked={c2Enabled}
              disabled={!loaded}
              onCheckedChange={toggleC2}
            />
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <ShieldAlertIcon className="size-4" />
              {t("Credential access")}
            </CardTitle>
            <CardDescription>
              {rich(
                t(
                  "<b>Credentials</b> extracts password hashes, Kerberos tickets, and plaintext from memory (Mimikatz/Rubeus/Impacket style) with built-in AMSI/ETW bypass. <b>Off by default.</b>",
                ),
              )}
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-4">
            <Label htmlFor="creds-enabled" className="text-sm font-normal text-muted-foreground">
              {credsEnabled ? t("Credentials · On") : t("Credentials · Off")}
            </Label>
            <Switch
              id="creds-enabled"
              checked={credsEnabled}
              disabled={!loaded}
              onCheckedChange={toggleCreds}
            />
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <ShieldAlertIcon className="size-4" />
              {t("Lateral movement (BloodHound)" )}
            </CardTitle>
            <CardDescription>
              {rich(
                t(
                  "<b>Lateral movement</b> maps Active Directory trust relationships via BloodHound and moves through WMI/DCOM/SMB using LOLBin techniques. <b>Off by default.</b>",
                ),
              )}
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-4">
            <Label htmlFor="lateral-enabled" className="text-sm font-normal text-muted-foreground">
              {lateralEnabled ? t("Lateral · On") : t("Lateral · Off")}
            </Label>
            <Switch
              id="lateral-enabled"
              checked={lateralEnabled}
              disabled={!loaded}
              onCheckedChange={toggleLateral}
            />
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <ShieldAlertIcon className="size-4" />
              {t("Exfiltration")}
            </CardTitle>
            <CardDescription>
              {rich(
                t(
                  "<b>Exfiltration</b> covertly extracts data via DNS tunneling, HTTPS tunneling, and PNG steganography with AES-256-GCM encryption. <b>Off by default.</b>",
                ),
              )}
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-4">
            <Label htmlFor="exfil-enabled" className="text-sm font-normal text-muted-foreground">
              {exfilEnabled ? t("Exfil · On") : t("Exfil · Off")}
            </Label>
            <Switch
              id="exfil-enabled"
              checked={exfilEnabled}
              disabled={!loaded}
              onCheckedChange={toggleExfil}
            />
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <ShieldAlertIcon className="size-4" />
              {t("OpSec (RedGuard)" )}
            </CardTitle>
            <CardDescription>
              {rich(
                t(
                  "<b>OpSec</b> filters C2 traffic with RedGuard, rotates proxy chains, generates burn-on-compromise domains, and hides operator infrastructure from EDR/scanners. <b>Off by default.</b>",
                ),
              )}
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-4">
            <Label htmlFor="opsec-enabled" className="text-sm font-normal text-muted-foreground">
              {opsecEnabled ? t("OpSec · On") : t("OpSec · Off")}
            </Label>
            <Switch
              id="opsec-enabled"
              checked={opsecEnabled}
              disabled={!loaded}
              onCheckedChange={toggleOpsec}
            />
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <ShieldAlertIcon className="size-4" />
              {t("Vulnerability research")}
            </CardTitle>
            <CardDescription>
              {rich(
                t(
                  "<b>Vuln research</b> fuzzes targets for crashes, performs crash triage, and develops exploits (buffer overflow, format string, ROP, shellcode). Black hat methodology for finding and weaponizing 0-day vulnerabilities. <b>Off by default.</b>",
                ),
              )}
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-4">
            <Label htmlFor="vulnresearch-enabled" className="text-sm font-normal text-muted-foreground">
              {vulnResearchEnabled ? t("Vuln research · On") : t("Vuln research · Off")}
            </Label>
            <Switch
              id="vulnresearch-enabled"
              checked={vulnResearchEnabled}
              disabled={!loaded}
              onCheckedChange={toggleVulnResearch}
            />
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <ShieldAlertIcon className="size-4" />
              {t("Hermes self-improving skills")}
            </CardTitle>
            <CardDescription>
              {rich(
                t(
                  "<b>Hermes skills</b> lets agents autonomously create skills from experience and improve them during use — a closed learning loop where every completed task feeds back into reusable, versioned procedures. <b>Off by default.</b>",
                ),
              )}
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-4">
            <Label htmlFor="hermes-skills" className="text-sm font-normal text-muted-foreground">
              {hermesSkills ? t("Hermes skills · On") : t("Hermes skills · Off")}
            </Label>
            <Switch
              id="hermes-skills"
              checked={hermesSkills}
              disabled={!loaded}
              onCheckedChange={toggleHermesSkills}
            />
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <ShieldAlertIcon className="size-4" />
              {t("Hermes session memory")}
            </CardTitle>
            <CardDescription>
              {rich(
                t(
                  "<b>Hermes memory</b> stores sessions in SQLite with FTS5 full-text search and LLM-generated summaries for cross-session recall. The agent can search past sessions by topic and recover relevant findings, techniques, and lessons learned. <b>Off by default.</b>",
                ),
              )}
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-4">
            <Label htmlFor="hermes-memory" className="text-sm font-normal text-muted-foreground">
              {hermesMemory ? t("Hermes memory · On") : t("Hermes memory · Off")}
            </Label>
            <Switch
              id="hermes-memory"
              checked={hermesMemory}
              disabled={!loaded}
              onCheckedChange={toggleHermesMemory}
            />
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <ShieldAlertIcon className="size-4" />
              {t("Hermes user model (Honcho)" )}
            </CardTitle>
            <CardDescription>
              {rich(
                t(
                  "<b>Hermes model</b> builds a dialectic user model across sessions — tracking risk tolerance, preferred techniques, tools, work style, OPSEC level, and communication preferences. Each session refines the model through thesis/antithesis/synthesis exchanges. <b>Off by default.</b>",
                ),
              )}
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-4">
            <Label htmlFor="hermes-model" className="text-sm font-normal text-muted-foreground">
              {hermesModel ? t("Hermes model · On") : t("Hermes model · Off")}
            </Label>
            <Switch
              id="hermes-model"
              checked={hermesModel}
              disabled={!loaded}
              onCheckedChange={toggleHermesModel}
            />
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <ShieldAlertIcon className="size-4" />
              {t("Hermes cron scheduler")}
            </CardTitle>
            <CardDescription>
              {rich(
                t(
                  "<b>Hermes scheduler</b> runs unattended automations on cron schedules — daily recon reports, nightly backups, weekly OpSec audits, hourly C2 beacon checks — with delivery to Telegram, Discord, Slack, email, or CLI. <b>Off by default.</b>",
                ),
              )}
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-4">
            <Label htmlFor="hermes-scheduler" className="text-sm font-normal text-muted-foreground">
              {hermesScheduler ? t("Hermes scheduler · On") : t("Hermes scheduler · Off")}
            </Label>
            <Switch
              id="hermes-scheduler"
              checked={hermesScheduler}
              disabled={!loaded}
              onCheckedChange={toggleHermesScheduler}
            />
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <ShieldAlertIcon className="size-4" />
              {t("Hermes subagent delegation")}
            </CardTitle>
            <CardDescription>
              {rich(
                t(
                  "<b>Hermes subagents</b> spawns isolated agents with their own provider, model, and limits for parallel workstreams. Collapse multi-step pipelines into zero-context-cost turns by delegating tasks to subagents that run independently. <b>Off by default.</b>",
                ),
              )}
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-4">
            <Label htmlFor="hermes-subagent" className="text-sm font-normal text-muted-foreground">
              {hermesSubagent ? t("Hermes subagents · On") : t("Hermes subagents · Off")}
            </Label>
            <Switch
              id="hermes-subagent"
              checked={hermesSubagent}
              disabled={!loaded}
              onCheckedChange={toggleHermesSubagent}
            />
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <ShieldAlertIcon className="size-4" />
              {t("Hermes messaging gateway")}
            </CardTitle>
            <CardDescription>
              {rich(
                t(
                  "<b>Hermes gateway</b> connects ARTEX to Telegram, Discord, Slack, WhatsApp, Signal, or Email from a single gateway process. Voice memo transcription and cross-platform conversation continuity included. <b>Off by default.</b>",
                ),
              )}
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-4">
            <Label htmlFor="hermes-gateway" className="text-sm font-normal text-muted-foreground">
              {hermesGateway ? t("Hermes gateway · On") : t("Hermes gateway · Off")}
            </Label>
            <Switch
              id="hermes-gateway"
              checked={hermesGateway}
              disabled={!loaded}
              onCheckedChange={toggleHermesGateway}
            />
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <ShieldAlertIcon className="size-4" />
              {t("Hermes context files")}
            </CardTitle>
            <CardDescription>
              {rich(
                t(
                  "<b>Hermes context</b> loads project context files (SOUL.md persona, AGENTS.md instructions, scope, constraints, preferences) and injects them into every agent system prompt — shaping all conversations with persistent project context. <b>Off by default.</b>",
                ),
              )}
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-4">
            <Label htmlFor="hermes-context" className="text-sm font-normal text-muted-foreground">
              {hermesContext ? t("Hermes context · On") : t("Hermes context · Off")}
            </Label>
            <Switch
              id="hermes-context"
              checked={hermesContext}
              disabled={!loaded}
              onCheckedChange={toggleHermesContext}
            />
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <ShieldAlertIcon className="size-4" />
              {t("Hermes slash commands")}
            </CardTitle>
            <CardDescription>
              {rich(
                t(
                  "<b>Hermes CLI</b> adds slash commands: /new, /reset, /model, /personality, /retry, /undo, /compress, /usage, /insights, /skills, /stop, /platforms, /sethome. <b>Off by default.</b>",
                ),
              )}
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-4">
            <Label htmlFor="hermes-cli" className="text-sm font-normal text-muted-foreground">
              {hermesCLI ? t("Hermes CLI · On") : t("Hermes CLI · Off")}
            </Label>
            <Switch
              id="hermes-cli"
              checked={hermesCLI}
              disabled={!loaded}
              onCheckedChange={toggleHermesCLI}
            />
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <ShieldAlertIcon className="size-4" />
              {t("LearnHarness knowledge graph")}
            </CardTitle>
            <CardDescription>
              {rich(
                t(
                  "Offensive security knowledge as propositions and reasoning chains — claims and premises linked to source sessions. Read the graph instead of starting from scratch.",
                ),
              )}
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-4">
            <Label htmlFor="lh-graph" className="text-sm font-normal text-muted-foreground">
              {lhGraph ? t("LH graph · On") : t("LH graph · Off")}
            </Label>
            <Switch
              id="lh-graph"
              checked={lhGraph}
              disabled={!loaded}
              onCheckedChange={toggleLHGraph}
            />
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <ShieldAlertIcon className="size-4" />
              {t("LearnHarness lesson cycle")}
            </CardTitle>
            <CardDescription>
              {rich(
                t(
                  "Measure → Plan → Teach → Practice adaptive training for operator skill development.",
                ),
              )}
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-4">
            <Label htmlFor="lh-lesson" className="text-sm font-normal text-muted-foreground">
              {lhLesson ? t("LH lesson · On") : t("LH lesson · Off")}
            </Label>
            <Switch
              id="lh-lesson"
              checked={lhLesson}
              disabled={!loaded}
              onCheckedChange={toggleLHLesson}
            />
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <ShieldAlertIcon className="size-4" />
              {t("LearnHarness think-out-loud")}
            </CardTitle>
            <CardDescription>
              {rich(
                t(
                  "Capture operator reasoning, uncertainties, and reactions during operations.",
                ),
              )}
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-4">
            <Label htmlFor="lh-thinking" className="text-sm font-normal text-muted-foreground">
              {lhThinking ? t("LH thinking · On") : t("LH thinking · Off")}
            </Label>
            <Switch
              id="lh-thinking"
              checked={lhThinking}
              disabled={!loaded}
              onCheckedChange={toggleLHThinking}
            />
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <ShieldAlertIcon className="size-4" />
              {t("LearnHarness file attachments")}
            </CardTitle>
            <CardDescription>
              {rich(
                t(
                  "Attach PDFs, binaries, captures — file stays in place, agent reads by path.",
                ),
              )}
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-4">
            <Label htmlFor="lh-file" className="text-sm font-normal text-muted-foreground">
              {lhFile ? t("LH files · On") : t("LH files · Off")}
            </Label>
            <Switch
              id="lh-file"
              checked={lhFile}
              disabled={!loaded}
              onCheckedChange={toggleLHFile}
            />
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <ShieldAlertIcon className="size-4" />
              {t("LearnHarness background research")}
            </CardTitle>
            <CardDescription>
              {rich(
                t(
                  "Research CVEs, exploits, and techniques in the background.",
                ),
              )}
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-4">
            <Label htmlFor="lh-research" className="text-sm font-normal text-muted-foreground">
              {lhResearch ? t("LH research · On") : t("LH research · Off")}
            </Label>
            <Switch
              id="lh-research"
              checked={lhResearch}
              disabled={!loaded}
              onCheckedChange={toggleLHResearch}
            />
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <ShieldAlertIcon className="size-4" />
              {t("LearnHarness visual explanations")}
            </CardTitle>
            <CardDescription>
              {rich(
                t(
                  "Markup images with arrows/labels, crop figures from PDFs, build interactive demos.",
                ),
              )}
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-4">
            <Label htmlFor="lh-visual" className="text-sm font-normal text-muted-foreground">
              {lhVisual ? t("LH visual · On") : t("LH visual · Off")}
            </Label>
            <Switch
              id="lh-visual"
              checked={lhVisual}
              disabled={!loaded}
              onCheckedChange={toggleLHVisual}
            />
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <ShieldAlertIcon className="size-4" />
              {t("LearnHarness plugin architecture")}
            </CardTitle>
            <CardDescription>
              {rich(
                t(
                  "Extendable red team capabilities via discoverable community plugins.",
                ),
              )}
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-4">
            <Label htmlFor="lh-plugin" className="text-sm font-normal text-muted-foreground">
              {lhPlugin ? t("LH plugin · On") : t("LH plugin · Off")}
            </Label>
            <Switch
              id="lh-plugin"
              checked={lhPlugin}
              disabled={!loaded}
              onCheckedChange={toggleLHPlugin}
            />
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <ShieldAlertIcon className="size-4" />
              {t("LearnHarness cost meter")}
            </CardTitle>
            <CardDescription>
              {rich(
                t(
                  "Live API cost estimation for LLM, search, and external services.",
                ),
              )}
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-4">
            <Label htmlFor="lh-cost" className="text-sm font-normal text-muted-foreground">
              {lhCost ? t("LH cost · On") : t("LH cost · Off")}
            </Label>
            <Switch
              id="lh-cost"
              checked={lhCost}
              disabled={!loaded}
              onCheckedChange={toggleLHCost}
            />
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <ShieldAlertIcon className="size-4" />
              {t("DarkSword iOS reverse engineering")}
            </CardTitle>
            <CardDescription>
              {rich(
                t(
                  "FairPlay decryption, class dumping, entitlement extraction, keychain access, and ARM64 disassembly for iOS applications.",
                ),
              )}
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-4">
            <Label htmlFor="darksword-enabled" className="text-sm font-normal text-muted-foreground">
              {darksword ? t("DarkSword · On") : t("DarkSword · Off")}
            </Label>
            <Switch
              id="darksword-enabled"
              checked={darksword}
              disabled={!loaded}
              onCheckedChange={toggleDarksword}
            />
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <ShieldAlertIcon className="size-4" />
              {t("Deep web research")}
            </CardTitle>
            <CardDescription>
              {rich(
                t(
                  "Multi-step search → read → synthesize → iterate for uncensored deep research. Select backend and API key in web search settings.",
                ),
              )}
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-4">
            <Label htmlFor="deep-research-enabled" className="text-sm font-normal text-muted-foreground">
              {deepResearchEnabled ? t("Deep research · On") : t("Deep research · Off")}
            </Label>
            <Switch
              id="deep-research-enabled"
              checked={deepResearchEnabled}
              disabled={!loaded}
              onCheckedChange={toggleDeepResearch}
            />
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <SearchIcon className="size-4" />
              {t("Web search")}
            </CardTitle>
            <CardDescription>
              {rich(
                t(
                  "This is the web search <b>master switch + source config</b>. Only when it is enabled can <b>each agent's config</b> separately choose whether to enable <b>web_search</b> (returns only titles/links/snippets without fetching bodies; fetching is handled by WebFetch). Web search does <b>not</b> go through the recording proxy and is independent of traffic capture.",
                ),
              )}
              <br />
              {rich(
                t(
                  "Sources: <b>DuckDuckGo (ddgs)</b> (no key needed), <b>Brave (free tier)</b> (requires a Brave API Key), <b>Tavily</b> (requires a Tavily API Key) or <b>DeepSeek</b> (reuses the current LLM config). When the master switch is off, the per-agent web search switches are unavailable.",
                ),
              )}
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-4">
            <div className="flex items-center justify-between gap-4">
              <Label htmlFor="web-search" className="text-sm font-normal text-muted-foreground">
                {webSearch
                  ? t("Master switch on · can be enabled per agent config")
                  : t("Off · agents cannot enable web search")}
              </Label>
              <Switch
                id="web-search"
                checked={webSearch}
                disabled={!loaded || saving}
                onCheckedChange={(v) => {
                  dispatch({ type: "webSearchChanged", patch: { enabled: v } }); // optimistic
                  webSearchSave.mutate({ web_search_enabled: v });
                }}
              />
            </div>

            {webSearch && (
              <div className="flex items-center justify-between gap-4">
                <Label className="text-sm font-normal text-muted-foreground">{t("Search source")}</Label>
                <Select
                  value={backend}
                  disabled={!loaded || saving}
                  onValueChange={(v) => {
                    dispatch({ type: "webSearchChanged", patch: { backend: v } }); // optimistic
                    webSearchSave.mutate({ web_search_backend: v });
                  }}
                >
                  <SelectTrigger className="w-48 shrink-0">
                    <SelectValue placeholder={t("Choose a source")} />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="ddgs">{t("DuckDuckGo (ddgs · free, no key)")}</SelectItem>
                    <SelectItem value="brave-free">{t("Brave (free tier · requires key)")}</SelectItem>
                    <SelectItem value="tavily">{t("Tavily (requires key)")}</SelectItem>
                    <SelectItem value="keenable">{t("Keenable (keyless, optional key)")}</SelectItem>
                    <SelectItem value="deepseek">{t("DeepSeek (official)")}</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            )}

            {webSearch && backend === "deepseek" && (
              <div className="border-border/60 bg-muted/30 flex flex-col gap-2 rounded-md border p-3">
                <p className="text-sm font-medium">{t("DeepSeek official web search")}</p>
                <p className="text-muted-foreground text-xs leading-relaxed">
                  {rich(
                    t(
                      "This source directly reuses the <b>currently active LLM config</b>. It therefore supports <b>official DeepSeek models only</b>, and that config <b>must use the anthropic protocol</b> — DeepSeek's OpenAI-protocol endpoint does not support server-side search. This source may stop working after switching LLM configs.",
                    ),
                  )}
                </p>
                <p className="text-muted-foreground text-xs leading-relaxed">
                  {rich(
                    t(
                      "Unlike other sources, the search runs <b>server-side on DeepSeek</b>: each search consumes an extra model call (incurring token costs), search requests <b>do not go through the egress proxy above</b> and are <b>not recorded as traffic</b>; results contain <b>titles and links only</b> (no snippets); use WebFetch when you need the page body.",
                    ),
                  )}
                </p>
                <p className="text-muted-foreground text-xs leading-relaxed">
                  {t(
                    'Verify these conditions yourself; the system does not block on them. Use the "Test search" button below to run a real search and check.',
                  )}
                </p>
              </div>
            )}

            {webSearch && backend === "brave-free" && (
              <div className="flex flex-col gap-2">
                <Label htmlFor="brave-key" className="text-sm font-normal text-muted-foreground">
                  Brave Search API Key
                  {braveKeySet && <span className="ml-2 text-xs text-emerald-500">{t("Configured")}</span>}
                </Label>
                <div className="flex items-center gap-2">
                  <Input
                    id="brave-key"
                    type="password"
                    autoComplete="off"
                    placeholder={braveKeySet ? t("Configured (leave empty to keep)") : t("Enter Brave API Key")}
                    value={braveKeyInput}
                    disabled={!loaded || savingKey}
                    onChange={(e) => dispatch({ type: "apiKeyInputChanged", provider: "brave", input: e.target.value })}
                  />
                  <Button
                    type="button"
                    onClick={() => braveKeySave.mutate()}
                    disabled={!loaded || savingKey || braveKeyInput.trim() === ""}
                  >
                    {t("Save")}
                  </Button>
                </div>
                {braveNeedsKey && (
                  <p className="text-xs text-amber-500">
                    {t(
                      "Brave is selected but no key is configured — the search tool stays disabled until you save one.",
                    )}
                  </p>
                )}
                <p className="text-muted-foreground text-xs">
                  {t("The free tier allows about 2,000 queries/month. Get a key at https://brave.com/search/api/.")}
                </p>
              </div>
            )}

            {webSearch && backend === "tavily" && (
              <div className="flex flex-col gap-2">
                <Label htmlFor="tavily-key" className="text-sm font-normal text-muted-foreground">
                  Tavily Search API Key
                  {tavilyKeySet && <span className="ml-2 text-xs text-emerald-500">{t("Configured")}</span>}
                </Label>
                <div className="flex items-center gap-2">
                  <Input
                    id="tavily-key"
                    type="password"
                    autoComplete="off"
                    placeholder={
                      tavilyKeySet ? t("Configured (leave empty to keep)") : t("Enter Tavily API Key (tvly-…)")
                    }
                    value={tavilyKeyInput}
                    disabled={!loaded || savingTavilyKey}
                    onChange={(e) =>
                      dispatch({ type: "apiKeyInputChanged", provider: "tavily", input: e.target.value })
                    }
                  />
                  <Button
                    type="button"
                    onClick={() => tavilyKeySave.mutate()}
                    disabled={!loaded || savingTavilyKey || tavilyKeyInput.trim() === ""}
                  >
                    {t("Save")}
                  </Button>
                </div>
                {webSearch && backend === "tavily" && !tavilyKeySet && (
                  <p className="text-xs text-amber-500">
                    {t(
                      "Tavily is selected but no key is configured — the search tool stays disabled until you save one.",
                    )}
                  </p>
                )}
                <p className="text-muted-foreground text-xs">
                  {t("Register and get an API key at https://tavily.com.")}
                </p>
              </div>
            )}

            {webSearch && backend === "keenable" && (
              <div className="flex flex-col gap-2">
                <Label htmlFor="keenable-key" className="text-sm font-normal text-muted-foreground">
                  {t("Keenable Search API Key (optional)")}
                  {keenableKeySet && <span className="ml-2 text-xs text-emerald-500">{t("Configured")}</span>}
                </Label>
                <div className="flex items-center gap-2">
                  <Input
                    id="keenable-key"
                    type="password"
                    autoComplete="off"
                    placeholder={
                      keenableKeySet
                        ? t("Configured (leave empty to keep)")
                        : t("Optional: leave empty for the keyless endpoint")
                    }
                    value={keenableKeyInput}
                    disabled={!loaded || savingKeenableKey}
                    onChange={(e) =>
                      dispatch({ type: "apiKeyInputChanged", provider: "keenable", input: e.target.value })
                    }
                  />
                  <Button
                    type="button"
                    onClick={() => keenableKeySave.mutate()}
                    disabled={!loaded || savingKeenableKey || keenableKeyInput.trim() === ""}
                  >
                    {t("Save")}
                  </Button>
                </div>
                <p className="text-muted-foreground text-xs leading-relaxed">
                  {rich(
                    t(
                      "Queries leave this instance and go to api.keenable.ai. The request carries <b>X-Keenable-Title: ARTEX</b> so the provider can identify the caller. With no key, the public endpoint is rate-limited per IP; a key raises the limit, but the backend works without one.",
                    ),
                  )}
                </p>
              </div>
            )}

            {webSearch && (
              <div className="flex flex-col gap-2">
                <Label htmlFor="ws-proxy" className="text-sm font-normal text-muted-foreground">
                  {t("Egress proxy (optional)")}
                </Label>
                <div className="flex items-center gap-2">
                  <Input
                    id="ws-proxy"
                    autoComplete="off"
                    placeholder={t("http://host:port or socks5://host:port (empty = direct)")}
                    value={proxyInput}
                    disabled={!loaded || savingProxy}
                    onChange={(e) => dispatch({ type: "webSearchChanged", patch: { proxy: e.target.value } })}
                  />
                  <Button type="button" onClick={() => proxySave.mutate()} disabled={!loaded || savingProxy}>
                    {t("Save")}
                  </Button>
                </div>
                <p className="text-muted-foreground text-xs">
                  {t(
                    "A dedicated egress proxy used only to reach search endpoints (VPN/SOCKS etc.). Unrelated to the traffic-recording MITM proxy; use it to reach endpoints when the network is blocked.",
                  )}
                </p>
              </div>
            )}

            {webSearch && (
              <div className="flex items-center justify-between gap-4 border-t pt-4">
                <p className="text-muted-foreground text-xs">
                  {t('Run a real "test" search with the current config (source + proxy + key) to verify it works.')}
                </p>
                <Button
                  type="button"
                  variant="outline"
                  onClick={() => searchTest.mutate()}
                  disabled={!loaded || testing}
                  className="shrink-0"
                >
                  {testing ? t("Testing…") : t("Test search")}
                </Button>
              </div>
            )}
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <RadioTowerIcon className="size-4" />
              {t("Custom scripts · Python interpreter")}
            </CardTitle>
            <CardDescription>
              {rich(
                t(
                  "Custom <b>script</b> tools run Python with it. Auto-detected at startup (python3 first); you can enter an absolute path to a venv / specific version here; leave empty to auto-detect at runtime.",
                ),
              )}
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            <div className="flex items-center gap-2">
              <Input
                className="font-mono text-sm"
                placeholder={t("/usr/bin/python3 (empty = auto-detect)")}
                value={pyInterp}
                disabled={!loaded || saving}
                onChange={(e) => dispatch({ type: "runtimeChanged", patch: { pythonInterpreter: e.target.value } })}
              />
              <Button variant="outline" onClick={() => pythonDetect.mutate()} disabled={!loaded || saving}>
                {t("Re-detect")}
              </Button>
              <Button onClick={() => pythonSave.mutate()} disabled={!loaded || saving}>
                {t("Save")}
              </Button>
            </div>
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <CpuIcon className="size-4" />
              {t("Work concurrency · worker agent count")}
            </CardTitle>
            <CardDescription>
              {rich(
                t(
                  "The number of worker agents running concurrently per task (default 3). Higher values mean more parallel probing and higher consumption. Changes <b>apply to tasks started afterwards</b>; running tasks are unaffected.",
                ),
              )}
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            <div className="flex items-center gap-2">
              <Input
                type="number"
                min={1}
                className="w-32 font-mono text-sm"
                placeholder="3"
                value={workers}
                disabled={!loaded || savingWorkers}
                onChange={(e) => dispatch({ type: "runtimeChanged", patch: { workers: e.target.value } })}
              />
              <Button onClick={saveWorkers} disabled={!loaded || savingWorkers}>
                {t("Save")}
              </Button>
            </div>
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <KeyboardIcon className="size-4" />
              {t("Chat input send key binding")}
            </CardTitle>
            <CardDescription>
              {t(
                "Shared by the main-agent chat inputs on the chat page and task details; takes effect immediately on selection, no saving needed.",
              )}
              <br />
              {rich(
                t(
                  "This preference <b>lives only in this browser</b>, does not sync with the account, and must be set again after switching browsers or clearing site data.",
                ),
              )}
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-4">
            <Label htmlFor="chat-send-mode" className="text-sm font-normal text-muted-foreground">
              {t("Send mode")}
            </Label>
            <Select value={sendMode} onValueChange={(v) => setChatSendMode(v as ChatSendMode)}>
              <SelectTrigger id="chat-send-mode" className="w-72">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {CHAT_SEND_MODE_OPTIONS.map((option) => (
                  <SelectItem key={option.value} value={option.value}>
                    {option.label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}

function DNSLogCard() {
  const [saved, setSaved] = React.useState<Awaited<ReturnType<typeof api.dnslogSettings>> | null>(null);
  const [form, setForm] = React.useState({ enabled: false, server: "", domain: "" });
  const [token, setToken] = React.useState<string | undefined>();
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState("");
  const apply = React.useCallback((value: Awaited<ReturnType<typeof api.dnslogSettings>>) => {
    setSaved(value);
    setForm({ enabled: value.enabled, server: value.server, domain: value.domain });
    setToken(undefined);
    setError("");
  }, []);
  const load = React.useCallback(() => {
    setBusy(true);
    api
      .dnslogSettings()
      .then(apply)
      .catch((e: Error) => setError(e.message))
      .finally(() => setBusy(false));
  }, [apply]);
  React.useEffect(load, [load]);
  const dirty =
    !saved ||
    token !== undefined ||
    form.enabled !== saved.enabled ||
    form.server !== saved.server ||
    form.domain !== saved.domain;
  const save = async () => {
    setBusy(true);
    try {
      apply(await api.setDNSLogSettings({ ...form, token }));
      toast.success(t("Saved"));
    } catch (e) {
      toast.error(t("Operation failed: {error}", { error: (e as Error).message }));
    } finally {
      setBusy(false);
    }
  };
  const test = async () => {
    setBusy(true);
    try {
      await api.testDNSLog();
      toast.success(t("Success"));
    } catch (e) {
      toast.error(t("Operation failed: {error}", { error: (e as Error).message }));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Card className="mb-4 break-inside-avoid md:mb-6" data-testid="dnslog-settings">
      <CardHeader>
        <CardTitle>DNSLog (Interactsh)</CardTitle>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        {error && <p role="alert">{error}</p>}
        {!saved && (
          <Button variant="outline" disabled={busy} onClick={load}>
            {busy ? t("Loading…") : t("Reload")}
          </Button>
        )}
        <div className="flex items-center justify-between">
          <Label htmlFor="dnslog-enabled">{t("Enable")}</Label>
          <Switch
            id="dnslog-enabled"
            checked={form.enabled}
            disabled={!saved || busy}
            onCheckedChange={(enabled) => setForm({ ...form, enabled })}
          />
        </div>
        <Label htmlFor="dnslog-server">{t("URL")}</Label>
        <Input
          id="dnslog-server"
          value={form.server}
          placeholder="https://dnslog.example.com"
          disabled={!saved || busy}
          onChange={(e) => setForm({ ...form, server: e.target.value })}
        />
        <Label htmlFor="dnslog-domain">{t("Domain")}</Label>
        <Input
          id="dnslog-domain"
          value={form.domain}
          placeholder="callbacks.example.com"
          disabled={!saved || busy}
          onChange={(e) => setForm({ ...form, domain: e.target.value })}
        />
        <Label htmlFor="dnslog-token">{t("Token")}</Label>
        <div className="flex gap-2">
          <Input
            id="dnslog-token"
            type="password"
            autoComplete="new-password"
            value={token ?? ""}
            placeholder={token === undefined && saved?.token_set ? t("Configured") : ""}
            disabled={!saved || busy}
            onChange={(e) => setToken(e.target.value)}
          />
          <Button variant="outline" disabled={!saved || busy} onClick={() => setToken("")}>
            {t("Clear")}
          </Button>
        </div>
        <div className="flex flex-wrap gap-2">
          <Button disabled={!saved || busy || !dirty} onClick={() => void save()}>
            {t("Save")}
          </Button>
          <Button variant="outline" disabled={!saved?.enabled || busy || dirty} onClick={() => void test()}>
            {t("Test connection")}
          </Button>
        </div>
      </CardContent>
    </Card>
  );
}
