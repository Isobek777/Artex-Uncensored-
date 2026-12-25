import {
  Activity,
  Ban,
  BellRing,
  Bot,
  Brain,
  Bug,
  ClipboardList,
  FolderOpen,
  FolderSync,
  Globe,
  LayoutDashboard,
  MessageSquare,
  Network,
  Plug,
  Radio,
  ScrollText,
  Send,
  Settings2,
  ShieldAlert,
  Sparkles,
  Target,
  Terminal,
  Wrench,
} from "lucide-react";

import { t } from "@/i18n";

export type NavBadge = "new" | "soon";

export interface NavSubItem {
  id: string;
  title: string;
  url: string;
  icon?: LucideIcon;
  badge?: NavBadge;
  disabled?: boolean;
  newTab?: boolean;
}

interface NavItemBase {
  id: string;
  title: string;
  icon?: LucideIcon;
  badge?: NavBadge;
  disabled?: boolean;
  newTab?: boolean;
}

export interface NavMainLinkItem extends NavItemBase {
  url: string;
  subItems?: never;
}

export interface NavMainParentItem extends NavItemBase {
  subItems: NavSubItem[];
}

export type NavMainItem = NavMainLinkItem | NavMainParentItem;

export interface NavGroup {
  id: number;
  label?: string;
  items: NavMainItem[];
}

export const sidebarItems: NavGroup[] = [
  {
    id: 1,
    label: t("Boshqaruv panel"),
    items: [
      { id: "dashboard", title: t("Asosiy sahifa"), url: "/dashboard", icon: LayoutDashboard },
      { id: "chat", title: t("Suhbat"), url: "/chat", icon: MessageSquare },
    ],
  },
  {
    id: 2,
    label: t("Tekshiruvlar"),
    items: [
      { id: "tasks", title: t("Ishlar"), url: "/function/tasks", icon: Target },
      { id: "findings", title: t("Topilgan muammolar"), url: "/function/findings", icon: Bug },
      { id: "assets", title: t("Manzillar"), url: "/function/assets", icon: Network },
      { id: "sync", title: t("Manzil sinxronizatsiyasi"), url: "/function/sync", icon: FolderSync },
      { id: "workspace", title: t("Ish maydoni"), url: "/function/workspace", icon: FolderOpen },
    ],
  },
  {
    id: 3,
    label: t("Natijalar"),
    items: [
      { id: "traffic", title: t("Sayt bazalari"), url: "/function/traffic", icon: Activity },
      { id: "browser", title: t("Brauzerni kuzatish"), url: "/function/browser", icon: Globe },
      { id: "commands", title: t("Amallar bajarildi"), url: "/function/commands", icon: Terminal },
      { id: "llm-records", title: t("AI suhbatlari"), url: "/function/llm-records", icon: Radio },
    ],
  },
  {
    id: 4,
    label: t("Asosiy vositalar"),
    items: [
      { id: "llm", title: t("AI sozlamasi"), url: "/system/llm", icon: Brain },
      { id: "agents", title: t("Yordamchilar"), url: "/system/agents", icon: Bot },
      { id: "skills", title: "Qobiliyatlar", url: "/system/skills", icon: Sparkles },
      { id: "tools", title: "Dasturlar", url: "/system/tools", icon: Wrench },
      { id: "mcp", title: "MCP", url: "/system/mcp", icon: Plug },
    ],
  },
  {
    id: 5,
    label: t("Xavfsizlik chegaralari"),
    items: [
      { id: "intercept", title: "Kuzatuv qoidalari", url: "/system/intercept", icon: ShieldAlert },
      { id: "asset-intercept", title: "Manzil kuzatuvi", url: "/system/intercept/assets", icon: Ban },
      { id: "approvals", title: t("Ruxsatlar ro'yxati"), url: "/system/intercept/approvals", icon: ClipboardList },
    ],
  },
  {
    id: 6,
    label: t("Boshqaruv"),
    items: [
      { id: "notify", title: "Bildirishnomalar", url: "/system/notify", icon: BellRing },
      { id: "chat-bridge", title: "Suhbat bot", url: "/system/chat-bridge", icon: Send },
      { id: "logs", title: "Jurnallar", url: "/system/logs", icon: ScrollText },
      { id: "settings", title: t("Tizim sozlamalari"), url: "/system/settings", icon: Settings2 },
    ],
  },
];
