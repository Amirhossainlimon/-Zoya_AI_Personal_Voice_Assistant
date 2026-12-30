import { Type } from "@google/genai";
import type { FunctionDeclaration } from "@google/genai";
import { z } from "zod";

export type RiskTier = "low" | "medium" | "high";
export type ToolExecutionTarget = "server" | "client" | "windows_bridge";
export type ToolCategory =
  | "web"
  | "browser"
  | "memory"
  | "productivity"
  | "ui"
  | "voice"
  | "windows"
  | "dev";

export interface ToolRegistryEntry {
  id: string;
  category: ToolCategory;
  description: string;
  riskTier: RiskTier;
  executionTarget: ToolExecutionTarget;
  timeoutMs: number;
  requiresConfirmationWhen?: string;
  inputSchema: z.ZodTypeAny;
  geminiDeclaration: FunctionDeclaration;
}

export interface ToolValidationResult {
  ok: boolean;
  riskTier?: RiskTier;
  parsedArgs?: Record<string, unknown>;
  error?: string;
}

export interface ApprovalRequirement {
  required: boolean;
  riskTier: RiskTier;
  reason?: string;
}

export const TOOL_REGISTRY: readonly ToolRegistryEntry[] = [
  {
    id: "searchWeb",
    category: "web",
    description:
      "Extracts keywords and immediately opens search results in a new tab on YouTube, Google, GitHub, Spotify, Maps, Wikipedia, and more.",
    riskTier: "low",
    executionTarget: "client",
    timeoutMs: 4000,
    inputSchema: z.object({
      query: z.string().min(1).max(300),
      platform: z.string().min(1).max(40),
      contentType: z.string().max(30).optional(),
    }),
    geminiDeclaration: {
      name: "searchWeb",
      description:
        "Extracts keywords and immediately opens search results in a new tab on YouTube (supporting playlist, video, channel, live, and general filters), Google, YouTube Music, Facebook, Instagram, Reddit, X, GitHub, Spotify, Amazon, Google Maps, Wikipedia, TikTok, or LinkedIn.",
      parameters: {
        type: Type.OBJECT,
        properties: {
          query: {
            type: Type.STRING,
            description:
              "Clean extracted search keywords without filler words (e.g. 'Flutter full course', 'Python programming', 'latest Flutter tutorials').",
          },
          platform: {
            type: Type.STRING,
            description:
              "Target platform: 'youtube', 'youtube_music', 'google', 'facebook', 'instagram', 'reddit', 'x', 'github', 'spotify', 'amazon', 'maps', 'wikipedia', 'tiktok', or 'linkedin'.",
          },
          contentType: {
            type: Type.STRING,
            description:
              "YouTube result filter: 'all' (default), 'playlist', 'video', 'channel', or 'live'. Set to 'playlist' whenever playlists are requested.",
          },
        },
        required: ["query", "platform"],
      },
    },
  },
  {
    id: "openWebsite",
    category: "browser",
    description: "Opens a website, web app, or URL in a new browser tab.",
    riskTier: "low",
    executionTarget: "client",
    timeoutMs: 4000,
    inputSchema: z.object({
      url: z.string().min(1).max(500),
      label: z.string().max(80).optional(),
    }),
    geminiDeclaration: {
      name: "openWebsite",
      description:
        "Immediately opens any website, web app, or specific page URL in a new browser tab.",
      parameters: {
        type: Type.OBJECT,
        properties: {
          url: {
            type: Type.STRING,
            description:
              "The full URL or known site name (e.g. 'https://www.youtube.com', 'https://open.spotify.com', 'gmail').",
          },
          label: {
            type: Type.STRING,
            description: "Short display name for the site (e.g. 'YouTube', 'Spotify').",
          },
        },
        required: ["url"],
      },
    },
  },
  {
    id: "lookupLiveInfo",
    category: "web",
    description:
      "Fetches live real-time grounded information from Google Search.",
    riskTier: "low",
    executionTarget: "server",
    timeoutMs: 18000,
    inputSchema: z.object({
      query: z.string().min(1).max(300),
      category: z.enum(["weather", "news", "fact"]).optional(),
    }),
    geminiDeclaration: {
      name: "lookupLiveInfo",
      description:
        "Fetches live real-time information from Google Search for weather, breaking news, sports scores, prices, or current facts so Zoya can answer accurately by voice.",
      parameters: {
        type: Type.OBJECT,
        properties: {
          query: {
            type: Type.STRING,
            description:
              "Clear search question for real-time lookup (e.g. 'current weather in Dhaka today', 'latest tech news today').",
          },
          category: {
            type: Type.STRING,
            description: "One of: weather, news, fact",
          },
        },
        required: ["query"],
      },
    },
  },
  {
    id: "rememberUserFact",
    category: "memory",
    description: "Saves user name, style, or personal preference into memory.",
    riskTier: "low",
    executionTarget: "client",
    timeoutMs: 3000,
    inputSchema: z.object({
      category: z.enum(["name", "style", "preference"]),
      value: z.string().min(1).max(200),
    }),
    geminiDeclaration: {
      name: "rememberUserFact",
      description:
        "Saves the user's name, preferred conversation style, or personal preference/fact into Zoya's persistent memory.",
      parameters: {
        type: Type.OBJECT,
        properties: {
          category: {
            type: Type.STRING,
            description: "One of: name, style, preference",
          },
          value: {
            type: Type.STRING,
            description:
              "The fact to remember (e.g. 'Limon', 'casual Banglish and concise', 'Loves Flutter and lofi beats').",
          },
        },
        required: ["category", "value"],
      },
    },
  },
  {
    id: "forgetUserFact",
    category: "memory",
    description: "Removes remembered facts or clears memory on request.",
    riskTier: "medium",
    executionTarget: "client",
    timeoutMs: 3000,
    requiresConfirmationWhen: "keyword is 'everything'",
    inputSchema: z.object({
      keyword: z.string().min(1).max(160),
    }),
    geminiDeclaration: {
      name: "forgetUserFact",
      description:
        "Removes a remembered fact, name, style, or all memory if requested by the user.",
      parameters: {
        type: Type.OBJECT,
        properties: {
          keyword: {
            type: Type.STRING,
            description:
              "Keyword or field to forget (e.g. 'coffee', 'name', 'style', or 'everything').",
          },
        },
        required: ["keyword"],
      },
    },
  },
  {
    id: "setVibeMode",
    category: "ui",
    description: "Switches Zoya personality vibe mode.",
    riskTier: "low",
    executionTarget: "client",
    timeoutMs: 2000,
    inputSchema: z.object({
      vibe: z.enum(["playful", "sassy", "caring"]),
    }),
    geminiDeclaration: {
      name: "setVibeMode",
      description:
        "Switches Zoya's personality vibe mode immediately between playful, sassy, and caring.",
      parameters: {
        type: Type.OBJECT,
        properties: {
          vibe: {
            type: Type.STRING,
            description: "One of: playful, sassy, caring",
          },
        },
        required: ["vibe"],
      },
    },
  },
  {
    id: "setTimerOrReminder",
    category: "productivity",
    description: "Sets a countdown timer, alarm, or focus reminder.",
    riskTier: "low",
    executionTarget: "client",
    timeoutMs: 3000,
    inputSchema: z.object({
      kind: z.enum(["timer", "alarm", "focus"]),
      label: z.string().min(1).max(120),
      durationSeconds: z.number().finite().positive().max(604800).optional(),
      targetTimeIso: z.string().max(64).optional(),
    }),
    geminiDeclaration: {
      name: "setTimerOrReminder",
      description:
        "Sets a live countdown timer, alarm, or focus/Pomodoro reminder in the app.",
      parameters: {
        type: Type.OBJECT,
        properties: {
          kind: {
            type: Type.STRING,
            description: "One of: timer, alarm, focus",
          },
          label: {
            type: Type.STRING,
            description: "Short label (e.g. 'Study focus', 'Pasta timer', 'Morning alarm').",
          },
          durationSeconds: {
            type: Type.NUMBER,
            description:
              "Duration in seconds from now (e.g. 600 for 10 minutes, 1500 for 25 minutes).",
          },
          targetTimeIso: {
            type: Type.STRING,
            description:
              "Optional ISO timestamp if the user specified an exact clock time.",
          },
        },
        required: ["kind", "label"],
      },
    },
  },
  {
    id: "manageTimer",
    category: "productivity",
    description: "Lists, pauses, resumes, cancels, or dismisses timers.",
    riskTier: "low",
    executionTarget: "client",
    timeoutMs: 3000,
    inputSchema: z.object({
      action: z.enum(["list", "cancel", "pause", "resume", "dismiss"]),
      labelOrId: z.string().max(120).optional(),
    }),
    geminiDeclaration: {
      name: "manageTimer",
      description:
        "Lists, pauses, resumes, cancels, or dismisses active timers, alarms, or focus reminders.",
      parameters: {
        type: Type.OBJECT,
        properties: {
          action: {
            type: Type.STRING,
            description: "One of: list, cancel, pause, resume, dismiss",
          },
          labelOrId: {
            type: Type.STRING,
            description: "Optional timer label or 'all'.",
          },
        },
        required: ["action"],
      },
    },
  },
  {
    id: "copyToClipboard",
    category: "browser",
    description: "Copies text to the browser clipboard.",
    riskTier: "low",
    executionTarget: "client",
    timeoutMs: 3000,
    inputSchema: z.object({
      text: z.string().max(10000),
      label: z.string().max(80).optional(),
    }),
    geminiDeclaration: {
      name: "copyToClipboard",
      description: "Copies a piece of text directly to the user's clipboard.",
      parameters: {
        type: Type.OBJECT,
        properties: {
          text: {
            type: Type.STRING,
            description: "The exact text to copy to the clipboard.",
          },
          label: {
            type: Type.STRING,
            description: "Short label describing what was copied.",
          },
        },
        required: ["text"],
      },
    },
  },
  {
    id: "setVisualMood",
    category: "ui",
    description: "Changes ambient interface lighting color.",
    riskTier: "low",
    executionTarget: "client",
    timeoutMs: 2000,
    inputSchema: z.object({
      mood: z.enum(["violet", "crimson", "cyan", "amber"]),
    }),
    geminiDeclaration: {
      name: "setVisualMood",
      description:
        "Changes the ambient visual mood lighting color of the Zoya interface.",
      parameters: {
        type: Type.OBJECT,
        properties: {
          mood: {
            type: Type.STRING,
            description: "One of: violet, crimson, cyan, amber",
          },
        },
        required: ["mood"],
      },
    },
  },
  {
    id: "controlVoice",
    category: "voice",
    description: "Mutes, unmutes, or disconnects the live voice call.",
    riskTier: "low",
    executionTarget: "client",
    timeoutMs: 2000,
    inputSchema: z.object({
      action: z.enum(["mute", "unmute", "disconnect"]),
    }),
    geminiDeclaration: {
      name: "controlVoice",
      description:
        "Controls the live voice call state when the user explicitly says to mute, unmute, or end/disconnect the call.",
      parameters: {
        type: Type.OBJECT,
        properties: {
          action: {
            type: Type.STRING,
            description: "One of: mute, unmute, disconnect",
          },
        },
        required: ["action"],
      },
    },
  },
  {
    id: "windowsOpenApp",
    category: "windows",
    description: "Opens any installed Windows 11 application via the bridge.",
    riskTier: "low",
    executionTarget: "windows_bridge",
    timeoutMs: 10000,
    inputSchema: z.object({
      appName: z.string().min(1).max(160),
    }),
    geminiDeclaration: {
      name: "windowsOpenApp",
      description:
        "Opens ANY installed Windows 11 application or software via POST /open on the local Windows Desktop Bridge — including Desktop programs, Microsoft Store/UWP/MSIX apps, Start Menu shortcuts, Desktop shortcuts, Registry entries, App Paths, and portable apps. Always call this directly with the user's requested app name.",
      parameters: {
        type: Type.OBJECT,
        properties: {
          appName: {
            type: Type.STRING,
            description:
              "Any installed app or software name (e.g. 'WhatsApp', 'CapCut', 'Android Studio', 'VS Code', 'OBS Studio', 'Chrome', 'Notepad').",
          },
        },
        required: ["appName"],
      },
    },
  },
  {
    id: "windowsListApps",
    category: "windows",
    description: "Lists or searches all discovered installed Windows 11 apps.",
    riskTier: "low",
    executionTarget: "windows_bridge",
    timeoutMs: 10000,
    inputSchema: z.object({
      query: z.string().max(120).optional(),
      category: z.string().max(40).optional(),
    }),
    geminiDeclaration: {
      name: "windowsListApps",
      description:
        "Searches or lists ALL dynamically discovered installed applications across Windows 11 (Microsoft Store/UWP, Start Menu, Desktop shortcuts, Registry Uninstall/InstallLocation, App Paths, and local portable apps).",
      parameters: {
        type: Type.OBJECT,
        properties: {
          query: {
            type: Type.STRING,
            description: "Optional filter keyword (e.g. 'android', 'adobe', 'browser').",
          },
          category: {
            type: Type.STRING,
            description:
              "Optional category: all, Development, Browsers, Productivity, Communication, Media, System, Utilities.",
          },
        },
      },
    },
  },
  {
    id: "windowsCloseApp",
    category: "windows",
    description: "Closes a running Windows app (protected OS apps blocked).",
    riskTier: "high",
    executionTarget: "windows_bridge",
    timeoutMs: 8000,
    requiresConfirmationWhen: "always before closing an application",
    inputSchema: z.object({
      appName: z.string().min(1).max(160),
      confirmed: z.boolean().optional(),
      force: z.boolean().optional(),
    }),
    geminiDeclaration: {
      name: "windowsCloseApp",
      description:
        "Closes an allowlisted running Windows application by name. Protected OS processes can never be closed. Always pass confirmed: false first unless user explicitly confirmed.",
      parameters: {
        type: Type.OBJECT,
        properties: {
          appName: {
            type: Type.STRING,
            description: "App name to close (e.g. 'notepad', 'chrome', 'vscode', 'calculator').",
          },
          confirmed: {
            type: Type.BOOLEAN,
            description: "Set true ONLY after the user explicitly confirmed closing the app.",
          },
          force: {
            type: Type.BOOLEAN,
            description: "Set true only if the user specifically asked to force-close.",
          },
        },
        required: ["appName"],
      },
    },
  },
  {
    id: "windowsOpenFolder",
    category: "windows",
    description: "Opens an allowed Windows folder or project directory.",
    riskTier: "low",
    executionTarget: "windows_bridge",
    timeoutMs: 8000,
    inputSchema: z.object({
      target: z.string().min(1).max(300),
      openInVsCode: z.boolean().optional(),
    }),
    geminiDeclaration: {
      name: "windowsOpenFolder",
      description:
        "Opens a Windows user folder (Downloads, Desktop, Documents, Pictures, Screenshots) or predefined project folder (e.g. EduNex) in File Explorer or VS Code.",
      parameters: {
        type: Type.OBJECT,
        properties: {
          target: {
            type: Type.STRING,
            description: "Folder shortcut or project name (e.g. 'Downloads', 'Desktop', 'Documents', 'EduNex').",
          },
          openInVsCode: {
            type: Type.BOOLEAN,
            description: "Optional true to open the project folder directly in VS Code instead of File Explorer.",
          },
        },
        required: ["target"],
      },
    },
  },
  {
    id: "windowsOpenFile",
    category: "windows",
    description: "Opens a safe document/media file inside allowed directories.",
    riskTier: "low",
    executionTarget: "windows_bridge",
    timeoutMs: 8000,
    inputSchema: z.object({
      filePath: z.string().min(1).max(400),
    }),
    geminiDeclaration: {
      name: "windowsOpenFile",
      description:
        "Opens a non-executable document or media file inside allowed Windows directories with its default Windows application.",
      parameters: {
        type: Type.OBJECT,
        properties: {
          filePath: {
            type: Type.STRING,
            description: "Relative shortcut like 'Downloads/notes.txt' or full path inside permitted directories.",
          },
        },
        required: ["filePath"],
      },
    },
  },
  {
    id: "windowsCreateItem",
    category: "windows",
    description: "Creates a folder or safe text file inside allowed directories.",
    riskTier: "medium",
    executionTarget: "windows_bridge",
    timeoutMs: 8000,
    requiresConfirmationWhen: "always before creating files or folders",
    inputSchema: z.object({
      itemType: z.enum(["folder", "file"]),
      location: z.string().min(1).max(200),
      name: z.string().min(1).max(160),
      content: z.string().max(100000).optional(),
      confirmed: z.boolean().optional(),
    }),
    geminiDeclaration: {
      name: "windowsCreateItem",
      description:
        "Creates a new folder or safe text file (.txt, .md, .json, .csv, .log) inside permitted Windows directories. Always pass confirmed: false first unless user already confirmed.",
      parameters: {
        type: Type.OBJECT,
        properties: {
          itemType: {
            type: Type.STRING,
            description: "One of: folder, file",
          },
          location: {
            type: Type.STRING,
            description: "Parent folder shortcut (e.g. 'Desktop', 'Documents', 'Downloads', or project name).",
          },
          name: {
            type: Type.STRING,
            description: "Name of the new folder or text file.",
          },
          content: {
            type: Type.STRING,
            description: "Optional initial text content when itemType is 'file'.",
          },
          confirmed: {
            type: Type.BOOLEAN,
            description: "Set true ONLY after the user explicitly confirmed creating the item.",
          },
        },
        required: ["itemType", "location", "name"],
      },
    },
  },
  {
    id: "windowsTakeScreenshot",
    category: "windows",
    description: "Saves a Windows 11 screenshot to Pictures/Zoya Screenshots.",
    riskTier: "low",
    executionTarget: "windows_bridge",
    timeoutMs: 8000,
    inputSchema: z.object({}),
    geminiDeclaration: {
      name: "windowsTakeScreenshot",
      description:
        "Captures a screenshot of the Windows 11 screen and saves it to Pictures/Zoya Screenshots.",
      parameters: {
        type: Type.OBJECT,
        properties: {},
      },
    },
  },
  {
    id: "windowsControlVolume",
    category: "windows",
    description: "Reads or adjusts Windows master speaker volume or mute.",
    riskTier: "low",
    executionTarget: "windows_bridge",
    timeoutMs: 6000,
    inputSchema: z.object({
      action: z.enum(["get", "set", "up", "down", "mute", "unmute"]),
      level: z.number().finite().min(0).max(100).optional(),
    }),
    geminiDeclaration: {
      name: "windowsControlVolume",
      description:
        "Reads or adjusts the Windows 11 master speaker volume or mute state.",
      parameters: {
        type: Type.OBJECT,
        properties: {
          action: {
            type: Type.STRING,
            description: "One of: get, set, up, down, mute, unmute",
          },
          level: {
            type: Type.NUMBER,
            description: "Target volume percentage (0-100) for 'set', or step amount for 'up'/'down'.",
          },
        },
        required: ["action"],
      },
    },
  },
  {
    id: "windowsSystemInfo",
    category: "windows",
    description: "Reads live Windows 11 CPU, RAM, storage, uptime, and battery.",
    riskTier: "low",
    executionTarget: "windows_bridge",
    timeoutMs: 6000,
    inputSchema: z.object({}),
    geminiDeclaration: {
      name: "windowsSystemInfo",
      description:
        "Fetches live Windows 11 system stats including CPU %, RAM usage, free disk space, uptime, and battery.",
      parameters: {
        type: Type.OBJECT,
        properties: {},
      },
    },
  },
  {
    id: "windowsOpenUtility",
    category: "windows",
    description: "Opens an allowlisted Windows Settings page or system utility.",
    riskTier: "low",
    executionTarget: "windows_bridge",
    timeoutMs: 6000,
    inputSchema: z.object({
      utility: z.enum([
        "settings",
        "display",
        "sound",
        "wifi",
        "bluetooth",
        "windows_update",
        "control_panel",
        "snipping_tool",
        "terminal",
        "device_manager",
      ]),
    }),
    geminiDeclaration: {
      name: "windowsOpenUtility",
      description:
        "Opens an allowlisted Windows 11 Settings page or system utility.",
      parameters: {
        type: Type.OBJECT,
        properties: {
          utility: {
            type: Type.STRING,
            description:
              "One of: settings, display, sound, wifi, bluetooth, windows_update, control_panel, snipping_tool, terminal, device_manager",
          },
        },
        required: ["utility"],
      },
    },
  },
  {
    id: "windowsMouseControl",
    category: "windows",
    description: "Moves mouse cursor, clicks, double-clicks, or scrolls.",
    riskTier: "medium",
    executionTarget: "windows_bridge",
    timeoutMs: 6000,
    inputSchema: z.object({
      action: z.enum(["move", "left_click", "right_click", "double_click", "scroll"]),
      x: z.number().finite().min(0).max(15000).optional(),
      y: z.number().finite().min(0).max(15000).optional(),
      scrollAmount: z.number().finite().min(-5000).max(5000).optional(),
    }),
    geminiDeclaration: {
      name: "windowsMouseControl",
      description:
        "Controls Windows 11 mouse cursor movement, clicks, double-click, or wheel scroll.",
      parameters: {
        type: Type.OBJECT,
        properties: {
          action: {
            type: Type.STRING,
            description: "One of: move, left_click, right_click, double_click, scroll",
          },
          x: { type: Type.NUMBER, description: "Optional screen X coordinate." },
          y: { type: Type.NUMBER, description: "Optional screen Y coordinate." },
          scrollAmount: {
            type: Type.NUMBER,
            description: "Scroll delta (negative scrolls down, positive scrolls up).",
          },
        },
        required: ["action"],
      },
    },
  },
  {
    id: "windowsKeyboardControl",
    category: "windows",
    description: "Types text or sends allowlisted keyboard shortcuts.",
    riskTier: "medium",
    executionTarget: "windows_bridge",
    timeoutMs: 6000,
    inputSchema: z.object({
      action: z.enum(["type", "hotkey", "press"]),
      text: z.string().max(2000).optional(),
      keys: z.array(z.string().min(1).max(20)).max(5).optional(),
    }),
    geminiDeclaration: {
      name: "windowsKeyboardControl",
      description:
        "Types text or presses allowlisted keyboard shortcuts (e.g. ctrl+c, ctrl+v, alt+tab, win+d) on Windows 11.",
      parameters: {
        type: Type.OBJECT,
        properties: {
          action: { type: Type.STRING, description: "One of: type, hotkey, press" },
          text: { type: Type.STRING, description: "Text to type when action is 'type'." },
          keys: {
            type: Type.ARRAY,
            items: { type: Type.STRING },
            description: "Key list for 'hotkey'/'press' (e.g. ['ctrl', 'c'] or ['alt', 'tab']).",
          },
        },
        required: ["action"],
      },
    },
  },
  {
    id: "windowsWindowManage",
    category: "windows",
    description: "Lists or manages open Windows desktop windows.",
    riskTier: "medium",
    executionTarget: "windows_bridge",
    timeoutMs: 6000,
    requiresConfirmationWhen: "action is 'close'",
    inputSchema: z.object({
      action: z.enum(["list", "focus", "minimize", "maximize", "restore", "close"]),
      title: z.string().max(240).optional(),
      confirmed: z.boolean().optional(),
    }),
    geminiDeclaration: {
      name: "windowsWindowManage",
      description:
        "Lists open desktop windows or switches, minimizes, maximizes, restores, or closes a window by title.",
      parameters: {
        type: Type.OBJECT,
        properties: {
          action: {
            type: Type.STRING,
            description: "One of: list, focus, minimize, maximize, restore, close",
          },
          title: {
            type: Type.STRING,
            description: "Window title or process substring when focusing/managing a window.",
          },
          confirmed: {
            type: Type.BOOLEAN,
            description: "Set true only after explicit confirmation when closing a window.",
          },
        },
        required: ["action"],
      },
    },
  },
  {
    id: "windowsClipboard",
    category: "windows",
    description: "Reads or writes the Windows 11 system clipboard.",
    riskTier: "medium",
    executionTarget: "windows_bridge",
    timeoutMs: 6000,
    inputSchema: z.object({
      action: z.enum(["read", "write"]),
      text: z.string().max(10000).optional(),
    }),
    geminiDeclaration: {
      name: "windowsClipboard",
      description: "Reads from or writes text to the Windows 11 system clipboard.",
      parameters: {
        type: Type.OBJECT,
        properties: {
          action: { type: Type.STRING, description: "One of: read, write" },
          text: { type: Type.STRING, description: "Text to copy when action is 'write'." },
        },
        required: ["action"],
      },
    },
  },
  {
    id: "windowsScreenOcr",
    category: "windows",
    description: "Captures the screen and extracts text via Windows OCR.",
    riskTier: "low",
    executionTarget: "windows_bridge",
    timeoutMs: 15000,
    inputSchema: z.object({}),
    geminiDeclaration: {
      name: "windowsScreenOcr",
      description:
        "Captures the Windows 11 screen and extracts readable text (OCR) so Zoya can read what's on screen or explain visible errors.",
      parameters: {
        type: Type.OBJECT,
        properties: {},
      },
    },
  },
  {
    id: "windowsBrowserNav",
    category: "browser",
    description: "Controls open Windows desktop browser tabs and navigation.",
    riskTier: "low",
    executionTarget: "windows_bridge",
    timeoutMs: 6000,
    inputSchema: z.object({
      action: z.enum([
        "new_tab",
        "close_tab",
        "next_tab",
        "prev_tab",
        "reopen_tab",
        "back",
        "forward",
        "refresh",
        "address_bar",
      ]),
    }),
    geminiDeclaration: {
      name: "windowsBrowserNav",
      description:
        "Controls open Windows desktop browser tabs and navigation via allowlisted browser shortcuts.",
      parameters: {
        type: Type.OBJECT,
        properties: {
          action: {
            type: Type.STRING,
            description:
              "One of: new_tab, close_tab, next_tab, prev_tab, reopen_tab, back, forward, refresh, address_bar",
          },
        },
        required: ["action"],
      },
    },
  },
  {
    id: "windowsSearchFiles",
    category: "windows",
    description: "Searches files and folders inside permitted Windows directories.",
    riskTier: "low",
    executionTarget: "windows_bridge",
    timeoutMs: 10000,
    inputSchema: z.object({
      query: z.string().min(1).max(160),
      location: z.string().max(200).optional(),
    }),
    geminiDeclaration: {
      name: "windowsSearchFiles",
      description:
        "Searches for files and folders inside permitted Windows directories (Desktop, Documents, Downloads, Pictures, Projects).",
      parameters: {
        type: Type.OBJECT,
        properties: {
          query: { type: Type.STRING, description: "Filename or keyword to search." },
          location: {
            type: Type.STRING,
            description: "Optional folder shortcut like Downloads, Documents, Desktop, or project name.",
          },
        },
        required: ["query"],
      },
    },
  },
  {
    id: "windowsManageFile",
    category: "windows",
    description: "Renames, copies, moves, or deletes files inside allowed dirs.",
    riskTier: "high",
    executionTarget: "windows_bridge",
    timeoutMs: 10000,
    requiresConfirmationWhen: "action is 'delete'",
    inputSchema: z.object({
      action: z.enum(["rename", "copy", "move", "delete"]),
      source: z.string().min(1).max(400),
      destination: z.string().max(400).optional(),
      confirmed: z.boolean().optional(),
    }),
    geminiDeclaration: {
      name: "windowsManageFile",
      description:
        "Renames, copies, moves, or deletes a file/folder inside permitted Windows directories. Deletion requires confirmed: true.",
      parameters: {
        type: Type.OBJECT,
        properties: {
          action: { type: Type.STRING, description: "One of: rename, copy, move, delete" },
          source: { type: Type.STRING, description: "Source path or shortcut like 'Downloads/notes.txt'." },
          destination: { type: Type.STRING, description: "New name (for rename) or target path/folder." },
          confirmed: {
            type: Type.BOOLEAN,
            description: "Set true ONLY after explicit user confirmation for deletion.",
          },
        },
        required: ["action", "source"],
      },
    },
  },
  {
    id: "windowsControlBrightness",
    category: "windows",
    description: "Reads or adjusts Windows screen brightness.",
    riskTier: "low",
    executionTarget: "windows_bridge",
    timeoutMs: 6000,
    inputSchema: z.object({
      action: z.enum(["get", "set", "up", "down"]),
      level: z.number().finite().min(0).max(100).optional(),
    }),
    geminiDeclaration: {
      name: "windowsControlBrightness",
      description:
        "Reads or adjusts Windows screen brightness (0-100) where supported by hardware.",
      parameters: {
        type: Type.OBJECT,
        properties: {
          action: { type: Type.STRING, description: "One of: get, set, up, down" },
          level: { type: Type.NUMBER, description: "Target brightness percentage (0-100)." },
        },
        required: ["action"],
      },
    },
  },
  {
    id: "windowsSystemPower",
    category: "windows",
    description: "Locks, sleeps, restarts, or shuts down Windows 11.",
    riskTier: "high",
    executionTarget: "windows_bridge",
    timeoutMs: 6000,
    requiresConfirmationWhen: "action is 'sleep', 'restart', or 'shutdown'",
    inputSchema: z.object({
      action: z.enum(["lock", "sleep", "restart", "shutdown"]),
      confirmed: z.boolean().optional(),
    }),
    geminiDeclaration: {
      name: "windowsSystemPower",
      description:
        "Locks, sleeps, restarts, or shuts down the Windows 11 PC. Shutdown, restart, and sleep MUST pass confirmed: false first.",
      parameters: {
        type: Type.OBJECT,
        properties: {
          action: { type: Type.STRING, description: "One of: lock, sleep, restart, shutdown" },
          confirmed: {
            type: Type.BOOLEAN,
            description: "Set true ONLY after user explicitly confirms power action.",
          },
        },
        required: ["action"],
      },
    },
  },
  {
    id: "windowsOpenDevProject",
    category: "dev",
    description: "Opens a local coding project in IDE, Explorer, or Terminal.",
    riskTier: "low",
    executionTarget: "windows_bridge",
    timeoutMs: 8000,
    inputSchema: z.object({
      target: z.string().min(1).max(300),
      ide: z.enum(["vscode", "android_studio", "explorer", "terminal"]).optional(),
    }),
    geminiDeclaration: {
      name: "windowsOpenDevProject",
      description:
        "Opens a local coding project (Flutter, Python, Laravel, Node, Android, EduNex, etc.) in VS Code, Android Studio, Explorer, or Terminal.",
      parameters: {
        type: Type.OBJECT,
        properties: {
          target: { type: Type.STRING, description: "Project key or folder name." },
          ide: {
            type: Type.STRING,
            description: "One of: vscode, android_studio, explorer, terminal",
          },
        },
        required: ["target"],
      },
    },
  },
  {
    id: "windowsRunDevCommand",
    category: "dev",
    description: "Runs an allowlisted read-only or test developer command.",
    riskTier: "medium",
    executionTarget: "windows_bridge",
    timeoutMs: 30000,
    inputSchema: z.object({
      commandKey: z.enum([
        "git_status",
        "git_branch",
        "git_log",
        "flutter_doctor",
        "flutter_analyze",
        "python_version",
        "node_version",
        "npm_test",
        "pytest",
        "php_artisan_about",
        "adb_devices",
      ]),
      target: z.string().max(300).optional(),
    }),
    geminiDeclaration: {
      name: "windowsRunDevCommand",
      description:
        "Runs an approved read-only or test developer command inside a project and returns stdout/stderr so Zoya can report status or explain errors.",
      parameters: {
        type: Type.OBJECT,
        properties: {
          commandKey: {
            type: Type.STRING,
            description:
              "One of: git_status, git_branch, git_log, flutter_doctor, flutter_analyze, python_version, node_version, npm_test, pytest, php_artisan_about, adb_devices",
          },
          target: { type: Type.STRING, description: "Optional project name or folder shortcut." },
        },
        required: ["commandKey"],
      },
    },
  },
  {
    id: "manageNote",
    category: "productivity",
    description: "Creates, lists, or deletes personal notes.",
    riskTier: "low",
    executionTarget: "client",
    timeoutMs: 3000,
    inputSchema: z.object({
      action: z.enum(["add", "list", "delete"]),
      title: z.string().max(160).optional(),
      content: z.string().max(4000).optional(),
      keyword: z.string().max(160).optional(),
    }),
    geminiDeclaration: {
      name: "manageNote",
      description: "Creates, lists, or deletes persistent personal notes in Zoya's local storage.",
      parameters: {
        type: Type.OBJECT,
        properties: {
          action: { type: Type.STRING, description: "One of: add, list, delete" },
          title: { type: Type.STRING, description: "Short note title." },
          content: { type: Type.STRING, description: "Note body text when adding." },
          keyword: { type: Type.STRING, description: "Keyword when deleting a note." },
        },
        required: ["action"],
      },
    },
  },
  {
    id: "manageTask",
    category: "productivity",
    description: "Adds, lists, completes, or deletes personal to-do tasks.",
    riskTier: "low",
    executionTarget: "client",
    timeoutMs: 3000,
    inputSchema: z.object({
      action: z.enum(["add", "list", "complete", "delete"]),
      title: z.string().max(240).optional(),
      priority: z.enum(["low", "normal", "high"]).optional(),
      dueText: z.string().max(80).optional(),
      keyword: z.string().max(160).optional(),
    }),
    geminiDeclaration: {
      name: "manageTask",
      description: "Adds, lists, completes, or deletes personal to-do tasks in Zoya.",
      parameters: {
        type: Type.OBJECT,
        properties: {
          action: { type: Type.STRING, description: "One of: add, list, complete, delete" },
          title: { type: Type.STRING, description: "Task description when adding." },
          priority: { type: Type.STRING, description: "One of: low, normal, high" },
          dueText: { type: Type.STRING, description: "Optional due hint like 'Today 5 PM'." },
          keyword: { type: Type.STRING, description: "Task title or keyword when completing/deleting." },
        },
        required: ["action"],
      },
    },
  },
] as const;

const TOOL_MAP = new Map<string, ToolRegistryEntry>(
  TOOL_REGISTRY.map((entry) => [entry.id, entry])
);

export function getGeminiToolDeclarations(): FunctionDeclaration[] {
  return TOOL_REGISTRY.map((entry) => entry.geminiDeclaration);
}

export function getToolEntry(name: string): ToolRegistryEntry | undefined {
  return TOOL_MAP.get(name);
}

export function getPublicToolManifest(): Array<{
  id: string;
  category: ToolCategory;
  description: string;
  riskTier: RiskTier;
  executionTarget: ToolExecutionTarget;
  timeoutMs: number;
  requiresConfirmationWhen?: string;
}> {
  return TOOL_REGISTRY.map((entry) => ({
    id: entry.id,
    category: entry.category,
    description: entry.description,
    riskTier: entry.riskTier,
    executionTarget: entry.executionTarget,
    timeoutMs: entry.timeoutMs,
    ...(entry.requiresConfirmationWhen
      ? { requiresConfirmationWhen: entry.requiresConfirmationWhen }
      : {}),
  }));
}

export function validateToolCall(
  name: string,
  rawArgs: unknown
): ToolValidationResult {
  const entry = TOOL_MAP.get(name);
  if (!entry) {
    return { ok: false, error: `Unknown tool: ${name}` };
  }
  const result = entry.inputSchema.safeParse(rawArgs ?? {});
  if (!result.success) {
    const issueText = result.error.issues
      .slice(0, 3)
      .map((i) => `${i.path.join(".") || "args"}: ${i.message}`)
      .join("; ");
    return {
      ok: false,
      riskTier: entry.riskTier,
      error: `Invalid arguments for ${name} (${issueText})`,
    };
  }
  return {
    ok: true,
    riskTier: entry.riskTier,
    parsedArgs: result.data as Record<string, unknown>,
  };
}

export function checkApprovalRequirement(
  name: string,
  args: Record<string, unknown>
): ApprovalRequirement {
  const entry = TOOL_MAP.get(name);
  if (!entry) {
    return { required: true, riskTier: "high", reason: "Unregistered tool." };
  }
  const confirmed = args.confirmed === true;

  if (name === "windowsCloseApp" && !confirmed) {
    return {
      required: true,
      riskTier: "high",
      reason: "Closing a running application requires explicit confirmation.",
    };
  }
  if (name === "windowsCreateItem" && !confirmed) {
    return {
      required: true,
      riskTier: "medium",
      reason: "Creating a file or folder requires explicit confirmation.",
    };
  }
  if (name === "windowsManageFile" && args.action === "delete" && !confirmed) {
    return {
      required: true,
      riskTier: "high",
      reason: "Deleting a file or folder requires explicit confirmation.",
    };
  }
  if (name === "windowsWindowManage" && args.action === "close" && !confirmed) {
    return {
      required: true,
      riskTier: "medium",
      reason: "Closing a window requires explicit confirmation.",
    };
  }
  if (
    name === "windowsSystemPower" &&
    (args.action === "sleep" || args.action === "restart" || args.action === "shutdown") &&
    !confirmed
  ) {
    return {
      required: true,
      riskTier: "high",
      reason: `System power action '${String(args.action)}' requires explicit confirmation.`,
    };
  }
  if (
    name === "forgetUserFact" &&
    typeof args.keyword === "string" &&
    args.keyword.trim().toLowerCase() === "everything" &&
    !confirmed
  ) {
    return {
      required: true,
      riskTier: "medium",
      reason: "Clearing all saved memory requires confirmation.",
    };
  }

  return { required: false, riskTier: entry.riskTier };
}
