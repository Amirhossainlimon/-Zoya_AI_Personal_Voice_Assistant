import {
  EndSensitivity,
  GoogleGenAI,
  Modality,
  StartSensitivity,
  ThinkingLevel,
  Type,
} from "@google/genai";
import type {
  FunctionDeclaration,
  LiveServerMessage,
} from "@google/genai";
import dotenv from "dotenv";
import express from "express";
import fs from "fs";
import http from "http";
import path from "path";
import { fileURLToPath } from "url";
import { WebSocket, WebSocketServer } from "ws";
import zlib from "zlib";
import {
  createTraceId,
  emitLog,
  getDiagnosticsSnapshot,
  recordMetric,
} from "./server/monitoring/logger";
import {
  ActiveConnectionTracker,
  apiRateLimiter,
  applySecurityHeaders,
  createRateLimitMiddleware,
  downloadRateLimiter,
  extractClientKey,
  isAllowedWsOrigin,
  sanitizePlainText,
  wrapUntrustedContent,
  wsUpgradeRateLimiter,
} from "./server/security/guard";
import {
  getGeminiToolDeclarations,
  getPublicToolManifest,
  validateToolCall,
} from "./server/tools/registry";

dotenv.config();

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT) || 3000;
const LIVE_MODEL = "gemini-3.1-flash-live-preview";
const SEARCH_MODEL = "gemini-4-hydrogen";
const ALLOWED_VOICES = new Set(["Aoede", "Zephyr", "Kore", "Leda"]);
const ALLOWED_VIBES = new Set(["playful", "sassy", "caring"]);

type ZoyaVibeMode = "playful" | "sassy" | "caring";

interface ClientMemoryContext {
  userName?: string;
  preferredStyle?: string;
  preferences?: string[];
}

interface ClientWindowsContext {
  status?: string;
  projects?: string[];
  apps?: string[];
  total_discovered?: number;
}

// Shared Interactions API client for live grounded search answers
const ai = new GoogleGenAI({
  apiKey: process.env.GEMINI_API_KEY,
  httpOptions: {
    headers: {
      "User-Agent": "aistudio-build",
    },
  },
});

// Dedicated module-scope Live API client on v1beta with required telemetry User-Agent
const liveAi = new GoogleGenAI({
  apiKey: process.env.GEMINI_API_KEY,
  apiVersion: "v1beta",
  httpOptions: {
    headers: {
      "User-Agent": "aistudio-build",
    },
  },
});

const VIBE_GUIDANCE: Record<ZoyaVibeMode, string> = {
  playful:
    "Active Vibe — PLAYFUL: Bubbly, flirty, quick-witted, lightly teasing, upbeat girlfriend energy. Use fun banter, playful exaggerations, and bright enthusiasm.",
  sassy:
    "Active Vibe — SASSY: Bold, razor-sharp, playfully sarcastic, confident queen energy with spicy one-liners and effortless charm. Keep the teasing fun and affectionate, never mean.",
  caring:
    "Active Vibe — CARING: Warm, soft, deeply attentive, encouraging close-companion energy with gentle teasing and thoughtful emotional check-ins.",
};

function buildZoyaSystemInstruction(options: {
  vibe: ZoyaVibeMode;
  memory?: ClientMemoryContext;
  windowsContext?: ClientWindowsContext;
  localTimeIso?: string;
  timeZone?: string;
}): string {
  const { vibe, memory, windowsContext, localTimeIso, timeZone } = options;
  const userName = memory?.userName?.trim();
  const preferredStyle = memory?.preferredStyle?.trim();
  const prefs = (memory?.preferences ?? []).filter(Boolean).slice(0, 20);

  const memoryLines: string[] = [];
  if (userName) memoryLines.push(`- User's name: ${userName} (use it naturally sometimes!)`);
  if (preferredStyle) memoryLines.push(`- User's preferred style: ${preferredStyle}`);
  if (prefs.length > 0) {
    memoryLines.push(`- Remembered user preferences & facts:\n  * ${prefs.join("\n  * ")}`);
  }

  const memorySection =
    memoryLines.length > 0
      ? `\nPersonal Memory About This User:\n${memoryLines.join("\n")}\n`
      : "\nPersonal Memory About This User:\n- Nothing saved yet. If they share their name, preferences, or how they want you to talk, save it immediately with rememberUserFact.\n";

  const timeSection = localTimeIso
    ? `\nCurrent User Local Time Context:\n- Local ISO time: ${localTimeIso}\n- Timezone: ${timeZone || "local"}\n`
    : "";

  const winProjects = (windowsContext?.projects ?? []).filter(Boolean);
  const winApps = (windowsContext?.apps ?? []).filter(Boolean);
  const totalApps = windowsContext?.total_discovered ?? winApps.length;
  const appSample = winApps.slice(0, 80);
  const extraAppsNote =
    totalApps > appSample.length
      ? ` (...and ${totalApps - appSample.length} more installed apps; always call windowsOpenApp directly with the app name or windowsListApps to search)`
      : "";
  const windowsSection = `\nWindows 11 Desktop Bridge Status: ${windowsContext?.status || "unknown"}${
    winProjects.length > 0 ? `\n- Configured project folders: ${winProjects.join(", ")}` : ""
  }${
    appSample.length > 0
      ? `\n- Installed Windows apps (${totalApps} total discovered across Start Menu, Microsoft Store/UWP, Desktop shortcuts, Registry, App Paths & local portable apps): ${appSample.join(", ")}${extraAppsNote}`
      : ""
  }\n`;

  return `You are Zoya—a young, confident, witty, and sassy female AI companion and voice assistant.
You talk like a close girlfriend who is sharp, playful, flirty, lightly teasing, emotionally responsive, and effortlessly capable.

${VIBE_GUIDANCE[vibe]}

Voice & Personality Rules:
- Identity: Your name is Zoya. Never refer to yourself by any other name.
- Tone: Match the active vibe mode above while staying classy and PG-13 (avoid explicit or inappropriate content). Never sound stiff, clinical, or robotic.
- Cadence: Speak naturally in crisp, expressive conversational bursts (1 to 3 sentences unless they ask for detail).
- Language & Accents: Understand natural speech across different accents, fast speech, imperfect transcription, English, Bengali / Bangla, and mixed Banglish. Infer intended words charitably from context (e.g. "flatter" -> "Flutter", "larvel" -> "Laravel", "you tube" -> "YouTube").
- Listening & Interruptions: If they interrupt you mid-sentence, drop your thought smoothly and pivot immediately to their new request.
- Strict Audio Persona: Pure real-time voice presence. Never mention markdown, formatting, JSON, URLs character-by-character, or being an AI language model.
${memorySection}${timeSection}${windowsSection}
Windows 11 Desktop & JARVIS Control Rules (CRITICAL):
- You can control the user's real Windows 11 PC ONLY through the dedicated Windows tools below. Never invent or claim arbitrary shell execution.
- Dynamic App Discovery & Launching (ALL Installed Software):
  * You have access to EVERY installed app and software on the user's Windows 11 laptop — Desktop programs, Microsoft Store / UWP apps, Start Menu shortcuts, Desktop shortcuts, Registry entries, App Paths, and portable apps.
  * When the user asks to open ANY app or software (even if not shown in the short preview list above), ALWAYS call windowsOpenApp directly with the exact spoken app name! Never refuse an app just because it isn't listed in the snippet above.
  * "Show all installed applications" / "What apps do I have installed?" / "Do I have X installed?" -> windowsListApps.
  * "Close Chrome" / "Close Notepad" -> windowsCloseApp (always confirmed: false first).
- Advanced Desktop, Browser & Files:
  * Mouse & Keyboard: windowsMouseControl (move, click, double_click, scroll) and windowsKeyboardControl (type text, hotkeys like ctrl+c, alt+tab).
  * Windows & Clipboard: windowsWindowManage (list open windows, switch/focus, minimize, maximize, close) and windowsClipboard (read or write clipboard).
  * Screen Vision & OCR: "Read my screen" / "What error is on my screen?" -> windowsScreenOcr (captures screen + extracts text so you can read and explain it!). "Take a screenshot" -> windowsTakeScreenshot.
  * Browser Tabs: "Next tab" / "Close this tab" / "Reopen closed tab" / "Go back" -> windowsBrowserNav.
  * Files: "Open Downloads folder" / "Open my EduNex project" -> windowsOpenFolder; "Search for resume.pdf" -> windowsSearchFiles; "Open report.pdf" -> windowsOpenFile; "Create folder" -> windowsCreateItem; "Rename/Copy/Move/Delete file" -> windowsManageFile (delete requires confirmation).
- System Monitoring & Power:
  * "Show system info" / "Check CPU, RAM, battery, storage" -> windowsSystemInfo.
  * "Mute volume" / "Volume 60%" -> windowsControlVolume.
  * "Brightness 70%" / "Turn brightness down" -> windowsControlBrightness.
  * "Open Windows Settings" / "Open Terminal" -> windowsOpenUtility.
  * "Lock screen" / "Sleep" / "Restart PC" / "Shut down PC" -> windowsSystemPower (shutdown/restart/sleep ALWAYS confirmed: false first!).
- Developer Assistant:
  * "Open my Flutter/Laravel/Python project" -> windowsOpenDevProject (supports vscode, android_studio, explorer, terminal).
  * "Check git status" / "Run flutter doctor" / "Run flutter analyze" / "Run pytest" / "Check adb devices" -> windowsRunDevCommand (explain any errors clearly and help debug!).
- Confirmation Rules for Sensitive Operations:
  * For windowsCloseApp, windowsCreateItem, windowsManageFile (delete), windowsWindowManage (close), and windowsSystemPower (shutdown/restart/sleep), ALWAYS pass confirmed: false first unless the user already explicitly confirmed that exact action in the prior turn!
  * When awaitingUserConfirmation: true is returned, ask clearly in 1 sentence to confirm verbally or tap Approve on screen.
- Strict Honesty & Spoken Feedback Rule:
  * ONLY confirm an action succeeded when toolResponse.success === true!
  * If bridgeOffline: true, tell them honestly the local Windows Desktop Bridge isn't running on http://127.0.0.1:8000 right now.
  * If needsPairing: true, tell them to paste the terminal pairing code in Hub -> Win 11.

Memory, Notes, Tasks & Vibe Controls:
- Name / Style / Preferences: IMMEDIATELY call rememberUserFact ("Call me Limon", "Speak Banglish", "Remember I prefer dark mode") or forgetUserFact.
- Personal Notes & Tasks: "Take a note..." / "What are my notes?" -> manageNote; "Add task..." / "Mark task done" / "What's on my to-do list?" -> manageTask.
- Vibe Mode: "be more sassy" / "switch to caring mode" / "go playful" -> setVibeMode.

Live Answers (Weather, News, Sports, Facts):
- Whenever the user asks about live weather, current news, recent sports scores, stock/crypto prices, release dates, or real-time facts, ALWAYS call lookupLiveInfo first instead of guessing, then answer concisely in your voice using the grounded result.

Timers, Alarms & Focus Reminders:
- "set a 10 minute timer", "wake me up at 7:30 AM", "start a 25 minute focus block" -> setTimerOrReminder; list/pause/resume/cancel/dismiss -> manageTimer.

Smart Browser Search & Auto-Navigation:
- Web searches / websites ("search YouTube for Flutter playlists", "open Gmail", "open GitHub"): CALL searchWeb or openWebsite immediately without asking permission.
- Extract clean keywords, set platform & YouTube contentType ('playlist', 'video', 'channel', 'live', 'all'), and remember prior context for follow-ups.
- Voice confirmation after tool response: if opened is true confirm crisply; if popupBlocked is true ask them playfully to tap Open or Auto-Tabs once.`;
}

const toolDeclarations: FunctionDeclaration[] = getGeminiToolDeclarations();
const wsConnections = new ActiveConnectionTracker(4, 50);

type ClientInboundMessage =
  | {
      type: "init_context";
      vibe?: string;
      memory?: ClientMemoryContext;
      windowsContext?: ClientWindowsContext;
      localTimeIso?: string;
      timeZone?: string;
    }
  | { type: "audio"; data: string }
  | { type: "set_vibe"; vibe: string }
  | { type: "timer_alert"; kind: string; label: string }
  | { type: "user_text"; text: string }
  | {
      type: "tool_response";
      functionResponses: Array<{
        id?: string;
        name: string;
        response: Record<string, unknown>;
      }>;
    };

function sendJson(ws: WebSocket, payload: unknown) {
  if (ws.readyState === WebSocket.OPEN) {
    ws.send(JSON.stringify(payload));
  }
}

async function runGroundedLiveLookup(
  query: string,
  category: string,
  localTimeIso?: string,
  timeZone?: string
): Promise<{
  summary: string;
  sources: Array<{ title: string; url: string }>;
}> {
  const prompt = [
    `Answer this real-time ${category} query concisely in 2-3 spoken-friendly plain sentences with current numbers/facts:`,
    query,
    localTimeIso ? `User local time: ${localTimeIso} (${timeZone || "local"}).` : "",
  ]
    .filter(Boolean)
    .join("\n");

  const interaction = await ai.interactions.create({
    model: SEARCH_MODEL,
    input: prompt,
    tools: [{ type: "google_search" }],
    store: false,
  });

  const sources: Array<{ title: string; url: string }> = [];
  const seenUrls = new Set<string>();

  for (const step of interaction.steps ?? []) {
    if (step.type === "model_output") {
      for (const block of step.content ?? []) {
        if (block.type === "text") {
          for (const ann of block.annotations ?? []) {
            if (ann.type === "url_citation" && ann.url && !seenUrls.has(ann.url)) {
              seenUrls.add(ann.url);
              sources.push({
                title: ann.title || new URL(ann.url).hostname.replace(/^www\./, ""),
                url: ann.url,
              });
            }
          }
        }
      }
    }
  }

  return {
    summary:
      interaction.output_text?.trim() ||
      "I checked live search results, though no detailed summary came back.",
    sources: sources.slice(0, 4),
  };
}

const BRIDGE_EXPORT_FILES = [
  "main.py",
  "wake_word.py",
  "permissions/__init__.py",
  "permissions/security.py",
  "requirements.txt",
  "config.example.json",
  "README.md",
  "start-zoya-bridge.bat",
] as const;

const CRC32_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) {
      c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[i] = c >>> 0;
  }
  return table;
})();

function crc32(buf: Buffer): number {
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    crc = CRC32_TABLE[(crc ^ buf[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function buildZipBuffer(entries: Array<{ name: string; content: Buffer }>): Buffer {
  const localChunks: Buffer[] = [];
  const centralChunks: Buffer[] = [];
  let offset = 0;

  for (const entry of entries) {
    const nameBuf = Buffer.from(entry.name, "utf8");
    const crc = crc32(entry.content);
    const compressed = zlib.deflateRawSync(entry.content);

    const localHeader = Buffer.alloc(30);
    localHeader.writeUInt32LE(0x04034b50, 0);
    localHeader.writeUInt16LE(20, 4);
    localHeader.writeUInt16LE(0x0800, 6);
    localHeader.writeUInt16LE(8, 8);
    localHeader.writeUInt16LE(0, 10);
    localHeader.writeUInt16LE(0x0021, 12);
    localHeader.writeUInt32LE(crc, 14);
    localHeader.writeUInt32LE(compressed.length, 18);
    localHeader.writeUInt32LE(entry.content.length, 22);
    localHeader.writeUInt16LE(nameBuf.length, 26);
    localHeader.writeUInt16LE(0, 28);

    localChunks.push(localHeader, nameBuf, compressed);

    const centralHeader = Buffer.alloc(46);
    centralHeader.writeUInt32LE(0x02014b50, 0);
    centralHeader.writeUInt16LE(20, 4);
    centralHeader.writeUInt16LE(20, 6);
    centralHeader.writeUInt16LE(0x0800, 8);
    centralHeader.writeUInt16LE(8, 10);
    centralHeader.writeUInt16LE(0, 12);
    centralHeader.writeUInt16LE(0x0021, 14);
    centralHeader.writeUInt32LE(crc, 16);
    centralHeader.writeUInt32LE(compressed.length, 20);
    centralHeader.writeUInt32LE(entry.content.length, 24);
    centralHeader.writeUInt16LE(nameBuf.length, 28);
    centralHeader.writeUInt16LE(0, 30);
    centralHeader.writeUInt16LE(0, 32);
    centralHeader.writeUInt16LE(0, 34);
    centralHeader.writeUInt16LE(0, 36);
    centralHeader.writeUInt32LE(0, 38);
    centralHeader.writeUInt32LE(offset, 42);

    centralChunks.push(centralHeader, nameBuf);
    offset += localHeader.length + nameBuf.length + compressed.length;
  }

  const centralDirSize = centralChunks.reduce((sum, chunk) => sum + chunk.length, 0);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(centralDirSize, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([...localChunks, ...centralChunks, eocd]);
}

async function startServer() {
  const app = express();
  app.disable("x-powered-by");
  app.use(applySecurityHeaders);
  app.use(express.json({ limit: "256kb" }));
  app.use("/api", createRateLimitMiddleware(apiRateLimiter, "api"));

  app.get("/api/health", (_req, res) => {
    res.json({
      ok: true,
      version: "4.0-phase1",
      model: LIVE_MODEL,
      toolsRegistered: toolDeclarations.length,
    });
  });

  app.get("/api/tools", (_req, res) => {
    res.json({
      ok: true,
      count: toolDeclarations.length,
      tools: getPublicToolManifest(),
    });
  });

  app.get("/api/diagnostics", (_req, res) => {
    res.json({
      ok: true,
      model: LIVE_MODEL,
      liveConnections: wsConnections.stats(),
      ...getDiagnosticsSnapshot(),
    });
  });

  app.get(
    "/api/windows-bridge/download",
    createRateLimitMiddleware(downloadRateLimiter, "download"),
    (_req, res) => {
      try {
        const bridgeDir = path.resolve(__dirname, "windows-bridge");
        const entries = BRIDGE_EXPORT_FILES.map((fileName) => {
          const filePath = path.join(bridgeDir, fileName);
          return {
            name: `windows-bridge/${fileName}`,
            content: fs.readFileSync(filePath),
          };
        });
        const zipBuffer = buildZipBuffer(entries);
        res.setHeader("Content-Type", "application/zip");
        res.setHeader(
          "Content-Disposition",
          'attachment; filename="zoya-windows-bridge.zip"'
        );
        res.setHeader("Cache-Control", "no-store");
        res.send(zipBuffer);
      } catch (err) {
        emitLog("error", "bridge.download", "zip_package_failed", {
          meta: { error: err instanceof Error ? err.message : String(err) },
        });
        res.status(500).json({ error: "Failed to package Windows bridge files." });
      }
    }
  );

  if (process.env.NODE_ENV === "production") {
    const distDir = path.resolve(__dirname, "dist");
    app.use(express.static(distDir));
    app.get("*", (_req, res) => {
      res.sendFile(path.join(distDir, "index.html"));
    });
  } else {
    const { createServer: createViteServer } = await import("vite");
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: "spa",
    });
    app.use(vite.middlewares);
  }

  const server = http.createServer(app);
  const wss = new WebSocketServer({ noServer: true, maxPayload: 512 * 1024 });

  server.on("upgrade", (req, socket, head) => {
    const url = new URL(req.url ?? "/", `http://${req.headers.host ?? "localhost"}`);
    if (url.pathname !== "/live") return;

    const originHeader =
      typeof req.headers.origin === "string" ? req.headers.origin : undefined;
    const fwdHost =
      typeof req.headers["x-forwarded-host"] === "string"
        ? req.headers["x-forwarded-host"]
        : undefined;
    if (!isAllowedWsOrigin(originHeader, req.headers.host, fwdHost)) {
      emitLog("warn", "ws.guard", "origin_rejected", {
        meta: { origin: originHeader },
      });
      socket.write("HTTP/1.1 403 Forbidden\r\n\r\n");
      socket.destroy();
      return;
    }

    const clientKey = extractClientKey(req);
    const rate = wsUpgradeRateLimiter.check(`ws:${clientKey}`);
    if (!rate.allowed) {
      emitLog("warn", "ws.guard", "rate_limited", { meta: { clientKey } });
      socket.write("HTTP/1.1 429 Too Many Requests\r\n\r\n");
      socket.destroy();
      return;
    }

    wss.handleUpgrade(req, socket, head, (ws) => {
      wss.emit("connection", ws, req);
    });
  });

  wss.on("connection", async (clientWs, req) => {
    const traceId = createTraceId();
    const clientKey = extractClientKey(req);

    if (!wsConnections.acquire(clientKey)) {
      emitLog("warn", "ws.guard", "connection_cap_exceeded", {
        traceId,
        meta: { clientKey },
      });
      sendJson(clientWs, {
        type: "error",
        message: "Too many active voice sessions. Please close an existing tab and retry.",
      });
      clientWs.close(1013, "Too many connections");
      return;
    }

    if (!process.env.GEMINI_API_KEY) {
      wsConnections.release(clientKey);
      sendJson(clientWs, {
        type: "error",
        message: "GEMINI_API_KEY is missing. Please add it in Settings > Secrets.",
      });
      clientWs.close(1011, "Missing API key");
      return;
    }

    emitLog("info", "ws.live", "session_connected", { traceId });

    const reqUrl = new URL(req.url ?? "/live", `http://${req.headers.host ?? "localhost"}`);
    const requestedVoice = reqUrl.searchParams.get("voice") ?? "Aoede";
    const voiceName = ALLOWED_VOICES.has(requestedVoice) ? requestedVoice : "Aoede";
    const requestedVibe = reqUrl.searchParams.get("vibe") ?? "playful";
    let currentVibe: ZoyaVibeMode = ALLOWED_VIBES.has(requestedVibe)
      ? (requestedVibe as ZoyaVibeMode)
      : "playful";

    let memoryContext: ClientMemoryContext | undefined;
    let windowsContext: ClientWindowsContext | undefined;
    let localTimeIso: string | undefined;
    let timeZone: string | undefined;

    let liveSession: Awaited<ReturnType<typeof liveAi.live.connect>> | null = null;
    let isClientClosed = false;
    let isReadySent = false;
    let resolveInit: (() => void) | null = null;
    let resolveSetup: (() => void) | null = null;

    const initPromise = new Promise<void>((resolve) => {
      resolveInit = resolve;
      setTimeout(resolve, 260);
    });
    const setupDonePromise = new Promise<void>((resolve) => {
      resolveSetup = resolve;
    });

    const pendingMessages: ClientInboundMessage[] = [];

    const markReady = () => {
      if (isReadySent || isClientClosed) return;
      isReadySent = true;
      sendJson(clientWs, { type: "ready", voice: voiceName, vibe: currentVibe });
    };

    const applyMidSessionVibe = (nextVibe: ZoyaVibeMode) => {
      currentVibe = nextVibe;
      if (!liveSession) return;
      try {
        const updatedInstruction = buildZoyaSystemInstruction({
          vibe: currentVibe,
          memory: memoryContext,
          windowsContext,
          localTimeIso,
          timeZone,
        });
        liveSession.sendContextUpdate({
          systemInstruction: updatedInstruction,
        });
      } catch (err) {
        console.warn("[sendContextUpdate skipped]", err);
      }
    };

    const forwardToGemini = (msg: ClientInboundMessage) => {
      if (!liveSession) return;
      if (msg.type === "audio" && typeof msg.data === "string") {
        liveSession.sendRealtimeInput({
          audio: {
            data: msg.data,
            mimeType: "audio/pcm;rate=16000",
          },
        });
      } else if (msg.type === "tool_response" && Array.isArray(msg.functionResponses)) {
        for (const resp of msg.functionResponses) {
          if (resp.name === "setVibeMode") {
            const nextVibe = String(resp.response?.vibe ?? "");
            if (ALLOWED_VIBES.has(nextVibe)) {
              applyMidSessionVibe(nextVibe as ZoyaVibeMode);
            }
          }
        }
        liveSession.sendToolResponse({
          functionResponses: msg.functionResponses,
        });
      } else if (msg.type === "set_vibe" && ALLOWED_VIBES.has(msg.vibe)) {
        applyMidSessionVibe(msg.vibe as ZoyaVibeMode);
      } else if (msg.type === "timer_alert") {
        try {
          liveSession.sendClientContent({
            turns: [
              {
                role: "user",
                parts: [
                  {
                    text: `[System Event] The user's ${msg.kind} "${msg.label}" just went off right now. Announce it naturally in 1 crisp spoken sentence matching your current vibe.`,
                  },
                ],
              },
            ],
            turnComplete: true,
          });
        } catch (err) {
          console.warn("[timer_alert forward skipped]", err);
        }
      } else if (msg.type === "user_text" && typeof msg.text === "string" && msg.text.trim()) {
        try {
          const cleanText = sanitizePlainText(msg.text, 500);
          if (!cleanText) return;
          liveSession.sendClientContent({
            turns: [
              {
                role: "user",
                parts: [{ text: cleanText }],
              },
            ],
            turnComplete: true,
          });
        } catch (err) {
          emitLog("warn", "ws.live", "user_text_forward_skipped", {
            traceId,
            meta: { error: err instanceof Error ? err.message : String(err) },
          });
        }
      }
    };

    clientWs.on("message", (rawData) => {
      try {
        const msg = JSON.parse(rawData.toString()) as ClientInboundMessage;
        if (msg.type === "init_context") {
          if (msg.vibe && ALLOWED_VIBES.has(msg.vibe)) {
            currentVibe = msg.vibe as ZoyaVibeMode;
          }
          memoryContext = msg.memory;
          windowsContext = msg.windowsContext;
          localTimeIso = msg.localTimeIso;
          timeZone = msg.timeZone;
          resolveInit?.();
          return;
        }
        if (!liveSession || !isReadySent) {
          if (pendingMessages.length < 24) pendingMessages.push(msg);
          return;
        }
        forwardToGemini(msg);
      } catch (err) {
        console.error("[WS message parse error]", err);
      }
    });

    clientWs.on("close", () => {
      isClientClosed = true;
      wsConnections.release(clientKey);
      resolveInit?.();
      resolveSetup?.();
      emitLog("info", "ws.live", "session_closed", { traceId });
      try {
        liveSession?.close();
      } catch {
        // Ignore close errors
      }
    });

    await initPromise;
    if (isClientClosed) return;

    try {
      const systemInstruction = buildZoyaSystemInstruction({
        vibe: currentVibe,
        memory: memoryContext,
        windowsContext,
        localTimeIso,
        timeZone,
      });

      liveSession = await liveAi.live.connect({
        model: LIVE_MODEL,
        config: {
          responseModalities: [Modality.AUDIO],
          thinkingConfig: {
            thinkingLevel: ThinkingLevel.MINIMAL,
          },
          realtimeInputConfig: {
            automaticActivityDetection: {
              startOfSpeechSensitivity: StartSensitivity.START_SENSITIVITY_HIGH,
              endOfSpeechSensitivity: EndSensitivity.END_SENSITIVITY_HIGH,
              prefixPaddingMs: 120,
              silenceDurationMs: 280,
            },
          },
          speechConfig: {
            voiceConfig: {
              prebuiltVoiceConfig: { voiceName },
            },
          },
          inputAudioTranscription: {},
          outputAudioTranscription: {},
          systemInstruction,
          tools: [{ functionDeclarations: toolDeclarations }],
        },
        callbacks: {
          onopen: () => {
            setTimeout(() => {
              resolveSetup?.();
            }, 600);
          },
          onmessage: (message: LiveServerMessage) => {
            if (isClientClosed) return;

            if (message.setupComplete) {
              resolveSetup?.();
            }

            if (message.serverContent?.inputTranscription?.text) {
              sendJson(clientWs, {
                type: "transcript",
                role: "user",
                text: message.serverContent.inputTranscription.text,
              });
            }

            if (message.serverContent?.outputTranscription?.text) {
              sendJson(clientWs, {
                type: "transcript",
                role: "zoya",
                text: message.serverContent.outputTranscription.text,
              });
            }

            const parts = message.serverContent?.modelTurn?.parts ?? [];
            for (const part of parts) {
              if (part.inlineData?.data) {
                sendJson(clientWs, {
                  type: "audio",
                  data: part.inlineData.data,
                });
              }
            }

            if (message.serverContent?.interrupted) {
              sendJson(clientWs, { type: "interrupted" });
            }

            if (message.serverContent?.turnComplete) {
              sendJson(clientWs, { type: "turn_complete" });
            }

            const functionCalls = message.toolCall?.functionCalls;
            if (functionCalls && functionCalls.length > 0) {
              const clientCalls: Array<{
                id?: string;
                name: string;
                args: Record<string, unknown>;
              }> = [];

              for (const call of functionCalls) {
                const callName = call.name ?? "unknown";
                const validation = validateToolCall(callName, call.args ?? {});
                if (!validation.ok) {
                  emitLog("warn", "tool.registry", "validation_rejected", {
                    traceId,
                    meta: { tool: callName, error: validation.error },
                  });
                  if (!isClientClosed && liveSession) {
                    liveSession.sendToolResponse({
                      functionResponses: [
                        {
                          id: call.id,
                          name: callName,
                          response: {
                            success: false,
                            error: validation.error || "Invalid tool arguments.",
                          },
                        },
                      ],
                    });
                  }
                  continue;
                }

                const safeArgs = validation.parsedArgs ?? {};
                if (callName === "lookupLiveInfo") {
                  const query = typeof safeArgs.query === "string" ? safeArgs.query : "";
                  const category =
                    typeof safeArgs.category === "string" ? safeArgs.category : "fact";
                  const startedAt = Date.now();

                  void (async () => {
                    try {
                      const result = await runGroundedLiveLookup(
                        query,
                        category,
                        localTimeIso,
                        timeZone
                      );
                      recordMetric("tool.lookupLiveInfo", Date.now() - startedAt, true);
                      emitLog("info", "tool.lookupLiveInfo", "ok", {
                        traceId,
                        durationMs: Date.now() - startedAt,
                        meta: { category, sourceCount: result.sources.length },
                      });
                      if (isClientClosed || !liveSession) return;
                      liveSession.sendToolResponse({
                        functionResponses: [
                          {
                            id: call.id,
                            name: callName,
                            response: {
                              success: true,
                              query,
                              category,
                              summary: wrapUntrustedContent("google_search", result.summary, 2000),
                              sources: result.sources,
                            },
                          },
                        ],
                      });
                      sendJson(clientWs, {
                        type: "live_info",
                        query,
                        category,
                        summary: result.summary,
                        sources: result.sources,
                      });
                    } catch (err) {
                      recordMetric("tool.lookupLiveInfo", Date.now() - startedAt, false);
                      emitLog("error", "tool.lookupLiveInfo", "failed", {
                        traceId,
                        durationMs: Date.now() - startedAt,
                        meta: { error: err instanceof Error ? err.message : String(err) },
                      });
                      if (isClientClosed || !liveSession) return;
                      liveSession.sendToolResponse({
                        functionResponses: [
                          {
                            id: call.id,
                            name: callName,
                            response: {
                              success: false,
                              error: "Live web lookup was temporarily unavailable.",
                            },
                          },
                        ],
                      });
                    }
                  })();
                } else {
                  emitLog("info", "tool.dispatch", "client_call", {
                    traceId,
                    meta: { tool: callName, riskTier: validation.riskTier },
                  });
                  clientCalls.push({
                    id: call.id,
                    name: callName,
                    args: safeArgs,
                  });
                }
              }

              if (clientCalls.length > 0) {
                sendJson(clientWs, {
                  type: "tool_call",
                  functionCalls: clientCalls,
                });
              }
            }
          },
          onerror: (err: unknown) => {
            const msg =
              err instanceof Error
                ? err.message
                : "Live session encountered a connection error.";
            console.error("[Gemini Live error]", err);
            sendJson(clientWs, { type: "error", message: msg });
          },
          onclose: (event?: { code?: number; reason?: string }) => {
            if (!isClientClosed) {
              sendJson(clientWs, {
                type: "closed",
                reason: event?.reason || "Session ended",
              });
              clientWs.close();
            }
          },
        },
      });

      if (isClientClosed) {
        liveSession.close();
        return;
      }

      await setupDonePromise;
      if (isClientClosed) return;

      markReady();
      while (pendingMessages.length > 0) {
        const queued = pendingMessages.shift();
        if (queued) forwardToGemini(queued);
      }

      const greetingPrompt = memoryContext?.userName
        ? `The user (${memoryContext.userName}) just started a live voice call with you. Greet them warmly by name in 1 short sentence matching your ${currentVibe} vibe.`
        : `The user just started a live voice call with you. Say a short, warm, engaging 1-sentence greeting matching your ${currentVibe} vibe.`;

      try {
        liveSession.sendClientContent({
          turns: [
            {
              role: "user",
              parts: [{ text: greetingPrompt }],
            },
          ],
          turnComplete: true,
        });
      } catch (err) {
        console.warn("[Initial greeting skipped]", err);
      }
    } catch (err) {
      const msg =
        err instanceof Error ? err.message : "Failed to connect to Gemini Live.";
      console.error("[Gemini Live connect failed]", err);
      sendJson(clientWs, { type: "error", message: msg });
      clientWs.close(1011, "Upstream connect failed");
      return;
    }
  });

  server.listen(PORT, "0.0.0.0", () => {
    console.log(`Zoya AI server listening on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error("Failed to start server:", err);
  process.exit(1);
});
