import express from "express";
import cors from "cors";
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";

/**
 * Carregador leve de arquivo .env (sem exigir dependências extras além de express e cors).
 */
function loadLocalEnv() {
  try {
    const envPath = path.resolve(process.cwd(), ".env");
    if (!fs.existsSync(envPath)) return;
    const lines = fs.readFileSync(envPath, "utf8").split(/\r?\n/);
    for (const rawLine of lines) {
      const line = rawLine.trim();
      if (!line || line.startsWith("#")) continue;
      const eqIdx = line.indexOf("=");
      if (eqIdx === -1) continue;
      const key = line.slice(0, eqIdx).trim();
      let val = line.slice(eqIdx + 1).trim();
      if (
        (val.startsWith('"') && val.endsWith('"')) ||
        (val.startsWith("'") && val.endsWith("'"))
      ) {
        val = val.slice(1, -1);
      }
      if (key && !(key in process.env)) {
        process.env[key] = val;
      }
    }
  } catch (err) {
    console.warn("Aviso ao ler .env:", err?.message || err);
  }
}

loadLocalEnv();

const app = express();
app.use(cors());
// Captura o rawBody para validação opcional de assinatura X-Hub-Signature-256 da Meta
app.use(
  express.json({
    limit: "4mb",
    verify: (req, _res, buf) => {
      req.rawBody = buf;
    },
  })
);

/**
 * Configurações gerais via variáveis de ambiente (ou salvos pelo painel).
 */
const PORT = Number(process.env.PORT || 3001);
const TIMEZONE = process.env.TZ_REGION || "America/Sao_Paulo";
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || "jancieli2026";
const AUTH_SECRET =
  process.env.AUTH_SECRET ||
  crypto.createHash("sha256").update(`jc-adv-${ADMIN_PASSWORD}`).digest("hex");
const DATA_FILE = path.resolve(
  process.cwd(),
  process.env.DATA_FILE_PATH || "central-juridica-db.json"
);

/**
 * Configuração do Banco de Dados Permanente (Supabase REST API over HTTPS).
 */
const SUPABASE_URL = String(process.env.SUPABASE_URL || "")
  .trim()
  .replace(/\/+$/, "");
const SUPABASE_SERVICE_ROLE_KEY = String(
  process.env.SUPABASE_SECRET_KEY ||
    process.env.SUPABASE_SERVICE_ROLE_KEY ||
    process.env.SUPABASE_KEY ||
    ""
).trim();
const SUPABASE_TABLE = String(
  process.env.SUPABASE_TABLE || "central_juridica_state"
).trim();
const SUPABASE_ROW_ID = String(
  process.env.SUPABASE_ROW_ID || "jancieli_main"
).trim();

function isSupabaseConfigured() {
  return Boolean(SUPABASE_URL && SUPABASE_SERVICE_ROLE_KEY);
}

function buildSupabaseHeaders(extraHeaders = {}) {
  const headers = {
    apikey: SUPABASE_SERVICE_ROLE_KEY,
    ...extraHeaders,
  };
  if (!SUPABASE_SERVICE_ROLE_KEY.startsWith("sb_secret_")) {
    headers.Authorization = `Bearer ${SUPABASE_SERVICE_ROLE_KEY}`;
  }
  return headers;
}

/**
 * Helpers de data/hora no fuso do Brasil (America/Sao_Paulo).
 */
function nowTimeLabel() {
  try {
    return new Date().toLocaleTimeString("pt-BR", {
      timeZone: TIMEZONE,
      hour: "2-digit",
      minute: "2-digit",
    });
  } catch {
    return "Agora";
  }
}

function todayIsoBrazil() {
  try {
    const parts = new Intl.DateTimeFormat("en-CA", {
      timeZone: TIMEZONE,
      year: "numeric",
      month: "2-digit",
      day: "2-digit",
    }).formatToParts(new Date());
    const y = parts.find((p) => p.type === "year")?.value;
    const m = parts.find((p) => p.type === "month")?.value;
    const d = parts.find((p) => p.type === "day")?.value;
    return `${y}-${m}-${d}`;
  } catch {
    return new Date().toISOString().slice(0, 10);
  }
}

function daysBetweenIso(startIso, endIso) {
  try {
    if (!startIso || !endIso) return 0;
    const a = Date.parse(`${String(startIso).slice(0, 10)}T00:00:00Z`);
    const b = Date.parse(`${String(endIso).slice(0, 10)}T00:00:00Z`);
    if (Number.isNaN(a) || Number.isNaN(b)) return 0;
    return Math.floor((b - a) / (24 * 60 * 60 * 1000));
  } catch {
    return 0;
  }
}

function currentHourBrazil() {
  try {
    const str = new Intl.DateTimeFormat("pt-BR", {
      timeZone: TIMEZONE,
      hour: "2-digit",
      hour12: false,
    }).format(new Date());
    return Number(str);
  } catch {
    return new Date().getHours();
  }
}

function formatBRL(value) {
  const num = Number(value) || 0;
  return num.toLocaleString("pt-BR", { style: "currency", currency: "BRL" });
}

function normalizePhone(phone) {
  return String(phone || "").replace(/\D/g, "");
}

function maskSecret(val) {
  const s = String(val || "").trim();
  if (!s) return "";
  if (s.length <= 8) return "••••••••";
  return `${s.slice(0, 4)}••••${s.slice(-4)}`;
}

/**
 * Autenticação segura com token assinado (HMAC-SHA256) para proteger dados jurídicos (LGPD).
 */
function createAuthToken() {
  const payload = Buffer.from(
    JSON.stringify({
      role: "lawyer",
      firm: "Jancieli Conhaqui Advocacia",
      iat: Date.now(),
      exp: Date.now() + 7 * 24 * 60 * 60 * 1000, // 7 dias
    })
  ).toString("base64url");
  const sig = crypto
    .createHmac("sha256", AUTH_SECRET)
    .update(payload)
    .digest("base64url");
  return `${payload}.${sig}`;
}

function verifyAuthToken(token) {
  try {
    if (!token || typeof token !== "string") return null;
    const [payload, sig] = token.split(".");
    if (!payload || !sig) return null;
    const expected = crypto
      .createHmac("sha256", AUTH_SECRET)
      .update(payload)
      .digest("base64url");
    if (sig !== expected) return null;
    const decoded = JSON.parse(
      Buffer.from(payload, "base64url").toString("utf8")
    );
    if (!decoded.exp || decoded.exp < Date.now()) return null;
    return decoded;
  } catch {
    return null;
  }
}

function requireAuth(req, res, next) {
  const authHeader = req.headers.authorization || "";
  const token = authHeader.startsWith("Bearer ") ? authHeader.slice(7).trim() : "";
  const verified = verifyAuthToken(token);
  if (!verified) {
    return res.status(401).json({
      ok: false,
      error: "Acesso não autorizado. Faça login na Central Jurídica.",
    });
  }
  req.auth = verified;
  return next();
}

/**
 * Estrutura inicial limpa do banco de dados (zero dados fictícios).
 */
function defaultAgents() {
  return [
    {
      id: "ag-sdr",
      name: "SDR de IA (Qualificador + Agendador)",
      role: "Responde novos leads no WhatsApp, qualifica área/urgência, consulta horários na agenda e envia proposta para aprovação.",
      requiresApproval: true,
      active: true,
      rule: "Qualificar área do direito, urgência e resumo; sugerir horário livre na agenda respeitando o Código de Ética da OAB e aguardar aprovação.",
    },
    {
      id: "ag-atendimento",
      name: "Atendimento & Pós-Venda IA",
      role: "Atende clientes ativos com o histórico completo na tela e faz acompanhamento pós-venda.",
      requiresApproval: true,
      active: true,
      rule: "Ler todo o histórico do cliente antes de sugerir resposta rápida e gerar acompanhamentos pós-venda para aprovação.",
    },
    {
      id: "ag-trafego",
      name: "Gestor de Tráfego IA",
      role: "Cruza cada contrato fechado com o anúncio de origem no Meta Ads e propõe cortar anúncios caros sem retorno.",
      requiresApproval: true,
      active: true,
      rule: "Cruzar vendas fechadas com anúncios; sugerir pausa de anúncios acima do custo-alvo para aprovação antes de pausar no Meta Ads.",
    },
    {
      id: "ag-social",
      name: "Social Media IA",
      role: "Cria roteiros completos de carrosséis educativos (6 slides + legenda) dentro do Provimento 205/2021 da OAB.",
      requiresApproval: true,
      active: true,
      rule: "Produzir conteúdo estritamente informativo e ético (sem mercantilização ou promessa de resultado) e submeter à aprovação.",
    },
    {
      id: "ag-financeiro",
      name: "Financeiro IA (Caixa do Dia + Cobrança)",
      role: "Consolida o caixa do dia, detecta parcelas em atraso e prepara cobranças cordiais para aprovação.",
      requiresApproval: true,
      active: true,
      rule: "Reconciliar caixa matinal, localizar clientes vencidos e enfileirar cobrança com PIX para aprovação antes do disparo.",
    },
    {
      id: "ag-pessoal",
      name: "Assistente Pessoal",
      role: "Organiza agenda e rotinas do dia e envia toda manhã no WhatsApp da Dra. Jancieli o que andou e o que espera aprovação.",
      requiresApproval: true,
      active: true,
      rule: "Consolidar resumo matinal às 08h com agenda, caixa, movimentações e pendências de aprovação.",
    },
  ];
}

function defaultDatabase() {
  return {
    firmName: "Jancieli Conhaqui Advocacia",
    lawyerName: "Dra. Jancieli Conhaqui",
    architecture: "custom",
    size: "small",
    whatsappCurrent: "business",
    strictApprovalMode: true,
    settings: {
      morningBriefHour: Number(process.env.MORNING_BRIEF_HOUR || 8),
      maxCostPerContract: Number(process.env.MAX_COST_PER_CONTRACT || 500),
      postSaleDays: 5,
      firmTrainingPrompt: "",
    },
    lastMorningAutomationDate: null,
    processedMessageIds: [],
    connections: {
      whatsappBusinessApi: {
        connected: Boolean(
          process.env.WHATSAPP_PHONE_NUMBER_ID && process.env.WHATSAPP_ACCESS_TOKEN
        ),
        label: "WhatsApp Business + Meta Cloud API",
        phoneNumberId: process.env.WHATSAPP_PHONE_NUMBER_ID || "",
        accessToken: process.env.WHATSAPP_ACCESS_TOKEN || "",
        verifyToken: process.env.WHATSAPP_VERIFY_TOKEN || "jc_advocacia_verify",
        appSecret: process.env.META_APP_SECRET || "",
        lawyerPersonalWhatsApp: process.env.LAWYER_PERSONAL_WHATSAPP || "",
        webhookUrl: "",
        lastSync:
          process.env.WHATSAPP_PHONE_NUMBER_ID && process.env.WHATSAPP_ACCESS_TOKEN
            ? "Configurado via servidor"
            : "Aguardando vínculo",
      },
      googleCalendar: {
        connected: Boolean(
          process.env.GOOGLE_CALENDAR_ID &&
            (process.env.GOOGLE_CALENDAR_ACCESS_TOKEN ||
              process.env.GOOGLE_CALENDAR_WEBHOOK_URL)
        ),
        label: "Agenda da Dra. Jancieli (Google Calendar)",
        calendarId: process.env.GOOGLE_CALENDAR_ID || "primary",
        accessToken: process.env.GOOGLE_CALENDAR_ACCESS_TOKEN || "",
        webhookUrl: process.env.GOOGLE_CALENDAR_WEBHOOK_URL || "",
        lastSync: "Aguardando vínculo",
      },
      financeiroPix: {
        connected: Boolean(process.env.PIX_KEY || process.env.FINANCE_WEBHOOK_URL),
        label: "Financeiro / Cobrança / PIX",
        endpointUrl: process.env.FINANCE_WEBHOOK_URL || "",
        pixKeyHint: process.env.PIX_KEY || "",
        apiKey: process.env.FINANCE_API_KEY || "",
        lastSync: "Aguardando vínculo",
      },
      adsMeta: {
        connected: Boolean(
          process.env.META_AD_ACCOUNT_ID && process.env.META_ADS_ACCESS_TOKEN
        ),
        label: "Meta Ads & Social Media",
        adAccountId: process.env.META_AD_ACCOUNT_ID || "",
        accessToken: process.env.META_ADS_ACCESS_TOKEN || "",
        webhookUrl: process.env.SOCIAL_WEBHOOK_URL || "",
        lastSync: "Aguardando vínculo",
      },
      openai: {
        connected: Boolean(
          process.env.ANTHROPIC_API_KEY ||
            process.env.CLAUDE_API_KEY ||
            process.env.APINEX_API_KEY ||
            process.env.GEMINI_API_KEY ||
            process.env.GROQ_API_KEY ||
            process.env.OPENAI_API_KEY
        ),
        label: "Motor de IA (Claude / APInex / Gemini / Groq / OpenAI)",
        provider:
          process.env.AI_PROVIDER ||
          (process.env.ANTHROPIC_API_KEY || process.env.CLAUDE_API_KEY
            ? "claude"
            : process.env.APINEX_API_KEY
            ? "apinex"
            : process.env.GROQ_API_KEY
            ? "groq"
            : "gemini"),
        apiKey:
          process.env.ANTHROPIC_API_KEY ||
          process.env.CLAUDE_API_KEY ||
          process.env.APINEX_API_KEY ||
          process.env.GEMINI_API_KEY ||
          process.env.GROQ_API_KEY ||
          process.env.OPENAI_API_KEY ||
          "",
        model:
          process.env.AI_MODEL ||
          process.env.OPENAI_MODEL ||
          (process.env.ANTHROPIC_API_KEY || process.env.CLAUDE_API_KEY
            ? "claude-haiku-5-5"
            : process.env.APINEX_API_KEY
            ? "free/claude-sonnet-4.6"
            : process.env.GROQ_API_KEY
            ? "llama-3.3-70b-versatile"
            : "gemini-2.5-flash"),
        lastSync:
          process.env.ANTHROPIC_API_KEY ||
          process.env.CLAUDE_API_KEY ||
          process.env.APINEX_API_KEY ||
          process.env.GEMINI_API_KEY ||
          process.env.GROQ_API_KEY ||
          process.env.OPENAI_API_KEY
            ? "Configurado via servidor"
            : "Aguardando chave API (Claude, APInex, Gemini ou Groq)",
      },
    },
    morningCashCheck: {
      done: false,
      checkedAt: null,
      date: null,
      openingBalance: 0,
      notes: "",
    },
    clients: [],
    approvals: [],
    routines: [],
    campaigns: [],
    carousels: [],
    transactions: [],
    // Guarda apenas os dossiês compactos finais (sem texto bruto de 400 páginas) para manter o Supabase leve
    processAnalyses: [],
    agents: defaultAgents(),
    activityLog: [],
  };
}

function hydrateDatabase(parsed) {
  const base = defaultDatabase();
  if (!parsed || typeof parsed !== "object") return base;
  return {
    ...base,
    ...parsed,
    settings: { ...base.settings, ...(parsed.settings || {}) },
    morningCashCheck: {
      ...base.morningCashCheck,
      ...(parsed.morningCashCheck || {}),
    },
    processedMessageIds: Array.isArray(parsed.processedMessageIds)
      ? parsed.processedMessageIds.slice(-500)
      : [],
    connections: {
      whatsappBusinessApi: {
        ...base.connections.whatsappBusinessApi,
        ...(parsed.connections?.whatsappBusinessApi || {}),
      },
      googleCalendar: {
        ...base.connections.googleCalendar,
        ...(parsed.connections?.googleCalendar || {}),
      },
      financeiroPix: {
        ...base.connections.financeiroPix,
        ...(parsed.connections?.financeiroPix || {}),
      },
      adsMeta: {
        ...base.connections.adsMeta,
        ...(parsed.connections?.adsMeta || {}),
      },
      openai: {
        ...base.connections.openai,
        ...(parsed.connections?.openai || {}),
      },
    },
    clients: Array.isArray(parsed.clients) ? parsed.clients : [],
    approvals: Array.isArray(parsed.approvals) ? parsed.approvals : [],
    routines: Array.isArray(parsed.routines) ? parsed.routines : [],
    campaigns: Array.isArray(parsed.campaigns) ? parsed.campaigns : [],
    carousels: Array.isArray(parsed.carousels) ? parsed.carousels : [],
    transactions: Array.isArray(parsed.transactions) ? parsed.transactions : [],
    processAnalyses: Array.isArray(parsed.processAnalyses)
      ? parsed.processAnalyses.slice(0, 40)
      : [],
    agents:
      Array.isArray(parsed.agents) && parsed.agents.length > 0
        ? parsed.agents
        : base.agents,
    activityLog: Array.isArray(parsed.activityLog) ? parsed.activityLog : [],
  };
}

/**
 * Valida se os campos obrigatórios de cada integração foram realmente preenchidos.
 */
function hasRequiredConnectionFields(key, conn = {}) {
  if (key === "whatsappBusinessApi") {
    return Boolean(
      String(conn.phoneNumberId || "").trim() &&
        String(conn.accessToken || process.env.WHATSAPP_ACCESS_TOKEN || "").trim() &&
        String(conn.verifyToken || "").trim()
    );
  }
  if (key === "openai") {
    return Boolean(
      String(
        conn.apiKey ||
          process.env.ANTHROPIC_API_KEY ||
          process.env.CLAUDE_API_KEY ||
          process.env.APINEX_API_KEY ||
          process.env.GEMINI_API_KEY ||
          process.env.GROQ_API_KEY ||
          process.env.OPENAI_API_KEY ||
          ""
      ).trim() && String(conn.model || "").trim()
    );
  }
  if (key === "googleCalendar") {
    return Boolean(
      String(conn.calendarId || "").trim() &&
        (String(
          conn.accessToken || process.env.GOOGLE_CALENDAR_ACCESS_TOKEN || ""
        ).trim() ||
          String(
            conn.webhookUrl || process.env.GOOGLE_CALENDAR_WEBHOOK_URL || ""
          ).trim())
    );
  }
  if (key === "adsMeta") {
    return Boolean(
      String(conn.adAccountId || "").trim() &&
        String(conn.accessToken || process.env.META_ADS_ACCESS_TOKEN || "").trim()
    );
  }
  if (key === "financeiroPix") {
    return Boolean(
      String(conn.pixKeyHint || process.env.PIX_KEY || "").trim() ||
        String(conn.endpointUrl || process.env.FINANCE_WEBHOOK_URL || "").trim()
    );
  }
  return false;
}

/**
 * Camada de Persistência Híbrida (Memória + Supabase Cloud + Backup JSON local).
 */
let memoryDb = null;
let supabaseSynced = false;
let supabaseLastError = "";
let saveQueue = Promise.resolve();

function writeLocalBackup(db) {
  try {
    const tmpFile = `${DATA_FILE}.tmp`;
    fs.writeFileSync(tmpFile, JSON.stringify(db, null, 2), "utf8");
    fs.renameSync(tmpFile, DATA_FILE);
  } catch (err) {
    console.warn("Aviso ao salvar backup JSON local:", err?.message || err);
  }
}

function readLocalBackup() {
  try {
    if (!fs.existsSync(DATA_FILE)) return null;
    const raw = fs.readFileSync(DATA_FILE, "utf8");
    return hydrateDatabase(JSON.parse(raw));
  } catch {
    return null;
  }
}

async function fetchStateFromSupabase() {
  if (!isSupabaseConfigured()) return null;
  if (!/^https?:\/\//i.test(SUPABASE_URL)) {
    supabaseLastError =
      "SUPABASE_URL inválida: cole a URL https://xxxx.supabase.co (e não a chave sb_publishable_)";
    return null;
  }
  try {
    const url = `${SUPABASE_URL}/rest/v1/${encodeURIComponent(
      SUPABASE_TABLE
    )}?id=eq.${encodeURIComponent(SUPABASE_ROW_ID)}&select=data`;
    const resp = await fetch(url, {
      headers: buildSupabaseHeaders(),
    });
    if (!resp.ok) {
      const errTxt = await resp.text().catch(() => "");
      supabaseLastError = `HTTP ${resp.status}: ${errTxt.slice(0, 160)}`;
      console.error("Erro ao ler Supabase:", supabaseLastError);
      return null;
    }
    const rows = await resp.json();
    supabaseSynced = true;
    supabaseLastError = "";
    if (Array.isArray(rows) && rows.length > 0 && rows[0]?.data) {
      return hydrateDatabase(rows[0].data);
    }
    return "EMPTY";
  } catch (err) {
    supabaseLastError = err?.message || "Erro de rede Supabase";
    console.error("Erro de rede ao ler Supabase:", supabaseLastError);
    return null;
  }
}

async function pushStateToSupabase(snapshotObj) {
  if (!isSupabaseConfigured()) return false;
  if (!/^https?:\/\//i.test(SUPABASE_URL)) {
    supabaseLastError =
      "SUPABASE_URL inválida: cole a URL https://xxxx.supabase.co (e não a chave sb_publishable_)";
    return false;
  }
  try {
    const url = `${SUPABASE_URL}/rest/v1/${encodeURIComponent(
      SUPABASE_TABLE
    )}`;
    const resp = await fetch(url, {
      method: "POST",
      headers: buildSupabaseHeaders({
        "Content-Type": "application/json",
        Prefer: "resolution=merge-duplicates,return=minimal",
      }),
      body: JSON.stringify({
        id: SUPABASE_ROW_ID,
        data: snapshotObj,
        updated_at: new Date().toISOString(),
      }),
    });
    if (!resp.ok) {
      const errTxt = await resp.text().catch(() => "");
      supabaseLastError = `HTTP ${resp.status}: ${errTxt.slice(0, 160)}`;
      console.error("Erro ao salvar no Supabase:", supabaseLastError);
      return false;
    }
    supabaseSynced = true;
    supabaseLastError = "";
    return true;
  } catch (err) {
    supabaseLastError = err?.message || "Erro de rede ao gravar Supabase";
    console.error("Erro de rede ao salvar no Supabase:", supabaseLastError);
    return false;
  }
}

async function initDatabase() {
  if (isSupabaseConfigured()) {
    const remote = await fetchStateFromSupabase();
    if (remote && remote !== "EMPTY") {
      for (const key of Object.keys(remote.connections || {})) {
        if (
          remote.connections[key]?.connected &&
          !hasRequiredConnectionFields(key, remote.connections[key])
        ) {
          remote.connections[key].connected = false;
          remote.connections[key].lastSync = "Aguardando vínculo";
        }
      }
      memoryDb = remote;
      writeLocalBackup(memoryDb);
      console.log("Banco de dados carregado do Supabase Cloud com sucesso.");
      return memoryDb;
    }
    if (remote === "EMPTY") {
      const initial = readLocalBackup() || defaultDatabase();
      memoryDb = initial;
      writeLocalBackup(initial);
      await pushStateToSupabase(initial);
      console.log("Banco inicializado no Supabase Cloud.");
      return memoryDb;
    }
  }

  const local = readLocalBackup();
  if (local) {
    memoryDb = local;
    return memoryDb;
  }

  const fresh = defaultDatabase();
  memoryDb = fresh;
  writeLocalBackup(fresh);
  return memoryDb;
}

function loadDatabase() {
  if (!memoryDb) {
    memoryDb = readLocalBackup() || defaultDatabase();
  }
  return memoryDb;
}

function saveDatabase(db) {
  memoryDb = db;
  writeLocalBackup(db);
  if (isSupabaseConfigured()) {
    const snapshot = JSON.parse(JSON.stringify(db));
    saveQueue = saveQueue
      .then(() => pushStateToSupabase(snapshot))
      .catch((err) => console.error("Fila Supabase erro:", err));
  }
}

/**
 * Remove segredos em texto puro ao enviar o estado para o navegador.
 */
function sanitizeStateForClient(db) {
  return {
    ...db,
    processedMessageIds: undefined,
    connections: {
      whatsappBusinessApi: {
        ...db.connections.whatsappBusinessApi,
        hasAccessToken: Boolean(
          db.connections.whatsappBusinessApi.accessToken ||
            process.env.WHATSAPP_ACCESS_TOKEN
        ),
        accessToken: maskSecret(db.connections.whatsappBusinessApi.accessToken),
        hasAppSecret: Boolean(
          db.connections.whatsappBusinessApi.appSecret ||
            process.env.META_APP_SECRET
        ),
        appSecret: maskSecret(db.connections.whatsappBusinessApi.appSecret),
      },
      googleCalendar: {
        ...db.connections.googleCalendar,
        hasAccessToken: Boolean(
          db.connections.googleCalendar.accessToken ||
            process.env.GOOGLE_CALENDAR_ACCESS_TOKEN
        ),
        accessToken: maskSecret(db.connections.googleCalendar.accessToken),
      },
      financeiroPix: {
        ...db.connections.financeiroPix,
        hasApiKey: Boolean(
          db.connections.financeiroPix.apiKey || process.env.FINANCE_API_KEY
        ),
        apiKey: maskSecret(db.connections.financeiroPix.apiKey),
      },
      adsMeta: {
        ...db.connections.adsMeta,
        hasAccessToken: Boolean(
          db.connections.adsMeta.accessToken || process.env.META_ADS_ACCESS_TOKEN
        ),
        accessToken: maskSecret(db.connections.adsMeta.accessToken),
      },
      openai: {
        ...db.connections.openai,
        hasApiKey: Boolean(
          db.connections.openai.apiKey ||
            process.env.ANTHROPIC_API_KEY ||
            process.env.CLAUDE_API_KEY ||
            process.env.APINEX_API_KEY ||
            process.env.GEMINI_API_KEY ||
            process.env.GROQ_API_KEY ||
            process.env.OPENAI_API_KEY
        ),
        apiKey: maskSecret(db.connections.openai.apiKey),
      },
    },
  };
}

function addLog(db, text) {
  const timeNow = nowTimeLabel();
  if (
    db.activityLog[0] &&
    db.activityLog[0].text === text &&
    db.activityLog[0].time === timeNow
  ) {
    return;
  }
  db.activityLog.unshift({
    id: `log-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
    time: timeNow,
    date: todayIsoBrazil(),
    text,
  });
  if (db.activityLog.length > 200) {
    db.activityLog = db.activityLog.slice(0, 200);
  }
}

function getEffectiveConfig(db) {
  const rawModel =
    db.connections.openai.model ||
    process.env.AI_MODEL ||
    process.env.OPENAI_MODEL ||
    "claude-haiku-5-5";
  const normalizedModel =
    rawModel === "gemini-3.5-flash-lite" ? "gemini-2.5-flash" : rawModel;

  const effectiveKey =
    db.connections.openai.apiKey ||
    process.env.ANTHROPIC_API_KEY ||
    process.env.CLAUDE_API_KEY ||
    process.env.APINEX_API_KEY ||
    process.env.GEMINI_API_KEY ||
    process.env.GROQ_API_KEY ||
    process.env.OPENAI_API_KEY ||
    "";

  const selectedProvider = db.connections.openai.provider || process.env.AI_PROVIDER || "";

  const resolvedProvider = (() => {
    if (effectiveKey.startsWith("sk-ant-")) return "claude";
    if (effectiveKey.startsWith("sk-apx-")) return "apinex";
    if (effectiveKey.startsWith("AIza")) return "gemini";
    if (effectiveKey.startsWith("gsk_")) return "groq";
    if (selectedProvider === "apinex") return "apinex";
    if (effectiveKey.startsWith("sk-")) return "openai";
    return selectedProvider || "claude";
  })();

  return {
    whatsappPhoneId:
      db.connections.whatsappBusinessApi.phoneNumberId ||
      process.env.WHATSAPP_PHONE_NUMBER_ID ||
      "",
    whatsappToken:
      db.connections.whatsappBusinessApi.accessToken ||
      process.env.WHATSAPP_ACCESS_TOKEN ||
      "",
    whatsappVerifyToken:
      db.connections.whatsappBusinessApi.verifyToken ||
      process.env.WHATSAPP_VERIFY_TOKEN ||
      "jc_advocacia_verify",
    metaAppSecret:
      db.connections.whatsappBusinessApi.appSecret ||
      process.env.META_APP_SECRET ||
      "",
    lawyerPersonalWhatsApp:
      db.connections.whatsappBusinessApi.lawyerPersonalWhatsApp ||
      process.env.LAWYER_PERSONAL_WHATSAPP ||
      "",
    calendarId:
      db.connections.googleCalendar.calendarId ||
      process.env.GOOGLE_CALENDAR_ID ||
      "primary",
    calendarToken:
      db.connections.googleCalendar.accessToken ||
      process.env.GOOGLE_CALENDAR_ACCESS_TOKEN ||
      "",
    calendarWebhookUrl:
      db.connections.googleCalendar.webhookUrl ||
      process.env.GOOGLE_CALENDAR_WEBHOOK_URL ||
      "",
    metaAdAccountId:
      db.connections.adsMeta.adAccountId || process.env.META_AD_ACCOUNT_ID || "",
    metaAdsToken:
      db.connections.adsMeta.accessToken ||
      process.env.META_ADS_ACCESS_TOKEN ||
      "",
    socialWebhookUrl:
      db.connections.adsMeta.webhookUrl || process.env.SOCIAL_WEBHOOK_URL || "",
    pixKey: db.connections.financeiroPix.pixKeyHint || process.env.PIX_KEY || "",
    financeWebhookUrl:
      db.connections.financeiroPix.endpointUrl ||
      process.env.FINANCE_WEBHOOK_URL ||
      "",
    aiProvider: resolvedProvider,
    aiApiKey: effectiveKey,
    aiModel: normalizedModel,
  };
}

/**
 * Executa um teste real de geração de texto no provedor e modelo configurados.
 */
async function testAiProviderGeneration(cfg) {
  const provider = cfg.aiProvider;
  const apiKey = cfg.aiApiKey;

  if (provider === "claude") {
    const modelName = cfg.aiModel || "claude-haiku-5-5";
    const payload = {
      model: modelName,
      max_tokens: 16,
      messages: [{ role: "user", content: "Responda apenas: OK" }],
    };
    if (!modelName.includes("haiku-5-5")) {
      payload.temperature = 0;
    }
    const resp = await fetch("https://api.anthropic.com/v1/messages", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-api-key": apiKey,
        "anthropic-version": "2023-06-01",
      },
      body: JSON.stringify(payload),
    });
    const data = await resp.json().catch(() => ({}));
    if (resp.ok) {
      return {
        ok: true,
        provider: "claude",
        model: modelName,
        label: `Claude OK (${modelName})`,
        message: `Claude (Anthropic) conectado e testado com sucesso no modelo ${modelName}!`,
      };
    }
    return {
      ok: false,
      message: `Anthropic Claude recusou (${resp.status}): ${
        data?.error?.message || "Verifique sua chave, nome do modelo ou créditos."
      }`,
    };
  }

  if (provider === "gemini") {
    const modelName = cfg.aiModel || "gemini-2.5-flash";
    const url = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(
      modelName
    )}:generateContent?key=${encodeURIComponent(apiKey)}`;
    const resp = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        contents: [{ role: "user", parts: [{ text: "Responda apenas: OK" }] }],
        generationConfig: { maxOutputTokens: 12 },
      }),
    });
    const data = await resp.json().catch(() => ({}));
    if (resp.ok) {
      return {
        ok: true,
        provider: "gemini",
        model: modelName,
        label: `Gemini OK (${modelName})`,
        message: `Google Gemini conectado e testado com sucesso no modelo ${modelName}!`,
      };
    }
    return {
      ok: false,
      message: `Google Gemini recusou (${resp.status}): ${
        data?.error?.message || "Verifique a chave ou o nome do modelo (ex.: gemini-2.5-flash)."
      }`,
    };
  }

  const isApinex = provider === "apinex";
  const isGroq = provider === "groq";
  const endpoint = isApinex
    ? "https://api.apinex.bond/v1/chat/completions"
    : isGroq
    ? "https://api.groq.com/openai/v1/chat/completions"
    : "https://api.openai.com/v1/chat/completions";
  const providerLabel = isApinex ? "APInex" : isGroq ? "Groq" : "OpenAI";
  const modelName =
    cfg.aiModel ||
    (isApinex
      ? "free/claude-sonnet-4.6"
      : isGroq
      ? "llama-3.3-70b-versatile"
      : "gpt-4o-mini");

  const resp = await fetch(endpoint, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${apiKey}`,
    },
    body: JSON.stringify({
      model: modelName,
      max_tokens: 16,
      messages: [{ role: "user", content: "Responda apenas: OK" }],
    }),
  });
  const data = await resp.json().catch(() => ({}));
  if (resp.ok) {
    return {
      ok: true,
      provider,
      model: modelName,
      label: `${providerLabel} OK (${modelName})`,
      message: `${providerLabel} conectado e testado com sucesso no modelo ${modelName}!`,
    };
  }
  const extraHint = isApinex
    ? " (Confirme se clicou no Check-in Diário hoje no painel apinex.bond ou teste o modelo free/gpt-6-luna.)"
    : "";
  return {
    ok: false,
    message: `${providerLabel} recusou (${resp.status}): ${
      data?.error?.message || "Modelo indisponível ou chave inválida."
    }${extraHint}`,
  };
}

/**
 * Chamada detalhada de IA retornando texto + contagem real de tokens + status de retry (429/503).
 */
async function callAiWithUsage(
  db,
  { systemPrompt, userPrompt, temperature = 0.35, maxTokens = 1500 }
) {
  const cfg = getEffectiveConfig(db);
  if (!cfg.aiApiKey) {
    return {
      ok: false,
      status: 400,
      retryable: false,
      error:
        "Nenhuma chave de IA vinculada. Abra 'Vincular Contas -> 2. Motor de IA' para configurar.",
      provider: cfg.aiProvider,
      model: cfg.aiModel,
    };
  }

  const customTraining = String(db.settings?.firmTrainingPrompt || "").trim();
  const enrichedSystemPrompt = customTraining
    ? `${systemPrompt}\n\nDIRETRIZES E TREINAMENTO PERSONALIZADO DO ESCRITÓRIO (DRA. JANCIELI):\n${customTraining}`
    : systemPrompt;

  const estIn = Math.ceil((enrichedSystemPrompt.length + userPrompt.length) / 4);

  try {
    // 1. Provedor Anthropic Claude
    if (cfg.aiProvider === "claude") {
      const modelId = cfg.aiModel || "claude-haiku-5-5";
      const payload = {
        model: modelId,
        max_tokens: maxTokens,
        system: enrichedSystemPrompt,
        messages: [{ role: "user", content: userPrompt }],
      };
      if (!modelId.includes("haiku-5-5")) {
        payload.temperature = temperature;
      }

      const resp = await fetch("https://api.anthropic.com/v1/messages", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-api-key": cfg.aiApiKey,
          "anthropic-version": "2023-06-01",
        },
        body: JSON.stringify(payload),
      });
      const data = await resp.json().catch(() => ({}));
      if (!resp.ok) {
        const reason = data?.error?.message || `HTTP ${resp.status}`;
        return {
          ok: false,
          status: resp.status,
          retryable: resp.status === 429 || resp.status >= 500,
          error: `Claude (${modelId}): ${reason}`,
          provider: "claude",
          model: modelId,
        };
      }
      const textBlock = Array.isArray(data?.content)
        ? data.content.find((b) => b.type === "text" && b.text)
        : null;
      const text = textBlock?.text?.trim() || "";
      return {
        ok: Boolean(text),
        text,
        provider: "claude",
        model: modelId,
        inputTokens: Number(data?.usage?.input_tokens || estIn),
        outputTokens: Number(
          data?.usage?.output_tokens || Math.ceil(text.length / 4)
        ),
      };
    }

    // 2. Provedor Google Gemini
    if (cfg.aiProvider === "gemini") {
      const primaryModel = cfg.aiModel || "gemini-2.5-flash";
      const candidates =
        primaryModel === "gemini-2.5-flash"
          ? ["gemini-2.5-flash", "gemini-2.5-flash-lite"]
          : [primaryModel, "gemini-2.5-flash"];

      let lastStatus = 500;
      let lastReason = "";
      for (const modelId of candidates) {
        const url = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(
          modelId
        )}:generateContent?key=${encodeURIComponent(cfg.aiApiKey)}`;
        const resp = await fetch(url, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            systemInstruction: { parts: [{ text: enrichedSystemPrompt }] },
            contents: [{ role: "user", parts: [{ text: userPrompt }] }],
            generationConfig: { temperature, maxOutputTokens: maxTokens },
          }),
        });
        const data = await resp.json().catch(() => ({}));
        if (resp.ok) {
          const text = data?.candidates?.[0]?.content?.parts?.[0]?.text?.trim() || "";
          if (text) {
            return {
              ok: true,
              text,
              provider: "gemini",
              model: modelId,
              inputTokens: Number(
                data?.usageMetadata?.promptTokenCount || estIn
              ),
              outputTokens: Number(
                data?.usageMetadata?.candidatesTokenCount ||
                  Math.ceil(text.length / 4)
              ),
            };
          }
        } else {
          lastStatus = resp.status;
          lastReason = data?.error?.message || `HTTP ${resp.status}`;
        }
      }
      return {
        ok: false,
        status: lastStatus,
        retryable: lastStatus === 429 || lastStatus >= 500,
        error: `Gemini: ${lastReason || "falha na resposta"}`,
        provider: "gemini",
        model: primaryModel,
      };
    }

    // 3. Provedor APInex, Groq ou OpenAI
    const endpoint =
      cfg.aiProvider === "apinex"
        ? "https://api.apinex.bond/v1/chat/completions"
        : cfg.aiProvider === "groq"
        ? "https://api.groq.com/openai/v1/chat/completions"
        : "https://api.openai.com/v1/chat/completions";
    const defaultModel =
      cfg.aiProvider === "apinex"
        ? "free/claude-sonnet-4.6"
        : cfg.aiProvider === "groq"
        ? "llama-3.3-70b-versatile"
        : "gpt-4o-mini";

    const primaryModel = cfg.aiModel || defaultModel;
    const candidateModels =
      cfg.aiProvider === "apinex" && primaryModel !== "free/gpt-6-luna"
        ? [primaryModel, "free/gpt-6-luna"]
        : [primaryModel];

    let lastStatus = 500;
    let lastReason = "";
    for (const modelId of candidateModels) {
      const resp = await fetch(endpoint, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${cfg.aiApiKey}`,
        },
        body: JSON.stringify({
          model: modelId,
          temperature,
          max_tokens: maxTokens,
          messages: [
            { role: "system", content: enrichedSystemPrompt },
            { role: "user", content: userPrompt },
          ],
        }),
      });
      const data = await resp.json().catch(() => ({}));
      if (resp.ok) {
        const text = data?.choices?.[0]?.message?.content?.trim() || "";
        if (text) {
          return {
            ok: true,
            text,
            provider: cfg.aiProvider,
            model: modelId,
            inputTokens: Number(data?.usage?.prompt_tokens || estIn),
            outputTokens: Number(
              data?.usage?.completion_tokens || Math.ceil(text.length / 4)
            ),
          };
        }
      } else {
        lastStatus = resp.status;
        lastReason = data?.error?.message || `HTTP ${resp.status}`;
      }
    }

    return {
      ok: false,
      status: lastStatus,
      retryable: lastStatus === 429 || lastStatus >= 500,
      error: `${cfg.aiProvider.toUpperCase()}: ${
        lastReason || "limite atingido ou check-in pendente"
      }`,
      provider: cfg.aiProvider,
      model: primaryModel,
    };
  } catch (err) {
    return {
      ok: false,
      status: 503,
      retryable: true,
      error: `Erro de rede (${cfg.aiProvider}): ${err?.message || "timeout"}`,
      provider: cfg.aiProvider,
      model: cfg.aiModel,
    };
  }
}

/**
 * Wrapper compatível para os 6 agentes operacionais (registra aviso em O Que Andou se falhar).
 */
async function callOpenAI(
  db,
  { systemPrompt, userPrompt, temperature = 0.35, maxTokens = 1500 }
) {
  const cfg = getEffectiveConfig(db);
  if (!cfg.aiApiKey) return null;

  const result = await callAiWithUsage(db, {
    systemPrompt,
    userPrompt,
    temperature,
    maxTokens,
  });
  if (result.ok && result.text) return result.text;

  console.error("IA aviso:", result.error);
  addLog(
    db,
    `Aviso IA (${result.error || cfg.aiProvider}). Resposta padrão utilizada.`
  );
  return null;
}

/**
 * Envio real de mensagem via WhatsApp Business Cloud API (Meta).
 */
async function sendWhatsAppMessage(db, { toPhone, text }) {
  const cfg = getEffectiveConfig(db);
  const digits = normalizePhone(toPhone);
  if (!digits) {
    return { sent: false, reason: "Telefone de destino não informado." };
  }
  if (!cfg.whatsappToken || !cfg.whatsappPhoneId) {
    return {
      sent: false,
      reason:
        "Credenciais da Meta Cloud API (Phone Number ID + Access Token) ainda não vinculadas.",
    };
  }

  try {
    const url = `https://graph.facebook.com/v21.0/${cfg.whatsappPhoneId}/messages`;
    const resp = await fetch(url, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${cfg.whatsappToken}`,
      },
      body: JSON.stringify({
        messaging_product: "whatsapp",
        recipient_type: "individual",
        to: digits,
        type: "text",
        text: { preview_url: false, body: text },
      }),
    });
    const body = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      return {
        sent: false,
        reason: `Meta API (${resp.status}): ${body?.error?.message || JSON.stringify(body)}`,
      };
    }
    return { sent: true, messageId: body?.messages?.[0]?.id || "enviado" };
  } catch (err) {
    return { sent: false, reason: err?.message || "Erro de rede ao enviar WhatsApp." };
  }
}

/**
 * Conector real do Google Calendar.
 */
async function suggestCalendarSlot(db) {
  const cfg = getEffectiveConfig(db);

  const candidate = new Date();
  candidate.setDate(candidate.getDate() + 1);
  if (candidate.getDay() === 0) candidate.setDate(candidate.getDate() + 1);
  if (candidate.getDay() === 6) candidate.setDate(candidate.getDate() + 2);
  const dateIso = candidate.toISOString().slice(0, 10);
  let startIso = `${dateIso}T10:00:00-03:00`;
  let endIso = `${dateIso}T10:45:00-03:00`;
  let label = `${dateIso.split("-").reverse().join("/")} às 10:00`;

  if (cfg.calendarToken && cfg.calendarId) {
    try {
      const timeMin = encodeURIComponent(`${dateIso}T08:00:00-03:00`);
      const timeMax = encodeURIComponent(`${dateIso}T18:00:00-03:00`);
      const url = `https://www.googleapis.com/calendar/v3/calendars/${encodeURIComponent(
        cfg.calendarId
      )}/events?timeMin=${timeMin}&timeMax=${timeMax}&singleEvents=true&orderBy=startTime`;
      const resp = await fetch(url, {
        headers: { Authorization: `Bearer ${cfg.calendarToken}` },
      });
      if (resp.ok) {
        const data = await resp.json();
        const busyStarts = (data.items || []).map((ev) => ev.start?.dateTime || "");
        const slots = ["09:30", "10:30", "14:00", "15:30", "16:30"];
        for (const hhmm of slots) {
          const check = `${dateIso}T${hhmm}`;
          const conflict = busyStarts.some((b) => b.startsWith(check));
          if (!conflict) {
            const [h, m] = hhmm.split(":").map(Number);
            const endMin = h * 60 + m + 45;
            const endH = String(Math.floor(endMin / 60)).padStart(2, "0");
            const endM = String(endMin % 60).padStart(2, "0");
            startIso = `${dateIso}T${hhmm}:00-03:00`;
            endIso = `${dateIso}T${endH}:${endM}:00-03:00`;
            label = `${dateIso.split("-").reverse().join("/")} às ${hhmm} (Livre no Google Calendar)`;
            break;
          }
        }
      }
    } catch (err) {
      console.warn("Aviso ao consultar Google Calendar:", err?.message || err);
    }
  }

  return { label, startIso, endIso };
}

async function createCalendarEvent(db, { summary, description, startIso, endIso }) {
  const cfg = getEffectiveConfig(db);

  if (cfg.calendarToken && cfg.calendarId && startIso && endIso) {
    try {
      const url = `https://www.googleapis.com/calendar/v3/calendars/${encodeURIComponent(
        cfg.calendarId
      )}/events`;
      const resp = await fetch(url, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${cfg.calendarToken}`,
        },
        body: JSON.stringify({
          summary,
          description,
          start: { dateTime: startIso, timeZone: TIMEZONE },
          end: { dateTime: endIso, timeZone: TIMEZONE },
        }),
      });
      const body = await resp.json().catch(() => ({}));
      if (resp.ok) {
        return { created: true, eventId: body.id, link: body.htmlLink || "" };
      }
      return {
        created: false,
        reason: `Google Calendar (${resp.status}): ${body?.error?.message || "Erro"}`,
      };
    } catch (err) {
      return { created: false, reason: err?.message || "Erro Google Calendar." };
    }
  }

  if (cfg.calendarWebhookUrl) {
    try {
      const resp = await fetch(cfg.calendarWebhookUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ summary, description, startIso, endIso }),
      });
      return {
        created: resp.ok,
        reason: resp.ok ? "Enviado ao webhook de agenda." : `Webhook HTTP ${resp.status}`,
      };
    } catch (err) {
      return { created: false, reason: err?.message || "Erro no webhook de agenda." };
    }
  }

  return {
    created: false,
    reason: "Agenda registrada internamente (vincule Google Calendar para criar evento automático).",
  };
}

/**
 * Conector real do Meta Ads.
 */
async function fetchMetaAdsCampaigns(db) {
  const cfg = getEffectiveConfig(db);
  if (!cfg.metaAdAccountId || !cfg.metaAdsToken) {
    return {
      synced: false,
      reason: "Ad Account ID ou Access Token do Meta Ads não vinculado.",
      items: [],
    };
  }

  try {
    const acct = cfg.metaAdAccountId.startsWith("act_")
      ? cfg.metaAdAccountId
      : `act_${cfg.metaAdAccountId}`;
    const url = `https://graph.facebook.com/v21.0/${acct}/insights?level=ad&fields=ad_id,ad_name,campaign_name,spend,actions&date_preset=last_30d&access_token=${encodeURIComponent(
      cfg.metaAdsToken
    )}`;
    const resp = await fetch(url);
    const body = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      return {
        synced: false,
        reason: `Meta Ads (${resp.status}): ${body?.error?.message || "Erro"}`,
        items: [],
      };
    }
    const items = (body.data || []).map((row) => {
      const actions = Array.isArray(row.actions) ? row.actions : [];
      const leadAction = actions.find((a) =>
        [
          "onsite_conversion.messaging_conversation_started_7d",
          "lead",
          "onsite_conversion.lead_grouped",
        ].includes(a.action_type)
      );
      return {
        externalAdId: row.ad_id || "",
        adName: row.ad_name || row.campaign_name || "Anúncio Meta Ads",
        spend: Number(row.spend || 0),
        leads: Number(leadAction?.value || 0),
      };
    });
    return { synced: true, items };
  } catch (err) {
    return { synced: false, reason: err?.message || "Erro de rede Meta Ads.", items: [] };
  }
}

async function pauseMetaAd(db, externalAdId) {
  const cfg = getEffectiveConfig(db);
  if (!externalAdId || !cfg.metaAdsToken) {
    return {
      paused: false,
      reason: "Pausa registrada no painel (vincule Meta Ads Token + Ad ID para pausar direto na Meta).",
    };
  }
  try {
    const url = `https://graph.facebook.com/v21.0/${encodeURIComponent(externalAdId)}`;
    const resp = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ status: "PAUSED", access_token: cfg.metaAdsToken }),
    });
    const body = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      return { paused: false, reason: `Meta Ads (${resp.status}): ${body?.error?.message || "Erro"}` };
    }
    return { paused: true };
  } catch (err) {
    return { paused: false, reason: err?.message || "Erro ao pausar anúncio." };
  }
}

/* ============================================================================
   AGENTE 1: SDR DE IA (QUALIFICADOR + AGENDADOR)
============================================================================ */
async function runSdrAgent(db, { messageText, phone, contactName, history }) {
  const cleanText = String(messageText || "").trim();
  const lower = cleanText.toLowerCase();

  let area = "Direito Cível / Contratos";
  if (/(trabalh|demiss|hora extra|rescis|fgts|clt|carteira)/.test(lower)) {
    area = "Direito Trabalhista";
  } else if (/(pens[aã]o|guarda|div[oó]rcio|fam[ií]lia|invent[aá]rio|alimentos)/.test(lower)) {
    area = "Direito de Família";
  } else if (/(inss|aposent|benef[ií]cio|aux[ií]lio|bpc|loas)/.test(lower)) {
    area = "Direito Previdenciário";
  } else if (/(empresa|contrato|societ|cobran[çc]a|consumidor)/.test(lower)) {
    area = "Direito Cível / Contratos";
  }

  const urgency = /(urgente|audi[eê]ncia|intima[çc][aã]o|prazo|hoje|amanh[aã]|bloqueio)/.test(lower)
    ? "Alta"
    : "Normal";

  const slot = await suggestCalendarSlot(db);
  const sdrRule =
    db.agents.find((a) => a.id === "ag-sdr")?.rule ||
    "Qualificar área, urgência e sugerir horário na agenda dentro da ética da OAB.";

  const aiReply = await callOpenAI(db, {
    systemPrompt: `Você é o SDR de IA do escritório Jancieli Conhaqui Advocacia (Dra. Jancieli Conhaqui).
Regra operacional: ${sdrRule}
Normas obrigatórias: Respeite o Código de Ética da OAB (nunca prometa resultado, não dê parecer jurídico definitivo pelo WhatsApp, seja cordial, claro e objetivo).
Sugira o horário de triagem disponível: ${slot.label}.`,
    userPrompt: `Lead: ${contactName} (${phone}). Área identificada: ${area}. Urgência: ${urgency}.
Histórico: ${JSON.stringify((history || []).slice(-5))}
Mensagem atual: ${cleanText}`,
  });

  const draftReply =
    aiReply ||
    `Olá ${contactName || "tudo bem?"}, aqui é da equipe da Dra. Jancieli Conhaqui Advocacia. Recebi seu contato sobre ${area}. Para analisarmos sua situação com atenção, temos disponibilidade para triagem em ${slot.label}. Esse horário funciona para você?`;

  return { area, urgency, slot, draftReply };
}

/* ============================================================================
   AGENTE 2: ATENDIMENTO & PÓS-VENDA IA (COM HISTÓRICO COMPLETO NA TELA)
============================================================================ */
async function runAtendimentoAgent(db, { client, messageText }) {
  const rule =
    db.agents.find((a) => a.id === "ag-atendimento")?.rule ||
    "Responder clientes ativos com base no histórico completo e ética da OAB.";

  const aiReply = await callOpenAI(db, {
    systemPrompt: `Você é o Atendente de IA da Jancieli Conhaqui Advocacia.
Regra: ${rule}
Você tem acesso ao histórico completo do cliente abaixo. Responda de forma acolhedora, precisa e curta, sem inventar movimentações processuais que não estejam no histórico.`,
    userPrompt: `Cliente: ${client.name} | Área: ${client.area} | Etapa: ${client.stage}
Histórico completo: ${JSON.stringify(client.history.slice(-15))}
Última mensagem do cliente: ${messageText}`,
  });

  return (
    aiReply ||
    `Olá ${client.name}, tudo bem? Recebemos sua mensagem aqui na Jancieli Conhaqui Advocacia. Já consultei seu histórico conosco (${client.area} — ${client.stage}) e a Dra. Jancieli já está verificando os detalhes para te retornar com precisão.`
  );
}

/* ============================================================================
   AGENTE 3: GESTOR DE TRÁFEGO IA (CRUZA VENDA x ANÚNCIO E CORTA O QUE ESTÁ CARO)
============================================================================ */
async function runTrafficManagerAgent(db) {
  const syncResult = await fetchMetaAdsCampaigns(db);
  const maxCost = Number(db.settings?.maxCostPerContract || 500);

  if (syncResult.synced) {
    for (const metaAd of syncResult.items) {
      const existing = db.campaigns.find(
        (c) =>
          (metaAd.externalAdId && c.externalAdId === metaAd.externalAdId) ||
          c.adName.toLowerCase() === metaAd.adName.toLowerCase()
      );
      if (existing) {
        existing.spend = metaAd.spend;
        existing.leads = Math.max(existing.leads, metaAd.leads);
        existing.externalAdId = metaAd.externalAdId || existing.externalAdId;
      } else {
        db.campaigns.unshift({
          id: `cmp-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
          externalAdId: metaAd.externalAdId,
          adName: metaAd.adName,
          platform: "Meta Ads",
          spend: metaAd.spend,
          leads: metaAd.leads,
          closedDeals: 0,
          revenueGenerated: 0,
          status: "Ativo",
        });
      }
    }
  }

  let queuedCuts = 0;

  for (const cmp of db.campaigns) {
    const matchedClients = db.clients.filter(
      (c) =>
        c.adSource &&
        c.adSource.toLowerCase().includes(cmp.adName.toLowerCase()) &&
        /fechado|cliente ativo|contrato/i.test(c.stage || "")
    );
    if (matchedClients.length > 0) {
      cmp.closedDeals = Math.max(cmp.closedDeals || 0, matchedClients.length);
      const summedRev = matchedClients.reduce(
        (acc, c) => acc + Number(c.dealValue || 0),
        0
      );
      if (summedRev > 0) cmp.revenueGenerated = summedRev;
    }

    const costPerContract =
      cmp.closedDeals > 0 ? cmp.spend / cmp.closedDeals : cmp.spend;
    const isExpensive =
      (cmp.closedDeals === 0 && cmp.spend >= maxCost) ||
      (cmp.closedDeals > 0 && costPerContract > maxCost * 1.5);

    const alreadyPausedOrQueued =
      /pausado/i.test(cmp.status || "") ||
      db.approvals.some(
        (a) => a.campaignId === cmp.id && a.status === "pendente"
      );

    if (isExpensive && !alreadyPausedOrQueued) {
      if (db.strictApprovalMode) {
        cmp.status = "Custo Alto — Aguardando Aprovação";
        db.approvals.unshift({
          id: `apr-cmp-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
          actionType: "pause_meta_ad",
          category: "Marketing • Tráfego",
          agent: "Gestor de Tráfego IA",
          title: `Cortar anúncio caro — ${cmp.adName}`,
          targetContact: cmp.adName,
          proposedAction: `Pausar anúncio "${cmp.adName}" no Meta Ads. Investido: ${formatBRL(
            cmp.spend
          )} | Leads: ${cmp.leads} | Contratos fechados: ${
            cmp.closedDeals
          } (limite alvo: ${formatBRL(maxCost)}).`,
          payloadSummary: `Receita cruzada: ${formatBRL(
            cmp.revenueGenerated || 0
          )} • ID Meta: ${cmp.externalAdId || "manual"}`,
          status: "pendente",
          createdAt: nowTimeLabel(),
          campaignId: cmp.id,
          externalAdId: cmp.externalAdId || "",
        });
        queuedCuts += 1;
      } else {
        const adRes = await pauseMetaAd(db, cmp.externalAdId);
        cmp.status = adRes.paused
          ? "Pausado no Meta Ads (Modo Flex)"
          : "Pausado no Painel (Modo Flex)";
        addLog(
          db,
          `Gestor de Tráfego IA pausou "${cmp.adName}" diretamente (Modo Flex).`
        );
      }
    }
  }

  addLog(
    db,
    `Gestor de Tráfego IA cruzou ${db.campaigns.length} anúncios com vendas fechadas (${queuedCuts} cortes na fila de aprovação).`
  );

  return { syncedFromMeta: syncResult.synced, syncNote: syncResult.reason || "OK", queuedCuts };
}

/* ============================================================================
   AGENTE 4: SOCIAL MEDIA IA (ENTREGA DE CARROSSÉIS OAB-COMPLIANT)
============================================================================ */
async function runSocialMediaAgent(db, { topic, notes, area }) {
  const cleanTopic = String(topic || "").trim();
  const socialRule =
    db.agents.find((a) => a.id === "ag-social")?.rule ||
    "Conteúdo educativo compatível com o Provimento 205/2021 da OAB.";

  const aiContent = await callOpenAI(db, {
    systemPrompt: `Você é o Social Media IA da Dra. Jancieli Conhaqui Advocacia.
Regra: ${socialRule}
Crie um carrossel educativo de 6 slides + legenda para Instagram seguindo rigorosamente o Provimento 205/2021 da OAB (caráter meramente informativo, sem mercantilização, sem promessa de ganho, sem CTA agressivo de vendas).
Responda em JSON válido com o formato:
{"slides":["Slide 1 (Capa): ...","Slide 2: ...","Slide 3: ...","Slide 4: ...","Slide 5: ...","Slide 6 (Encerramento informativo): ..."],"caption":"Legenda completa com hashtags jurídicas"}`,
    userPrompt: `Tema: ${cleanTopic}. Área: ${area || "Direito"}. Observações: ${
      notes || "Nenhuma"
    }`,
    temperature: 0.5,
  });

  let slides = [
    `Slide 1 (Capa): ${cleanTopic} — O que você precisa saber`,
    `Slide 2 (Contexto): Entenda como a legislação brasileira trata esse direito no dia a dia.`,
    `Slide 3 (Pontos de Atenção): Documentos e prazos que merecem cuidado para evitar prejuízos.`,
    `Slide 4 (Dúvida Comum): Esclarecimento objetivo sobre o erro mais frequente nessa situação.`,
    `Slide 5 (Prevenção): Como agir de forma organizada e segura antes de tomar decisões.`,
    `Slide 6 (Encerramento): Conteúdo informativo por Dra. Jancieli Conhaqui Advocacia. Salve para consultar depois.`,
  ];
  let caption = `${cleanTopic}: informação clara ajuda você a conhecer seus direitos com segurança. Conteúdo de caráter meramente informativo (Provimento 205/2021 OAB). #JancieliConhaquiAdvocacia #DireitoInformativo`;

  if (aiContent) {
    try {
      const jsonMatch = aiContent.match(/\{[\s\S]*\}/);
      const parsed = JSON.parse(jsonMatch ? jsonMatch[0] : aiContent);
      if (Array.isArray(parsed.slides) && parsed.slides.length > 0) {
        slides = parsed.slides;
      }
      if (typeof parsed.caption === "string" && parsed.caption.trim()) {
        caption = parsed.caption.trim();
      }
    } catch {
      caption = aiContent;
    }
  }

  const carId = `car-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
  const carousel = {
    id: carId,
    title: cleanTopic,
    area: area || "Informativo Jurídico",
    slidesCount: slides.length,
    slides,
    caption,
    summary: slides.join(" | "),
    status: db.strictApprovalMode ? "Aguardando Aprovação" : "Liberado (Modo Flex)",
    createdAt: nowTimeLabel(),
  };

  db.carousels.unshift(carousel);

  if (db.strictApprovalMode) {
    db.approvals.unshift({
      id: `apr-car-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
      actionType: "social_carousel",
      category: "Marketing • Social Media",
      agent: "Social Media IA",
      title: `Aprovar carrossel — "${cleanTopic}" (${slides.length} slides)`,
      targetContact: "Instagram / Redes Sociais (Ética OAB)",
      proposedAction: `${slides.join("\n")}\n\nLegenda: ${caption}`,
      payloadSummary: `6 slides prontos • Revisão ética OAB`,
      status: "pendente",
      createdAt: nowTimeLabel(),
      carouselId: carId,
    });
    addLog(db, `Social Media IA entregou carrossel "${cleanTopic}" para aprovação.`);
  } else {
    addLog(db, `Social Media IA gerou carrossel "${cleanTopic}" (Modo Flex).`);
  }

  return carousel;
}

/* ============================================================================
   AGENTE 5: FINANCEIRO IA (CAIXA DA MANHÃ + DETECTOR DE ATRASOS/COBRANÇA)
============================================================================ */
function computeCashSummary(db) {
  const entradas = db.transactions
    .filter((t) => t.type === "entrada" && t.status === "confirmado")
    .reduce((acc, t) => acc + Number(t.amount || 0), 0);
  const saidas = db.transactions
    .filter((t) => t.type === "saída" && t.status === "confirmado")
    .reduce((acc, t) => acc + Number(t.amount || 0), 0);
  const emCobranca = db.transactions
    .filter((t) => t.type === "cobrança" && t.status !== "pago")
    .reduce((acc, t) => acc + Number(t.amount || 0), 0);
  const saldoDia =
    Number(db.morningCashCheck.openingBalance || 0) + entradas - saidas;
  return { entradas, saidas, emCobranca, saldoDia };
}

async function runMorningFinanceAgent(db) {
  const today = todayIsoBrazil();
  const cfg = getEffectiveConfig(db);
  const summary = computeCashSummary(db);

  db.morningCashCheck.done = true;
  db.morningCashCheck.date = today;
  db.morningCashCheck.checkedAt = nowTimeLabel();

  let queuedCollections = 0;

  for (const tx of db.transactions) {
    const isUnpaidCollection =
      tx.type === "cobrança" &&
      tx.status !== "pago" &&
      tx.status !== "aprovado_para_envio" &&
      tx.status !== "enviado";
    const isOverdue = !tx.dueDate || tx.dueDate <= today;
    const alreadyQueued = db.approvals.some(
      (a) => a.transactionId === tx.id && a.status === "pendente"
    );

    if (isUnpaidCollection && isOverdue && !alreadyQueued) {
      const pixText = cfg.pixKey
        ? ` Chave PIX para regularização: ${cfg.pixKey}.`
        : "";
      const dueText = tx.dueDate
        ? ` com vencimento em ${tx.dueDate.split("-").reverse().join("/")}`
        : "";
      const message = `Olá ${tx.client}, tudo bem? Aqui é do setor financeiro da Jancieli Conhaqui Advocacia. Identificamos em aberto a parcela "${tx.description}"${dueText}, no valor de ${formatBRL(
        tx.amount
      )}.${pixText} Caso já tenha efetuado o pagamento, por favor nos encaminhe o comprovante.`;

      if (db.strictApprovalMode) {
        tx.status = "aguardando_aprovacao";
        db.approvals.unshift({
          id: `apr-fin-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
          actionType: "whatsapp_collection",
          category: "Financeiro • Cobrança",
          agent: "Financeiro IA",
          title: `Cobrança em atraso — ${tx.client} (${formatBRL(tx.amount)})`,
          targetContact: `${tx.client}${tx.phone ? ` (${tx.phone})` : ""}`,
          proposedAction: message,
          payloadSummary: `Valor: ${formatBRL(tx.amount)} • Vencimento: ${
            tx.dueDate || "Em atraso"
          }`,
          status: "pendente",
          createdAt: nowTimeLabel(),
          transactionId: tx.id,
          toPhone: tx.phone || "",
        });
        queuedCollections += 1;
      } else {
        const wa = await sendWhatsAppMessage(db, {
          toPhone: tx.phone,
          text: message,
        });
        tx.status = wa.sent ? "enviado" : "aguardando_aprovacao";
        addLog(
          db,
          `Cobrança para ${tx.client} (${formatBRL(tx.amount)}) processada no Modo Flex (${
            wa.sent ? "WhatsApp enviado" : wa.reason
          }).`
        );
      }
    }
  }

  addLog(
    db,
    `Financeiro IA conferiu o caixa da manhã (Saldo: ${formatBRL(
      summary.saldoDia
    )}) e preparou ${queuedCollections} cobrança(s) para aprovação.`
  );

  return { summary, queuedCollections };
}

/* ============================================================================
   AGENTE 6: ASSISTENTE PESSOAL (RESUMO DA MANHÃ NO WHATSAPP DA DRA. JANCIELI)
============================================================================ */
function buildMorningBriefText(db) {
  const cash = computeCashSummary(db);
  const pending = db.approvals.filter((a) => a.status === "pendente");
  const openRoutines = db.routines.filter((r) => !r.done);
  const recent = db.activityLog.slice(0, 5);

  const lines = [
    `Bom dia, ${db.lawyerName}! Resumo da Manhã — ${db.firmName}`,
    ``,
    `CAIXA DO DIA: ${formatBRL(cash.saldoDia)} (Entradas: ${formatBRL(
      cash.entradas
    )} | Em cobrança: ${formatBRL(cash.emCobranca)})`,
    `ESPERANDO SUA APROVAÇÃO: ${pending.length} item(ns)`,
  ];

  if (pending.length > 0) {
    lines.push(
      ...pending
        .slice(0, 5)
        .map((p, i) => `  ${i + 1}. [${p.category}] ${p.title}`)
    );
  }

  lines.push(``, `ROTINAS PENDENTES HOJE: ${openRoutines.length}`);
  if (openRoutines.length > 0) {
    lines.push(
      ...openRoutines.slice(0, 5).map((r) => `  - ${r.time} ${r.title}`)
    );
  }

  if (recent.length > 0) {
    lines.push(``, `O QUE ANDOU RECENTEMENTE:`);
    lines.push(...recent.map((l) => `  • ${l.time} - ${l.text}`));
  }

  lines.push(
    ``,
    db.strictApprovalMode
      ? `Lembrete: nada sai externamente sem a sua aprovação no painel.`
      : `Modo Flex ativo: respostas e cobranças estão configuradas para envio direto.`
  );
  return lines.join("\n");
}

async function sendMorningBriefToLawyer(db) {
  const cfg = getEffectiveConfig(db);
  const text = buildMorningBriefText(db);
  if (!cfg.lawyerPersonalWhatsApp) {
    return {
      sent: false,
      text,
      reason:
        "Informe o WhatsApp pessoal da Dra. Jancieli em Vincular Contas para receber o resumo automático.",
    };
  }
  const dispatch = await sendWhatsAppMessage(db, {
    toPhone: cfg.lawyerPersonalWhatsApp,
    text,
  });
  addLog(
    db,
    dispatch.sent
      ? "Assistente Pessoal enviou o Resumo da Manhã no WhatsApp da Dra. Jancieli."
      : `Resumo da Manhã gerado no painel (${dispatch.reason}).`
  );
  return { ...dispatch, text };
}

/**
 * Agendador Matinal Automático (executa no intervalo de 60s e também no despertar da Render).
 */
let morningAutomationRunning = false;
async function checkDailyMorningAutomation() {
  if (morningAutomationRunning) return;
  morningAutomationRunning = true;
  try {
    const db = loadDatabase();
    const today = todayIsoBrazil();
    const hourNow = currentHourBrazil();
    const targetHour = Number(db.settings?.morningBriefHour ?? 8);

    if (db.lastMorningAutomationDate !== today && hourNow >= targetHour) {
      db.lastMorningAutomationDate = today;
      await runMorningFinanceAgent(db);
      await sendMorningBriefToLawyer(db);
      saveDatabase(db);
    }
  } catch (err) {
    console.error("Erro no agendador matinal:", err);
  } finally {
    morningAutomationRunning = false;
  }
}

setInterval(checkDailyMorningAutomation, 60 * 1000);

/* ============================================================================
   ROTAS PÚBLICAS (HEALTH, LOGIN E WEBHOOK META)
============================================================================ */
app.get("/health", async (_req, res) => {
  await checkDailyMorningAutomation();
  const db = loadDatabase();
  const cfg = getEffectiveConfig(db);
  res.json({
    ok: true,
    firm: db.firmName,
    database: isSupabaseConfigured()
      ? supabaseSynced
        ? "supabase-cloud"
        : `supabase-erro (${supabaseLastError || "verifique tabela/chave"})`
      : "local-temporario",
    strictApprovalMode: db.strictApprovalMode,
    whatsappConfigured: Boolean(cfg.whatsappToken && cfg.whatsappPhoneId),
    aiConfigured: Boolean(cfg.aiApiKey),
    aiProvider: cfg.aiProvider,
    aiModel: cfg.aiModel,
    calendarConfigured: Boolean(cfg.calendarToken || cfg.calendarWebhookUrl),
    metaAdsConfigured: Boolean(cfg.metaAdAccountId && cfg.metaAdsToken),
    processAnalyzerEnabled: true,
  });
});

app.post("/api/auth/login", (req, res) => {
  const password = String(req.body?.password || "");
  if (password !== ADMIN_PASSWORD) {
    return res.status(401).json({ ok: false, error: "Senha incorreta." });
  }
  const db = loadDatabase();
  return res.json({
    ok: true,
    token: createAuthToken(),
    firmName: db.firmName,
    lawyerName: db.lawyerName,
  });
});

app.get("/api/auth/me", requireAuth, (_req, res) => {
  const db = loadDatabase();
  return res.json({
    ok: true,
    firmName: db.firmName,
    lawyerName: db.lawyerName,
  });
});

// Verificação do Webhook Oficial da Meta
app.get("/webhook/whatsapp", (req, res) => {
  const db = loadDatabase();
  const cfg = getEffectiveConfig(db);
  const mode = req.query["hub.mode"];
  const token = req.query["hub.verify_token"];
  const challenge = req.query["hub.challenge"];

  if (mode === "subscribe" && token === cfg.whatsappVerifyToken) {
    return res.status(200).send(challenge);
  }
  return res.status(403).send("Token de verificação inválido.");
});

// Recebimento de mensagens reais do WhatsApp Business (Meta Cloud API)
app.post("/webhook/whatsapp", async (req, res) => {
  const db = loadDatabase();
  const cfg = getEffectiveConfig(db);

  if (cfg.metaAppSecret && req.rawBody) {
    const signatureHeader = String(req.headers["x-hub-signature-256"] || "");
    const expectedSig =
      "sha256=" +
      crypto
        .createHmac("sha256", cfg.metaAppSecret)
        .update(req.rawBody)
        .digest("hex");
    const sigBuf = Buffer.from(signatureHeader);
    const expBuf = Buffer.from(expectedSig);
    if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
      return res.status(401).json({ ok: false, error: "Assinatura Meta inválida." });
    }
  }

  try {
    const entries = Array.isArray(req.body?.entry) ? req.body.entry : [];
    const contactsMeta = entries.flatMap((entry) =>
      Array.isArray(entry?.changes)
        ? entry.changes.flatMap((chg) =>
            Array.isArray(chg?.value?.contacts) ? chg.value.contacts : []
          )
        : []
    );
    const messagesMeta = entries.flatMap((entry) =>
      Array.isArray(entry?.changes)
        ? entry.changes.flatMap((chg) =>
            Array.isArray(chg?.value?.messages) ? chg.value.messages : []
          )
        : []
    );

    const incomingList =
      messagesMeta.length > 0
        ? messagesMeta.map((m) => {
            const matched = contactsMeta.find((c) => c.wa_id === m.from);
            const adReferral = m.referral?.headline || m.referral?.source_id || "";
            return {
              wamid: m.id || "",
              phone: m.from,
              name: matched?.profile?.name || `Contato ${m.from}`,
              adSource: adReferral
                ? `Meta Ads: ${adReferral}`
                : "WhatsApp Business API",
              text:
                m.text?.body ||
                m.interactive?.button_reply?.title ||
                m.interactive?.list_reply?.title ||
                "[Mídia/Mensagem recebida no WhatsApp]",
            };
          })
        : req.body?.phone && req.body?.text
        ? [
            {
              wamid: req.body?.id ? String(req.body.id) : "",
              phone: String(req.body.phone),
              name: String(req.body.name || `Contato ${req.body.phone}`),
              adSource: String(req.body.adSource || "WhatsApp Business"),
              text: String(req.body.text),
            },
          ]
        : [];

    if (!Array.isArray(db.processedMessageIds)) {
      db.processedMessageIds = [];
    }

    let processedCount = 0;

    for (const msg of incomingList) {
      if (msg.wamid) {
        if (db.processedMessageIds.includes(msg.wamid)) {
          continue;
        }
        db.processedMessageIds.push(msg.wamid);
        if (db.processedMessageIds.length > 500) {
          db.processedMessageIds = db.processedMessageIds.slice(-500);
        }
      }

      processedCount += 1;
      const normalized = normalizePhone(msg.phone);
      let client = db.clients.find((c) => normalizePhone(c.phone) === normalized);
      const isExistingActiveClient = Boolean(
        client && /confirmada|cliente ativo|fechado|pós-venda/i.test(client.stage || "")
      );

      if (!client) {
        client = {
          id: `cli-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
          name: msg.name,
          phone: msg.phone,
          area: "Em triagem",
          stage: "Novo Lead • Aguardando Aprovação",
          adSource: msg.adSource,
          dealValue: 0,
          proposedSlot: "A definir",
          proposedSlotStartIso: "",
          proposedSlotEndIso: "",
          lastReplyDraft: "",
          lastContactDate: todayIsoBrazil(),
          postSaleCompleted: false,
          lastPostSaleDate: null,
          history: [],
        };
        db.clients.unshift(client);
      }

      client.lastContactDate = todayIsoBrazil();
      client.history.push({
        id: `h-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
        sender: isExistingActiveClient ? "cliente" : "lead",
        time: nowTimeLabel(),
        text: msg.text,
      });

      if (isExistingActiveClient) {
        const reply = await runAtendimentoAgent(db, {
          client,
          messageText: msg.text,
        });
        client.lastReplyDraft = reply;

        if (db.strictApprovalMode) {
          db.approvals.unshift({
            id: `apr-atd-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
            actionType: "whatsapp_reply",
            category: "Atendimento • Cliente Ativo",
            agent: "Atendimento & Pós-Venda IA",
            title: `Responder cliente — ${client.name}`,
            targetContact: `${client.name} (${client.phone})`,
            proposedAction: reply,
            payloadSummary: `Histórico completo carregado (${client.history.length} mensagens) • ${client.area}`,
            status: "pendente",
            createdAt: nowTimeLabel(),
            clientId: client.id,
            toPhone: client.phone,
          });
          addLog(
            db,
            `Mensagem de cliente ativo ${client.name} analisada pelo Atendimento IA e enviada para aprovação.`
          );
        } else {
          const wa = await sendWhatsAppMessage(db, {
            toPhone: client.phone,
            text: reply,
          });
          client.history.push({
            id: `h-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
            sender: "atendimento (direto)",
            time: nowTimeLabel(),
            text: reply,
          });
          addLog(
            db,
            `Atendimento IA respondeu ${client.name} diretamente (${
              wa.sent ? "WhatsApp enviado" : wa.reason
            }).`
          );
        }
      } else {
        const sdr = await runSdrAgent(db, {
          messageText: msg.text,
          phone: client.phone,
          contactName: client.name,
          history: client.history,
        });
        client.area = sdr.area;
        client.proposedSlot = sdr.slot.label;
        client.proposedSlotStartIso = sdr.slot.startIso;
        client.proposedSlotEndIso = sdr.slot.endIso;
        client.lastReplyDraft = sdr.draftReply;

        if (db.strictApprovalMode) {
          client.stage = "Qualificado • Agenda Proposta";
          db.approvals.unshift({
            id: `apr-sdr-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
            actionType: "whatsapp_and_calendar",
            category: "SDR & Agendamento",
            agent: "SDR de IA (Qualificador + Agendador)",
            title: `Responder & agendar — ${client.name} (${sdr.area})`,
            targetContact: `${client.name} (${client.phone})`,
            proposedAction: sdr.draftReply,
            payloadSummary: `Área: ${sdr.area} • Urgência: ${sdr.urgency} • Agenda: ${sdr.slot.label}`,
            status: "pendente",
            createdAt: nowTimeLabel(),
            clientId: client.id,
            toPhone: client.phone,
            proposedSlot: sdr.slot.label,
            proposedSlotStartIso: sdr.slot.startIso,
            proposedSlotEndIso: sdr.slot.endIso,
          });
          addLog(
            db,
            `Lead ${client.name} (${sdr.area}) qualificado pelo SDR IA com proposta de agenda para aprovação.`
          );
        } else {
          client.stage = "Reunião Confirmada";
          const wa = await sendWhatsAppMessage(db, {
            toPhone: client.phone,
            text: sdr.draftReply,
          });
          const cal = await createCalendarEvent(db, {
            summary: `Triagem Jurídica — ${client.name}`,
            description: `Área: ${sdr.area} • Telefone: ${client.phone}`,
            startIso: sdr.slot.startIso,
            endIso: sdr.slot.endIso,
          });
          client.history.push({
            id: `h-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
            sender: "sdr (direto)",
            time: nowTimeLabel(),
            text: sdr.draftReply,
          });
          addLog(
            db,
            `Lead ${client.name} atendido pelo SDR IA em Modo Flex (${
              wa.sent ? "WhatsApp enviado" : wa.reason
            } • ${cal.created ? "Agenda criada" : cal.reason}).`
          );
        }
      }
    }

    await checkDailyMorningAutomation();
    saveDatabase(db);
    return res.status(200).json({ ok: true, processed: processedCount });
  } catch (err) {
    console.error("Erro no webhook WhatsApp:", err);
    return res.status(500).json({ ok: false, error: "Erro ao processar webhook." });
  }
});

/* ============================================================================
   ROTAS PROTEGIDAS DO PAINEL (/api/*)
============================================================================ */
app.get("/api/state", requireAuth, async (_req, res) => {
  if (isSupabaseConfigured() && !supabaseSynced) {
    await initDatabase();
  }
  await checkDailyMorningAutomation();
  const db = loadDatabase();
  return res.json(sanitizeStateForClient(db));
});

app.patch("/api/settings", requireAuth, (req, res) => {
  const db = loadDatabase();
  const {
    strictApprovalMode,
    morningBriefHour,
    maxCostPerContract,
    postSaleDays,
    firmTrainingPrompt,
  } = req.body || {};

  if (typeof strictApprovalMode === "boolean") {
    db.strictApprovalMode = strictApprovalMode;
    addLog(
      db,
      strictApprovalMode
        ? "Modo de Aprovação Obrigatória ATIVADO (nada sai sem aprovação)."
        : "Modo Flex ATIVADO (envios e agendamentos diretos)."
    );
  }
  if (morningBriefHour !== undefined) {
    db.settings.morningBriefHour = Math.max(0, Math.min(23, Number(morningBriefHour) || 8));
  }
  if (maxCostPerContract !== undefined) {
    db.settings.maxCostPerContract = Math.max(50, Number(maxCostPerContract) || 500);
  }
  if (postSaleDays !== undefined) {
    db.settings.postSaleDays = Math.max(1, Number(postSaleDays) || 5);
  }
  if (typeof firmTrainingPrompt === "string") {
    db.settings.firmTrainingPrompt = firmTrainingPrompt.trim();
  }

  saveDatabase(db);
  return res.json({ ok: true, state: sanitizeStateForClient(db) });
});

// Salvar credenciais/vínculos enviados pelo modal "Vincular Contas"
app.post("/api/connections", requireAuth, (req, res) => {
  const db = loadDatabase();
  const { key, fields } = req.body || {};
  if (!key || !db.connections[key] || typeof fields !== "object") {
    return res.status(400).json({ ok: false, error: "Conexão inválida." });
  }

  const current = db.connections[key];
  const updated = { ...current };

  for (const [k, v] of Object.entries(fields)) {
    if (["label", "hasAccessToken", "hasApiKey", "hasAppSecret"].includes(k)) continue;
    if (
      ["accessToken", "apiKey", "appSecret"].includes(k) &&
      typeof v === "string" &&
      v.includes("••••")
    ) {
      continue;
    }
    updated[k] = v;
  }

  const hasData = hasRequiredConnectionFields(key, updated);

  if (typeof fields.connected === "boolean") {
    if (fields.connected && !hasData) {
      return res.status(400).json({
        ok: false,
        error: `Preencha todos os campos obrigatórios de "${current.label}" antes de salvar.`,
      });
    }
    updated.connected = fields.connected;
    updated.lastSync = fields.connected
      ? `Vinculado às ${nowTimeLabel()}`
      : "Desvinculado";
  }

  db.connections[key] = updated;
  addLog(db, `Configuração atualizada em "${current.label}".`);
  saveDatabase(db);
  return res.json({ ok: true, state: sanitizeStateForClient(db) });
});

// Teste real de conectividade (valida antes de sobrescrever credenciais salvas)
app.post("/api/connections/:key/test", requireAuth, async (req, res) => {
  const db = loadDatabase();
  const { key } = req.params;
  if (!db.connections[key]) {
    return res.status(404).json({ ok: false, message: "Conexão não encontrada." });
  }

  const draftFields =
    req.body?.fields && typeof req.body.fields === "object" ? req.body.fields : {};
  const candidateConn = { ...db.connections[key] };
  for (const [k, v] of Object.entries(draftFields)) {
    if (["label", "hasAccessToken", "hasApiKey", "hasAppSecret", "connected"].includes(k)) {
      continue;
    }
    if (
      ["accessToken", "apiKey", "appSecret"].includes(k) &&
      typeof v === "string" &&
      v.includes("••••")
    ) {
      continue;
    }
    candidateConn[k] = v;
  }

  const tempDb = hydrateDatabase(JSON.parse(JSON.stringify(db)));
  tempDb.connections[key] = candidateConn;
  const cfg = getEffectiveConfig(tempDb);

  const commitTestedConnection = (lastSyncLabel) => {
    db.connections[key] = {
      ...candidateConn,
      connected: true,
      lastSync: lastSyncLabel,
    };
    addLog(db, `Conexão testada e aprovada: "${db.connections[key].label}".`);
    saveDatabase(db);
  };

  if (key === "whatsappBusinessApi") {
    if (!cfg.whatsappPhoneId || !cfg.whatsappToken) {
      return res.json({
        ok: false,
        message: "Informe o Phone Number ID e o Access Token da Meta para testar.",
      });
    }
    try {
      const resp = await fetch(
        `https://graph.facebook.com/v21.0/${cfg.whatsappPhoneId}`,
        { headers: { Authorization: `Bearer ${cfg.whatsappToken}` } }
      );
      const data = await resp.json().catch(() => ({}));
      if (resp.ok) {
        commitTestedConnection(`Testado OK às ${nowTimeLabel()}`);
        return res.json({
          ok: true,
          message: `WhatsApp conectado! Número verificado: ${
            data.display_phone_number || cfg.whatsappPhoneId
          }`,
          state: sanitizeStateForClient(db),
        });
      }
      return res.json({
        ok: false,
        message: `Meta recusou (${resp.status}): ${data?.error?.message || "Verifique o token."}`,
      });
    } catch (err) {
      return res.json({ ok: false, message: `Erro de rede: ${err.message}` });
    }
  }

  if (key === "googleCalendar") {
    if (cfg.calendarToken) {
      try {
        const resp = await fetch(
          `https://www.googleapis.com/calendar/v3/calendars/${encodeURIComponent(
            cfg.calendarId
          )}`,
          { headers: { Authorization: `Bearer ${cfg.calendarToken}` } }
        );
        const data = await resp.json().catch(() => ({}));
        if (resp.ok) {
          commitTestedConnection(`Testado OK às ${nowTimeLabel()}`);
          return res.json({
            ok: true,
            message: `Google Calendar conectado: ${data.summary || cfg.calendarId}`,
            state: sanitizeStateForClient(db),
          });
        }
        return res.json({
          ok: false,
          message: `Google Calendar (${resp.status}): ${data?.error?.message || "Token inválido."}`,
        });
      } catch (err) {
        return res.json({ ok: false, message: `Erro de rede: ${err.message}` });
      }
    }
    if (cfg.calendarWebhookUrl) {
      commitTestedConnection(`Webhook salvo às ${nowTimeLabel()}`);
      return res.json({
        ok: true,
        message: "URL de integração de agenda salva e pronta para receber eventos aprovados.",
        state: sanitizeStateForClient(db),
      });
    }
    return res.json({
      ok: false,
      message: "Informe o Access Token do Google Calendar ou uma URL de webhook de agenda.",
    });
  }

  if (key === "adsMeta") {
    const sync = await fetchMetaAdsCampaigns(tempDb);
    if (sync.synced) {
      commitTestedConnection(
        `Conectado (${sync.items.length} anúncios) às ${nowTimeLabel()}`
      );
      return res.json({
        ok: true,
        message: `Meta Ads conectado! ${sync.items.length} anúncio(s) encontrado(s) nos últimos 30 dias.`,
        state: sanitizeStateForClient(db),
      });
    }
    return res.json({ ok: false, message: sync.reason });
  }

  if (key === "openai") {
    if (!cfg.aiApiKey) {
      return res.json({
        ok: false,
        message:
          "Cole a chave do Claude (sk-ant-...), APInex (sk-apx-...), Google Gemini (AIza...), Groq (gsk_...) ou OpenAI (sk-...).",
      });
    }
    try {
      const aiTest = await testAiProviderGeneration(cfg);
      if (aiTest.ok) {
        candidateConn.provider = aiTest.provider;
        candidateConn.model = aiTest.model;
        commitTestedConnection(`${aiTest.label} às ${nowTimeLabel()}`);
        return res.json({
          ok: true,
          message: aiTest.message,
          state: sanitizeStateForClient(db),
        });
      }
      return res.json({
        ok: false,
        message: aiTest.message,
      });
    } catch (err) {
      return res.json({ ok: false, message: `Erro de rede: ${err.message}` });
    }
  }

  if (key === "financeiroPix") {
    if (!cfg.pixKey && !cfg.financeWebhookUrl) {
      return res.json({
        ok: false,
        message: "Informe a chave PIX ou URL financeira para ativar.",
      });
    }
    commitTestedConnection(`Validado às ${nowTimeLabel()}`);
    return res.json({
      ok: true,
      message: "Financeiro / PIX configurado para as cobranças aprovadas.",
      state: sanitizeStateForClient(db),
    });
  }

  return res.status(404).json({ ok: false, message: "Conexão não encontrada." });
});

/* ============================================================================
   ANALISADOR ECONÔMICO DE PROCESSOS PDF (200 A 400+ PÁGINAS — MAP-REDUCE + RAG)
============================================================================ */

// Etapa 1 (Map): extrai apenas os fatos jurídicos relevantes de um bloco compacto de texto
app.post("/api/process/analyze-chunk", requireAuth, async (req, res) => {
  const db = loadDatabase();
  const {
    fileName,
    chunkIndex,
    totalChunks,
    pageRange,
    text,
    focusArea,
    customInstruction,
  } = req.body || {};

  const cleanText = String(text || "").trim();
  if (!cleanText) {
    return res.status(400).json({ ok: false, error: "Bloco de texto vazio." });
  }
  if (cleanText.length > 85000) {
    return res.status(413).json({
      ok: false,
      error: "Bloco excede o tamanho seguro (85 mil caracteres). Divida em blocos menores.",
    });
  }

  const systemPrompt = `Você é um Assistente Jurídico Sênior da Dra. Jancieli Conhaqui Advocacia especialista em leitura técnica e econômica de autos processuais brasileiros (PJe, e-SAJ, Projudi, eProc).
Sua tarefa nesta etapa (Bloco ${chunkIndex} de ${totalChunks} — Páginas ${pageRange}) é extrair APENAS informações juridicamente relevantes em tópicos ultraconcisos para economizar tokens na consolidação final.

REGRAS ESTRITAS:
- NUNCA invente dados, datas, valores ou decisões que não estejam no texto.
- Cite sempre a página entre colchetes, ex.: [p. 14].
- Ignore completamente burocracia irrelevante (procurações comuns, comprovantes de envio, certidões genéricas de publicação, cabeçalhos repetidos).
- Capture apenas o que realmente importa:
  * Identificação (número CNJ, vara, partes, advogados, valor da causa) se aparecer neste trecho.
  * Peças principais (Inicial, Contestação, Réplica, Recursos, Embargos, Manifestações) e seus argumentos centrais.
  * Decisões, despachos, liminares, sentenças, acórdãos e dispositivos/condenações.
  * Datas críticas, prazos, audiências, prescrição/decadência.
  * Valores, cálculos, pedidos líquidos, verbas deferidas/indeferidas.
  * Provas relevantes (laudos periciais, depoimentos de testemunhas, documentos decisivos).
- Se este bloco contiver apenas anexos burocráticos sem relevância jurídica, responda em 1 linha: "Bloco sem peças decisórias relevantes (apenas anexos/burocracia)."`;

  const userPrompt = `Arquivo: ${fileName || "Processo.pdf"}
Área/Foco: ${focusArea || "Análise Jurídica Geral"}
${customInstruction ? `Pedido específico da Dra. Jancieli: ${customInstruction}` : ""}

TEXTO EXTRAÍDO (Páginas ${pageRange}):
${cleanText}`;

  const ai = await callAiWithUsage(db, {
    systemPrompt,
    userPrompt,
    temperature: 0.2,
    maxTokens: 1100,
  });

  if (!ai.ok) {
    return res.status(ai.status || 502).json({
      ok: false,
      retryable: Boolean(ai.retryable),
      error: ai.error || "Falha ao analisar bloco na IA.",
    });
  }

  return res.json({
    ok: true,
    chunkIndex,
    pageRange,
    summary: ai.text,
    provider: ai.provider,
    model: ai.model,
    usage: {
      inputTokens: ai.inputTokens || 0,
      outputTokens: ai.outputTokens || 0,
    },
  });
});

// Etapa 2 (Reduce): consolida todos os extratos em um Dossiê Jurídico completo e salva apenas o resumo no Supabase
app.post("/api/process/consolidate", requireAuth, async (req, res) => {
  const db = loadDatabase();
  const {
    fileName,
    totalPages,
    analyzedPages,
    scannedPages,
    mode,
    focusArea,
    customInstruction,
    chunkSummaries,
    tokenStats,
  } = req.body || {};

  if (!Array.isArray(chunkSummaries) || chunkSummaries.length === 0) {
    return res
      .status(400)
      .json({ ok: false, error: "Nenhum resumo de bloco enviado para consolidação." });
  }

  const combinedExtracts = chunkSummaries
    .map(
      (c, i) =>
        `=== BLOCO ${i + 1} (Páginas ${c.pageRange || "?"}) ===\n${String(
          c.summary || ""
        ).trim()}`
    )
    .join("\n\n")
    .slice(0, 120000);

  const systemPrompt = `Você é um Advogado Sênior e Consultor Processual da Dra. Jancieli Conhaqui Advocacia.
Consolide os extratos abaixo em um DOSSIÊ JURÍDICO COMPLETO, objetivo, fiel aos autos e imediatamente acionável pela advogada.

ESTRUTURA OBRIGATÓRIA DA RESPOSTA (em Português do Brasil claro e técnico):
1. **IDENTIFICAÇÃO DO PROCESSO** (Número CNJ, Vara/Comarca/Tribunal, Classe/Área, Partes, Valor da Causa — informe "Não localizado nos trechos analisados" caso algum item não apareça).
2. **RESUMO EXECUTIVO** (visão geral clara do litígio e fase atual em 1 a 2 parágrafos).
3. **LINHA DO TEMPO CRONOLÓGICA** (principais marcos processuais ordenados por data, sempre citando [p. X]).
4. **PEDIDOS DA PARTE AUTORA vs. TESE DA DEFESA** (comparativo direto dos pontos controvertidos).
5. **PROVAS, DEPOIMENTOS E LAUDOS DECISIVOS** (o que efetivamente pesa a favor e contra, com [p. X]).
6. **DECISÕES, SENTENÇAS, ACÓRDÃOS E VALORES** (resumo fiel dos dispositivos, deferimentos, indeferimentos e cálculos).
7. **RISCOS, NULIDADES, PRAZOS E PONTOS DE ATENÇÃO** (alertas críticos que a Dra. Jancieli não pode deixar passar).
8. **ESTRATÉGIA E PRÓXIMOS PASSOS SUGERIDOS** (recomendações práticas e diretas para atuação no processo).

REGRAS:
- Jamais invente fatos, números de processo, artigos ou páginas.
- Preserve as citações de página [p. X] para a advogada conferir no PDF original em segundos.`;

  const userPrompt = `Arquivo: ${fileName || "Processo.pdf"}
Total de páginas no PDF: ${totalPages || "?"} | Páginas analisadas: ${analyzedPages || "?"} (${
    mode === "economy" ? "Modo Ultra-Econômico - Triagem Inteligente" : "Modo Leitura Integral"
  }) | Páginas sem texto (imagem/scan): ${scannedPages || 0}
Foco Jurídico: ${focusArea || "Análise Jurídica Geral"}
${customInstruction ? `Objetivo/Instrução específica da Dra. Jancieli: ${customInstruction}` : ""}

EXTRATOS EXTRAÍDOS DOS AUTOS:
${combinedExtracts}`;

  const ai = await callAiWithUsage(db, {
    systemPrompt,
    userPrompt,
    temperature: 0.25,
    maxTokens: 3200,
  });

  if (!ai.ok) {
    return res.status(ai.status || 502).json({
      ok: false,
      retryable: Boolean(ai.retryable),
      error: ai.error || "Falha ao consolidar análise final.",
    });
  }

  const totalInputTokens =
    Number(tokenStats?.inputTokens || 0) + Number(ai.inputTokens || 0);
  const totalOutputTokens =
    Number(tokenStats?.outputTokens || 0) + Number(ai.outputTokens || 0);

  const savedRecord = {
    id: `proc-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
    fileName: String(fileName || "Processo.pdf").slice(0, 140),
    totalPages: Number(totalPages) || 0,
    analyzedPages: Number(analyzedPages) || 0,
    scannedPages: Number(scannedPages) || 0,
    mode: mode === "economy" ? "economy" : "full",
    focusArea: String(focusArea || "Análise Jurídica Geral"),
    customInstruction: String(customInstruction || "").slice(0, 400),
    provider: ai.provider,
    model: ai.model,
    inputTokens: totalInputTokens,
    outputTokens: totalOutputTokens,
    charsSavedPct: Number(tokenStats?.charsSavedPct || 0),
    analysis: ai.text,
    qaHistory: [],
    createdAt: `${todayIsoBrazil().split("-").reverse().join("/")} às ${nowTimeLabel()}`,
  };

  if (!Array.isArray(db.processAnalyses)) db.processAnalyses = [];
  db.processAnalyses.unshift(savedRecord);
  // Mantém no máximo 40 dossiês compactos para manter o banco JSON no Supabase super leve
  if (db.processAnalyses.length > 40) {
    db.processAnalyses = db.processAnalyses.slice(0, 40);
  }

  addLog(
    db,
    `Processo analisado: "${savedRecord.fileName}" (${savedRecord.analyzedPages}/${savedRecord.totalPages} págs • ${
      totalInputTokens + totalOutputTokens
    } tokens no ${ai.model}).`
  );
  saveDatabase(db);

  return res.json({
    ok: true,
    record: savedRecord,
    usage: {
      inputTokens: ai.inputTokens || 0,
      outputTokens: ai.outputTokens || 0,
      totalInputTokens,
      totalOutputTokens,
    },
    state: sanitizeStateForClient(db),
  });
});

// Etapa 3 (Perguntas Direcionadas / RAG Local): responde perguntas usando apenas as páginas relevantes + resumo
app.post("/api/process/ask", requireAuth, async (req, res) => {
  const db = loadDatabase();
  const { analysisId, fileName, consolidatedSummary, question, relevantExcerpts } =
    req.body || {};

  const cleanQuestion = String(question || "").trim();
  if (!cleanQuestion) {
    return res.status(400).json({ ok: false, error: "Digite uma pergunta sobre o processo." });
  }

  const excerpts = Array.isArray(relevantExcerpts) ? relevantExcerpts.slice(0, 12) : [];
  const excerptsBlock = excerpts
    .map(
      (ex) =>
        `--- [Página ${ex.page}] ---\n${String(ex.text || "").slice(0, 4500)}`
    )
    .join("\n\n")
    .slice(0, 48000);

  const systemPrompt = `Você é o Assistente Jurídico da Dra. Jancieli Conhaqui Advocacia respondendo a uma consulta pontual sobre os autos do processo "${
    fileName || "Processo.pdf"
  }".
REGRAS:
- Responda de forma direta, precisa e fundamentada exclusivamente no dossiê e nos trechos recuperados abaixo.
- Cite sempre os números de página [p. X] onde a informação foi encontrada.
- Se a informação não constar nos trechos fornecidos, diga claramente que não apareceu nas páginas recuperadas e sugira qual palavra-chave buscar.`;

  const userPrompt = `DOSSIÊ CONSOLIDADO DO PROCESSO:
${String(consolidatedSummary || "").slice(0, 14000)}

TRECHOS MAIS RELEVANTES RECUPERADOS DO PDF:
${excerptsBlock || "(Nenhum trecho adicional do PDF carregado nesta sessão — responda com base no dossiê consolidado.)"}

PERGUNTA DA DRA. JANCIELI:
${cleanQuestion}`;

  const ai = await callAiWithUsage(db, {
    systemPrompt,
    userPrompt,
    temperature: 0.2,
    maxTokens: 1400,
  });

  if (!ai.ok) {
    return res.status(ai.status || 502).json({
      ok: false,
      retryable: Boolean(ai.retryable),
      error: ai.error || "Falha ao responder pergunta na IA.",
    });
  }

  const qaEntry = {
    id: `qa-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
    question: cleanQuestion,
    answer: ai.text,
    pagesUsed: excerpts.map((e) => e.page),
    tokensUsed: (ai.inputTokens || 0) + (ai.outputTokens || 0),
    createdAt: nowTimeLabel(),
  };

  if (analysisId && Array.isArray(db.processAnalyses)) {
    const rec = db.processAnalyses.find((p) => p.id === analysisId);
    if (rec) {
      if (!Array.isArray(rec.qaHistory)) rec.qaHistory = [];
      rec.qaHistory.push(qaEntry);
      if (rec.qaHistory.length > 25) rec.qaHistory = rec.qaHistory.slice(-25);
      rec.inputTokens = Number(rec.inputTokens || 0) + Number(ai.inputTokens || 0);
      rec.outputTokens = Number(rec.outputTokens || 0) + Number(ai.outputTokens || 0);
      saveDatabase(db);
    }
  }

  return res.json({
    ok: true,
    qaEntry,
    usage: {
      inputTokens: ai.inputTokens || 0,
      outputTokens: ai.outputTokens || 0,
    },
    state: sanitizeStateForClient(db),
  });
});

// Excluir dossiê salvo do histórico
app.delete("/api/process/analyses/:id", requireAuth, (req, res) => {
  const db = loadDatabase();
  if (!Array.isArray(db.processAnalyses)) db.processAnalyses = [];
  const target = db.processAnalyses.find((p) => p.id === req.params.id);
  if (!target) {
    return res.status(404).json({ ok: false, error: "Análise não encontrada." });
  }
  db.processAnalyses = db.processAnalyses.filter((p) => p.id !== req.params.id);
  addLog(db, `Dossiê de processo removido: "${target.fileName}".`);
  saveDatabase(db);
  return res.json({ ok: true, state: sanitizeStateForClient(db) });
});

// CRM: criar lead/contato com qualificação e agendamento pelo SDR de IA
app.post("/api/clients", requireAuth, async (req, res) => {
  const db = loadDatabase();
  const { name, phone, area, summary, proposedSlot, adSource } = req.body || {};
  if (!String(name || "").trim()) {
    return res.status(400).json({ ok: false, error: "Nome do contato é obrigatório." });
  }

  const sdr = await runSdrAgent(db, {
    messageText: summary || `Interesse em ${area || "consulta jurídica"}`,
    phone: phone || "",
    contactName: name.trim(),
    history: [],
  });

  const finalArea = area || sdr.area;
  const finalSlot = String(proposedSlot || "").trim() || sdr.slot.label;
  const clientId = `cli-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;

  const client = {
    id: clientId,
    name: name.trim(),
    phone: String(phone || "").trim() || "WhatsApp Business",
    area: finalArea,
    stage: db.strictApprovalMode
      ? "Qualificado • Agenda Proposta"
      : "Reunião Confirmada",
    adSource: String(adSource || "WhatsApp Business").trim(),
    dealValue: 0,
    proposedSlot: finalSlot,
    proposedSlotStartIso: sdr.slot.startIso,
    proposedSlotEndIso: sdr.slot.endIso,
    lastReplyDraft: sdr.draftReply,
    lastContactDate: todayIsoBrazil(),
    postSaleCompleted: false,
    lastPostSaleDate: null,
    history: [
      {
        id: `h-${Date.now()}-1`,
        sender: "lead",
        time: nowTimeLabel(),
        text: String(summary || `Atendimento inicial em ${finalArea}.`).trim(),
      },
      {
        id: `h-${Date.now()}-2`,
        sender: "sdr",
        time: nowTimeLabel(),
        text: `Qualificado em ${finalArea} • Horário sugerido: ${finalSlot}`,
      },
    ],
  };

  db.clients.unshift(client);

  if (db.strictApprovalMode) {
    db.approvals.unshift({
      id: `apr-sdr-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
      actionType: "whatsapp_and_calendar",
      category: "SDR & Agendamento",
      agent: "SDR de IA (Qualificador + Agendador)",
      title: `Confirmar reunião — ${client.name} (${finalSlot})`,
      targetContact: `${client.name} (${client.phone})`,
      proposedAction: sdr.draftReply,
      payloadSummary: `Área: ${finalArea} • Origem: ${client.adSource}`,
      status: "pendente",
      createdAt: nowTimeLabel(),
      clientId,
      toPhone: normalizePhone(phone),
      proposedSlot: finalSlot,
      proposedSlotStartIso: sdr.slot.startIso,
      proposedSlotEndIso: sdr.slot.endIso,
    });
    addLog(db, `Lead ${client.name} (${finalArea}) registrado e encaminhado para aprovação.`);
  } else {
    const wa = await sendWhatsAppMessage(db, {
      toPhone: normalizePhone(phone),
      text: sdr.draftReply,
    });
    const cal = await createCalendarEvent(db, {
      summary: `Triagem Jurídica — ${client.name}`,
      description: `Área: ${finalArea} • Origem: ${client.adSource}`,
      startIso: sdr.slot.startIso,
      endIso: sdr.slot.endIso,
    });
    client.history.push({
      id: `h-${Date.now()}-3`,
      sender: "sdr (direto)",
      time: nowTimeLabel(),
      text: sdr.draftReply,
    });
    addLog(
      db,
      `Lead ${client.name} (${finalArea}) agendado diretamente no Modo Flex (${
        wa.sent ? "WhatsApp enviado" : wa.reason
      } • ${cal.created ? "Agenda criada" : cal.reason}).`
    );
  }

  saveDatabase(db);
  return res.status(201).json({ ok: true, client, state: sanitizeStateForClient(db) });
});

// Atualizar etapa do cliente
app.patch("/api/clients/:id", requireAuth, (req, res) => {
  const db = loadDatabase();
  const client = db.clients.find((c) => c.id === req.params.id);
  if (!client) return res.status(404).json({ ok: false, error: "Contato não encontrado." });

  const { stage, dealValue, adSource, area } = req.body || {};
  if (stage) {
    client.stage = String(stage);
    client.lastContactDate = todayIsoBrazil();
    client.postSaleCompleted = false;
  }
  if (dealValue !== undefined) client.dealValue = Number(dealValue) || 0;
  if (adSource !== undefined) client.adSource = String(adSource);
  if (area !== undefined) client.area = String(area);

  addLog(
    db,
    `CRM atualizado: ${client.name} -> ${client.stage}${
      client.dealValue ? ` (${formatBRL(client.dealValue)})` : ""
    }.`
  );
  saveDatabase(db);
  return res.json({ ok: true, state: sanitizeStateForClient(db) });
});

// Excluir contato individual do CRM
app.delete("/api/clients/:id", requireAuth, (req, res) => {
  const db = loadDatabase();
  const target = db.clients.find((c) => c.id === req.params.id);
  if (!target) {
    return res.status(404).json({ ok: false, error: "Contato não encontrado." });
  }
  db.clients = db.clients.filter((c) => c.id !== req.params.id);
  db.approvals = db.approvals.filter(
    (a) => !(a.clientId === req.params.id && a.status === "pendente")
  );
  addLog(db, `Contato removido do CRM: ${target.name}.`);
  saveDatabase(db);
  return res.json({ ok: true, state: sanitizeStateForClient(db) });
});

// Gerar rascunho instantâneo com o Agente de Atendimento IA
app.post("/api/clients/:id/ai-reply", requireAuth, async (req, res) => {
  const db = loadDatabase();
  const client = db.clients.find((c) => c.id === req.params.id);
  if (!client) return res.status(404).json({ ok: false, error: "Contato não encontrado." });

  const lastClientMsg =
    [...client.history].reverse().find((h) => h.sender === "lead" || h.sender === "cliente")
      ?.text || "Solicitou acompanhamento do caso.";
  const draft = await runAtendimentoAgent(db, {
    client,
    messageText: req.body?.context || lastClientMsg,
  });

  client.lastReplyDraft = draft;
  saveDatabase(db);
  return res.json({ ok: true, draft, state: sanitizeStateForClient(db) });
});

// Enviar resposta do cliente para fila de aprovação (ou direto se Modo Flex)
app.post("/api/clients/:id/reply", requireAuth, async (req, res) => {
  const db = loadDatabase();
  const client = db.clients.find((c) => c.id === req.params.id);
  if (!client) return res.status(404).json({ ok: false, error: "Contato não encontrado." });

  const text = String(req.body?.text || "").trim();
  if (!text) return res.status(400).json({ ok: false, error: "Mensagem vazia." });

  client.lastReplyDraft = text;
  client.lastContactDate = todayIsoBrazil();

  if (db.strictApprovalMode) {
    client.history.push({
      id: `h-${Date.now()}`,
      sender: "atendimento (pendente)",
      time: nowTimeLabel(),
      text: `[Aguardando aprovação] ${text}`,
    });
    db.approvals.unshift({
      id: `apr-rep-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
      actionType: "whatsapp_reply",
      category: "Atendimento",
      agent: "Atendimento & Pós-Venda IA",
      title: `Responder — ${client.name}`,
      targetContact: `${client.name} (${client.phone})`,
      proposedAction: text,
      payloadSummary: `Histórico na tela • Área: ${client.area}`,
      status: "pendente",
      createdAt: nowTimeLabel(),
      clientId: client.id,
      toPhone: normalizePhone(client.phone),
    });
    addLog(db, `Resposta para ${client.name} enviada para aprovação.`);
  } else {
    const dispatch = await sendWhatsAppMessage(db, {
      toPhone: client.phone,
      text,
    });
    client.history.push({
      id: `h-${Date.now()}`,
      sender: "atendimento",
      time: nowTimeLabel(),
      text,
    });
    addLog(
      db,
      `Resposta registrada para ${client.name}${
        dispatch.sent ? " (enviada no WhatsApp)" : ""
      }.`
    );
  }

  saveDatabase(db);
  return res.json({ ok: true, state: sanitizeStateForClient(db) });
});

// Rodar varredura do Agente de Pós-Venda (respeitando postSaleDays e evitando duplicatas)
app.post("/api/agents/pos-venda/run", requireAuth, async (req, res) => {
  const db = loadDatabase();
  const today = todayIsoBrazil();
  const postSaleDays = Math.max(1, Number(db.settings?.postSaleDays || 5));
  const ignoreDays = Boolean(req.body?.ignoreDays);
  let queued = 0;
  let skippedByDays = 0;

  for (const client of db.clients) {
    const eligibleStage = /confirmada|fechado|cliente ativo/i.test(client.stage || "");
    if (!eligibleStage) continue;

    const alreadyPending = db.approvals.some(
      (a) =>
        a.clientId === client.id &&
        a.category === "Pós-Venda" &&
        a.status === "pendente"
    );
    const alreadyApprovedRecently =
      Boolean(client.postSaleCompleted) ||
      (client.lastPostSaleDate &&
        daysBetweenIso(client.lastPostSaleDate, today) < postSaleDays * 3);

    if (alreadyPending || alreadyApprovedRecently) continue;

    const elapsedDays = daysBetweenIso(client.lastContactDate || today, today);
    if (!ignoreDays && elapsedDays < postSaleDays) {
      skippedByDays += 1;
      continue;
    }

    const msg = `Olá ${client.name}, tudo bem? Passando em nome da Dra. Jancieli Conhaqui Advocacia para saber se restou alguma dúvida sobre o andamento do seu atendimento em ${client.area}. Seguimos à disposição!`;

    if (db.strictApprovalMode) {
      db.approvals.unshift({
        id: `apr-pv-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
        actionType: "whatsapp_reply",
        category: "Pós-Venda",
        agent: "Atendimento & Pós-Venda IA",
        title: `Pós-venda (${elapsedDays}d) — ${client.name}`,
        targetContact: `${client.name} (${client.phone})`,
        proposedAction: msg,
        payloadSummary: `Prazo configurado: ${postSaleDays} dias • Etapa: ${client.stage}`,
        status: "pendente",
        createdAt: nowTimeLabel(),
        clientId: client.id,
        toPhone: normalizePhone(client.phone),
      });
      queued += 1;
    } else {
      const wa = await sendWhatsAppMessage(db, {
        toPhone: client.phone,
        text: msg,
      });
      client.postSaleCompleted = true;
      client.lastPostSaleDate = today;
      client.history.push({
        id: `h-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
        sender: "pós-venda (direto)",
        time: nowTimeLabel(),
        text: msg,
      });
      queued += 1;
      addLog(
        db,
        `Pós-venda enviado diretamente para ${client.name} (${
          wa.sent ? "WhatsApp enviado" : wa.reason
        }).`
      );
    }
  }

  addLog(
    db,
    `Agente Pós-Venda: ${queued} acompanhamento(s) gerado(s) (prazo: ${postSaleDays} dias${
      skippedByDays > 0 ? `, ${skippedByDays} aguardando completar ${postSaleDays} dias` : ""
    }).`
  );
  saveDatabase(db);
  return res.json({
    ok: true,
    queued,
    skippedByDays,
    postSaleDays,
    state: sanitizeStateForClient(db),
  });
});

// Atualizar status/regra dos Agentes de IA
app.patch("/api/agents/:id", requireAuth, (req, res) => {
  const db = loadDatabase();
  const agent = db.agents.find((a) => a.id === req.params.id);
  if (!agent) return res.status(404).json({ ok: false, error: "Agente não encontrado." });

  if (typeof req.body?.active === "boolean") agent.active = req.body.active;
  if (typeof req.body?.rule === "string" && req.body.rule.trim()) {
    agent.rule = req.body.rule.trim();
  }

  addLog(db, `Agente "${agent.name}" atualizado (${agent.active ? "Ativo" : "Pausado"}).`);
  saveDatabase(db);
  return res.json({ ok: true, state: sanitizeStateForClient(db) });
});

// Marketing: cadastrar campanha e rodar Gestor de Tráfego IA
app.post("/api/campaigns", requireAuth, async (req, res) => {
  const db = loadDatabase();
  const { adName, spend, leads, closedDeals, revenueGenerated, externalAdId } =
    req.body || {};
  if (!String(adName || "").trim()) {
    return res.status(400).json({ ok: false, error: "Nome do anúncio obrigatório." });
  }

  db.campaigns.unshift({
    id: `cmp-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
    externalAdId: String(externalAdId || "").trim(),
    adName: String(adName).trim(),
    platform: "Meta Ads",
    spend: Number(spend) || 0,
    leads: Number(leads) || 0,
    closedDeals: Number(closedDeals) || 0,
    revenueGenerated: Number(revenueGenerated) || 0,
    status: "Ativo",
  });

  await runTrafficManagerAgent(db);
  saveDatabase(db);
  return res.status(201).json({ ok: true, state: sanitizeStateForClient(db) });
});

app.post("/api/agents/trafego/sync", requireAuth, async (_req, res) => {
  const db = loadDatabase();
  const result = await runTrafficManagerAgent(db);
  saveDatabase(db);
  return res.json({ ok: true, result, state: sanitizeStateForClient(db) });
});

// Marketing: Social Media IA gerando carrossel OAB-compliant
app.post("/api/agents/social/generate", requireAuth, async (req, res) => {
  const db = loadDatabase();
  const { topic, notes, area } = req.body || {};
  if (!String(topic || "").trim()) {
    return res.status(400).json({ ok: false, error: "Informe o tema do carrossel." });
  }
  const carousel = await runSocialMediaAgent(db, { topic, notes, area });
  saveDatabase(db);
  return res.status(201).json({ ok: true, carousel, state: sanitizeStateForClient(db) });
});

// Financeiro: lançamentos, baixa, exclusão individual e conferência da manhã
app.post("/api/transactions", requireAuth, async (req, res) => {
  const db = loadDatabase();
  const { type, client, phone, description, amount, dueDate } = req.body || {};
  const numericAmount = Number(amount);
  if (!String(client || "").trim() || !String(description || "").trim() || !numericAmount) {
    return res
      .status(400)
      .json({ ok: false, error: "Cliente, descrição e valor são obrigatórios." });
  }

  const txType = ["entrada", "saída", "cobrança"].includes(type) ? type : "entrada";
  const txId = `fin-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
  const tx = {
    id: txId,
    type: txType,
    client: String(client).trim(),
    phone: String(phone || "").trim(),
    description: String(description).trim(),
    amount: numericAmount,
    dueDate: String(dueDate || "").trim(),
    status: txType === "cobrança" ? "aguardando_aprovacao" : "confirmado",
    time: nowTimeLabel(),
  };

  db.transactions.unshift(tx);

  if (txType === "cobrança") {
    const cfg = getEffectiveConfig(db);
    const pixInfo = cfg.pixKey ? ` Chave PIX: ${cfg.pixKey}.` : "";
    const message = `Olá ${tx.client}, aqui é do financeiro da Jancieli Conhaqui Advocacia. Lembramos da parcela "${tx.description}" no valor de ${formatBRL(
      numericAmount
    )}.${pixInfo} Qualquer dúvida estamos à disposição.`;

    if (db.strictApprovalMode) {
      db.approvals.unshift({
        id: `apr-fin-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
        actionType: "whatsapp_collection",
        category: "Financeiro • Cobrança",
        agent: "Financeiro IA",
        title: `Cobrança — ${tx.client} (${formatBRL(numericAmount)})`,
        targetContact: `${tx.client}${tx.phone ? ` (${tx.phone})` : ""}`,
        proposedAction: message,
        payloadSummary: `Valor: ${formatBRL(numericAmount)} • Vencimento: ${
          tx.dueDate || "Hoje"
        }`,
        status: "pendente",
        createdAt: nowTimeLabel(),
        transactionId: txId,
        toPhone: normalizePhone(tx.phone),
      });
      addLog(
        db,
        `Cobrança de ${formatBRL(numericAmount)} para ${tx.client} enviada para aprovação.`
      );
    } else {
      const wa = await sendWhatsAppMessage(db, {
        toPhone: tx.phone,
        text: message,
      });
      tx.status = wa.sent ? "enviado" : "aguardando_aprovacao";
      addLog(
        db,
        `Cobrança de ${formatBRL(numericAmount)} para ${tx.client} disparada no Modo Flex (${
          wa.sent ? "WhatsApp enviado" : wa.reason
        }).`
      );
    }
  } else {
    addLog(
      db,
      `Lançamento (${txType}) de ${formatBRL(numericAmount)} registrado para ${tx.client}.`
    );
  }

  saveDatabase(db);
  return res.status(201).json({ ok: true, state: sanitizeStateForClient(db) });
});

app.patch("/api/transactions/:id", requireAuth, (req, res) => {
  const db = loadDatabase();
  const tx = db.transactions.find((t) => t.id === req.params.id);
  if (!tx) return res.status(404).json({ ok: false, error: "Lançamento não encontrado." });

  if (req.body?.status === "pago") {
    tx.status = "confirmado";
    tx.type = "entrada";
    addLog(db, `Pagamento confirmado: ${tx.client} (${formatBRL(tx.amount)}).`);
  }
  saveDatabase(db);
  return res.json({ ok: true, state: sanitizeStateForClient(db) });
});

// Excluir lançamento financeiro individual
app.delete("/api/transactions/:id", requireAuth, (req, res) => {
  const db = loadDatabase();
  const target = db.transactions.find((t) => t.id === req.params.id);
  if (!target) {
    return res.status(404).json({ ok: false, error: "Lançamento não encontrado." });
  }
  db.transactions = db.transactions.filter((t) => t.id !== req.params.id);
  db.approvals = db.approvals.filter(
    (a) => !(a.transactionId === req.params.id && a.status === "pendente")
  );
  addLog(
    db,
    `Lançamento removido: ${target.client} (${formatBRL(target.amount)}).`
  );
  saveDatabase(db);
  return res.json({ ok: true, state: sanitizeStateForClient(db) });
});

app.post("/api/finance/morning-check", requireAuth, async (req, res) => {
  const db = loadDatabase();
  if (req.body?.openingBalance !== undefined) {
    db.morningCashCheck.openingBalance = Number(req.body.openingBalance) || 0;
  }
  const result = await runMorningFinanceAgent(db);
  saveDatabase(db);
  return res.json({ ok: true, result, state: sanitizeStateForClient(db) });
});

// Rotinas do Dia & Assistente Pessoal
app.post("/api/routines", requireAuth, (req, res) => {
  const db = loadDatabase();
  const { time, title, owner } = req.body || {};
  if (!String(title || "").trim()) {
    return res.status(400).json({ ok: false, error: "Descrição da rotina obrigatória." });
  }
  const routine = {
    id: `rot-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
    time: String(time || "").trim() || nowTimeLabel(),
    title: String(title).trim(),
    owner: String(owner || "Assistente Pessoal"),
    done: false,
  };
  db.routines.push(routine);
  addLog(db, `Rotina adicionada: ${routine.title} (${routine.owner}).`);
  saveDatabase(db);
  return res.status(201).json({ ok: true, state: sanitizeStateForClient(db) });
});

app.patch("/api/routines/:id", requireAuth, (req, res) => {
  const db = loadDatabase();
  const rot = db.routines.find((r) => r.id === req.params.id);
  if (!rot) return res.status(404).json({ ok: false, error: "Rotina não encontrada." });
  rot.done = typeof req.body?.done === "boolean" ? req.body.done : !rot.done;
  addLog(db, `Rotina ${rot.done ? "concluída" : "reaberta"}: ${rot.title}`);
  saveDatabase(db);
  return res.json({ ok: true, state: sanitizeStateForClient(db) });
});

app.delete("/api/routines/:id", requireAuth, (req, res) => {
  const db = loadDatabase();
  db.routines = db.routines.filter((r) => r.id !== req.params.id);
  saveDatabase(db);
  return res.json({ ok: true, state: sanitizeStateForClient(db) });
});

app.get("/api/morning-brief", requireAuth, (_req, res) => {
  const db = loadDatabase();
  return res.json({
    ok: true,
    briefText: buildMorningBriefText(db),
    cash: computeCashSummary(db),
    pendingCount: db.approvals.filter((a) => a.status === "pendente").length,
  });
});

app.post("/api/agents/assistente/send-morning-brief", requireAuth, async (_req, res) => {
  const db = loadDatabase();
  const result = await sendMorningBriefToLawyer(db);
  saveDatabase(db);
  return res.json({ ok: true, result, state: sanitizeStateForClient(db) });
});

/* ============================================================================
   CENTRAL DE APROVAÇÕES ("NADA SAI SEM A MINHA APROVAÇÃO")
============================================================================ */
app.post("/api/approvals/:id/approve", requireAuth, async (req, res) => {
  const db = loadDatabase();
  const target = db.approvals.find((a) => a.id === req.params.id);
  if (!target) {
    return res.status(404).json({ ok: false, error: "Item de aprovação não encontrado." });
  }

  const customText = req.body?.proposedAction;
  const finalAction =
    typeof customText === "string" && customText.trim()
      ? customText.trim()
      : target.proposedAction;

  const executionNotes = [];

  if (target.toPhone) {
    const wa = await sendWhatsAppMessage(db, {
      toPhone: target.toPhone,
      text: finalAction,
    });
    executionNotes.push(wa.sent ? "WhatsApp enviado" : `WhatsApp: ${wa.reason}`);
  }

  if (target.actionType === "whatsapp_and_calendar" && target.proposedSlot) {
    const cal = await createCalendarEvent(db, {
      summary: `Triagem Jurídica — ${target.targetContact}`,
      description: `${target.payloadSummary || ""}\nMensagem enviada: ${finalAction}`,
      startIso: target.proposedSlotStartIso,
      endIso: target.proposedSlotEndIso,
    });
    executionNotes.push(cal.created ? "Evento criado na agenda" : `Agenda: ${cal.reason}`);
  }

  if (target.actionType === "pause_meta_ad") {
    const adRes = await pauseMetaAd(db, target.externalAdId);
    executionNotes.push(adRes.paused ? "Anúncio pausado no Meta Ads" : adRes.reason);
  }

  target.status = "aprovado";
  target.proposedAction = finalAction;
  target.resolvedAt = nowTimeLabel();
  target.executionSummary = executionNotes.join(" • ") || "Aprovado internamente.";

  if (target.clientId) {
    const client = db.clients.find((c) => c.id === target.clientId);
    if (client) {
      if (target.proposedSlot) client.stage = "Reunião Confirmada";
      if (target.category === "Pós-Venda") {
        client.postSaleCompleted = true;
        client.lastPostSaleDate = todayIsoBrazil();
      }
      client.history.push({
        id: `h-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
        sender: "aprovado",
        time: nowTimeLabel(),
        text: finalAction,
      });
    }
  }

  if (target.campaignId) {
    const cmp = db.campaigns.find((c) => c.id === target.campaignId);
    if (cmp) cmp.status = "Pausado (Aprovado)";
  }

  if (target.carouselId) {
    const car = db.carousels.find((c) => c.id === target.carouselId);
    if (car) car.status = "Aprovado para Publicação";
  }

  if (target.transactionId) {
    const tx = db.transactions.find((t) => t.id === target.transactionId);
    if (tx) tx.status = "aprovado_para_envio";
  }

  addLog(
    db,
    `Aprovado pela Dra. Jancieli: "${target.title}" (${target.executionSummary}).`
  );
  saveDatabase(db);

  return res.json({
    ok: true,
    item: target,
    executionSummary: target.executionSummary,
    state: sanitizeStateForClient(db),
  });
});

app.post("/api/approvals/:id/reject", requireAuth, (req, res) => {
  const db = loadDatabase();
  const target = db.approvals.find((a) => a.id === req.params.id);
  if (!target) {
    return res.status(404).json({ ok: false, error: "Item de aprovação não encontrado." });
  }

  target.status = "rejeitado";
  target.resolvedAt = nowTimeLabel();
  addLog(db, `Rejeitado pela Dra. Jancieli: "${target.title}". Nada saiu externamente.`);
  saveDatabase(db);
  return res.json({ ok: true, state: sanitizeStateForClient(db) });
});

// Limpar apenas dados operacionais mantendo conexões configuradas (exige senha da Dra. Jancieli)
app.post("/api/reset", requireAuth, (req, res) => {
  const password = String(req.body?.password || "");
  if (password !== ADMIN_PASSWORD) {
    return res.status(403).json({
      ok: false,
      error: "Senha incorreta. Informe a senha da Dra. Jancieli para limpar os dados.",
    });
  }
  const current = loadDatabase();
  const fresh = defaultDatabase();
  fresh.connections = current.connections;
  saveDatabase(fresh);
  return res.json({ ok: true, state: sanitizeStateForClient(fresh) });
});

async function startServer() {
  await initDatabase();
  app.listen(PORT, () => {
    console.log(
      `Central Jurídica API (${defaultDatabase().firmName}) rodando na porta ${PORT}`
    );
    console.log(
      `Persistência: ${
        isSupabaseConfigured()
          ? `Supabase Cloud (${SUPABASE_TABLE})`
          : "Arquivo local (configure SUPABASE_URL e SUPABASE_SERVICE_ROLE_KEY para persistência permanente)"
      }`
    );
  });
}

startServer();