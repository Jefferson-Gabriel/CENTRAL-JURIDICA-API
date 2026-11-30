import express from "express";
import cors from "cors";
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";

const app = express();
const PORT = Number(process.env.PORT) || 3001;
const TIMEZONE = "America/Sao_Paulo";
const ADMIN_PASSWORD = String(process.env.ADMIN_PASSWORD || "jancieli2026");
const TOKEN_SECRET =
  String(process.env.TOKEN_SECRET || "").trim() ||
  crypto
    .createHash("sha256")
    .update(`${ADMIN_PASSWORD}_central_juridica_jancieli_v1`)
    .digest("hex");
const DATA_FILE = path.join(process.cwd(), "central-juridica-db.json");

// Configuração do Supabase Cloud (persistência permanente)
const SUPABASE_URL = String(process.env.SUPABASE_URL || "")
  .trim()
  .replace(/\/+$/, "");
const SUPABASE_KEY = String(
  process.env.SUPABASE_SERVICE_ROLE_KEY ||
    process.env.SUPABASE_ANON_KEY ||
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
  return Boolean(SUPABASE_URL && SUPABASE_KEY);
}

function buildSupabaseHeaders(extra = {}) {
  return {
    apikey: SUPABASE_KEY,
    Authorization: `Bearer ${SUPABASE_KEY}`,
    ...extra,
  };
}

app.use(cors());
app.use(
  express.json({
    limit: "4mb",
    verify: (req, _res, buf) => {
      req.rawBody = buf;
    },
  })
);

/* ============================================================================
   UTILITÁRIOS DE DATA, MOEDA, TELEFONE E SEGURANÇA (AUTENTICAÇÃO)
============================================================================ */

function normalizePhone(raw) {
  return String(raw || "").replace(/\D/g, "");
}

function formatBRL(value) {
  const num = Number(value) || 0;
  return num.toLocaleString("pt-BR", {
    style: "currency",
    currency: "BRL",
  });
}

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

function nowDateTimeLabel() {
  try {
    return new Date().toLocaleString("pt-BR", {
      timeZone: TIMEZONE,
      day: "2-digit",
      month: "2-digit",
      year: "numeric",
      hour: "2-digit",
      minute: "2-digit",
    });
  } catch {
    return nowTimeLabel();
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
    const y = parts.find((p) => p.type === "year")?.value || "2026";
    const m = parts.find((p) => p.type === "month")?.value || "01";
    const d = parts.find((p) => p.type === "day")?.value || "01";
    return `${y}-${m}-${d}`;
  } catch {
    return new Date().toISOString().slice(0, 10);
  }
}

function currentHourBrazil() {
  try {
    const str = new Intl.DateTimeFormat("en-GB", {
      timeZone: TIMEZONE,
      hour: "2-digit",
      hour12: false,
    }).format(new Date());
    return Number(str) || 0;
  } catch {
    return new Date().getHours();
  }
}

function daysBetweenIso(isoA, isoB) {
  try {
    const a = new Date(`${String(isoA).slice(0, 10)}T12:00:00Z`).getTime();
    const b = new Date(`${String(isoB).slice(0, 10)}T12:00:00Z`).getTime();
    if (Number.isNaN(a) || Number.isNaN(b)) return 0;
    return Math.max(0, Math.floor((b - a) / (1000 * 60 * 60 * 24)));
  } catch {
    return 0;
  }
}

function maskSecret(raw) {
  const s = String(raw || "").trim();
  if (!s) return "";
  if (s.length <= 8) return "••••••••";
  return `${s.slice(0, 4)}••••${s.slice(-4)}`;
}

function createAuthToken() {
  const payload = Buffer.from(
    JSON.stringify({
      sub: "jancieli",
      iat: Date.now(),
      exp: Date.now() + 30 * 24 * 60 * 60 * 1000,
    })
  ).toString("base64url");
  const sig = crypto
    .createHmac("sha256", TOKEN_SECRET)
    .update(payload)
    .digest("base64url");
  return `${payload}.${sig}`;
}

function verifyAuthToken(token) {
  try {
    const parts = String(token || "").split(".");
    if (parts.length !== 2) return false;
    const [payload, sig] = parts;
    const expected = crypto
      .createHmac("sha256", TOKEN_SECRET)
      .update(payload)
      .digest("base64url");
    const sigBuf = Buffer.from(sig);
    const expBuf = Buffer.from(expected);
    if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
      return false;
    }
    const decoded = JSON.parse(Buffer.from(payload, "base64url").toString("utf8"));
    return Boolean(decoded?.exp && decoded.exp > Date.now());
  } catch {
    return false;
  }
}

function requireAuth(req, res, next) {
  const authHeader = String(req.headers.authorization || "");
  const token = authHeader.startsWith("Bearer ") ? authHeader.slice(7).trim() : "";
  if (!token || !verifyAuthToken(token)) {
    return res.status(401).json({ ok: false, error: "Não autenticado ou sessão expirada." });
  }
  return next();
}

/* ============================================================================
   ESTRUTURA PADRÃO DO BANCO DE DADOS E HIDRATAÇÃO SEGURA
============================================================================ */

function defaultDatabase() {
  return {
    firmName: "Jancieli Conhaqui Advocacia",
    lawyerName: "Dra. Jancieli Conhaqui",
    architecture: "custom",
    size: "small",
    whatsappCurrent: "business",
    strictApprovalMode: true,
    lastMorningAutomationDate: null,
    settings: {
      morningBriefHour: 8,
      maxCostPerContract: 500,
      postSaleDays: 5,
      firmTrainingPrompt: "",
    },
    connections: {
      whatsappBusinessApi: {
        connected: false,
        label: "WhatsApp Business + Meta Cloud API",
        phoneNumberId: "",
        accessToken: "",
        verifyToken: "jc_advocacia_verify",
        appSecret: "",
        lawyerPersonalWhatsApp: "",
        lastSync: "Aguardando vínculo",
      },
      googleCalendar: {
        connected: false,
        label: "Agenda da Dra. Jancieli (Google Calendar)",
        calendarId: "primary",
        accessToken: "",
        webhookUrl: "",
        lastSync: "Aguardando vínculo",
      },
      financeiroPix: {
        connected: false,
        label: "Financeiro / Cobrança / PIX",
        endpointUrl: "",
        pixKeyHint: "",
        apiKey: "",
        lastSync: "Aguardando vínculo",
      },
      adsMeta: {
        connected: false,
        label: "Meta Ads & Social Media",
        adAccountId: "",
        accessToken: "",
        webhookUrl: "",
        lastSync: "Aguardando vínculo",
      },
      openai: {
        connected: false,
        label: "Motor de IA (Claude / APInex / Gemini / Groq / OpenAI)",
        provider: "claude",
        apiKey: "",
        model: "claude-haiku-5-5",
        lastSync: "Aguardando vínculo",
      },
    },
    morningCashCheck: {
      done: false,
      date: null,
      checkedAt: null,
      openingBalance: 0,
      notes: "",
    },
    approvals: [],
    routines: [],
    clients: [],
    campaigns: [],
    carousels: [],
    transactions: [],
    processAnalyses: [],
    processedMessageIds: [],
    agents: [
      {
        id: "ag-sdr",
        name: "SDR de IA (Qualificador + Agendador)",
        role: "Qualifica leads que chegam no WhatsApp, identifica área e urgência e propõe horário na agenda para aprovação.",
        requiresApproval: true,
        active: true,
        rule: "Qualificar área do direito, urgência e resumo; propor horário livre na agenda e enviar para aprovação antes de confirmar.",
      },
      {
        id: "ag-trafego",
        name: "Gestor de Tráfego IA",
        role: "Cruza cada contrato/venda fechado com o anúncio de origem e aponta anúncios com custo elevado para corte.",
        requiresApproval: true,
        active: true,
        rule: "Cruzar origem do lead com contratos fechados; submeter cortes ou pausas de anúncios caros à aprovação da Dra. Jancieli.",
      },
      {
        id: "ag-social",
        name: "Social Media IA",
        role: "Cria roteiros de carrosséis educativos de 6 slides alinhados ao Provimento 205/2021 da OAB para aprovação.",
        requiresApproval: true,
        active: true,
        rule: "Produzir conteúdo meramente informativo, sem mercantilização ou promessa de ganho, submetendo à aprovação antes de publicar.",
      },
      {
        id: "ag-financeiro",
        name: "Financeiro IA (Caixa do Dia + Cobrança)",
        role: "Confere o caixa toda manhã e prepara mensagens cordiais de cobrança com PIX para parcelas em atraso.",
        requiresApproval: true,
        active: true,
        rule: "Conferir o caixa matinal e preparar cobranças de atrasados apenas para aprovação prévia antes do envio.",
      },
      {
        id: "ag-atendimento",
        name: "Atendimento & Pós-Venda IA",
        role: "Exibe o histórico completo do cliente na tela, sugere respostas na hora e acompanha o pós-venda.",
        requiresApproval: true,
        active: true,
        rule: "Responder clientes ativos com base no histórico completo e rodar pós-venda no prazo configurado, sempre com aprovação quando ativa.",
      },
      {
        id: "ag-pessoal",
        name: "Assistente Pessoal",
        role: "Organiza agenda, rotinas do dia e envia o Resumo da Manhã no WhatsApp da Dra. Jancieli.",
        requiresApproval: true,
        active: true,
        rule: "Consolidar resumo matinal com caixa, rotinas, o que andou e o que aguarda aprovação da Dra. Jancieli Conhaqui.",
      },
    ],
    activityLog: [],
  };
}

function hydrateDatabase(raw) {
  const base = defaultDatabase();
  if (!raw || typeof raw !== "object") return base;
  return {
    ...base,
    ...raw,
    settings: {
      ...base.settings,
      ...(raw.settings || {}),
    },
    connections: {
      whatsappBusinessApi: {
        ...base.connections.whatsappBusinessApi,
        ...(raw.connections?.whatsappBusinessApi || {}),
      },
      googleCalendar: {
        ...base.connections.googleCalendar,
        ...(raw.connections?.googleCalendar || {}),
      },
      financeiroPix: {
        ...base.connections.financeiroPix,
        ...(raw.connections?.financeiroPix || {}),
      },
      adsMeta: {
        ...base.connections.adsMeta,
        ...(raw.connections?.adsMeta || {}),
      },
      openai: {
        ...base.connections.openai,
        ...(raw.connections?.openai || {}),
      },
    },
    morningCashCheck: {
      ...base.morningCashCheck,
      ...(raw.morningCashCheck || {}),
    },
    approvals: Array.isArray(raw.approvals) ? raw.approvals : [],
    routines: Array.isArray(raw.routines) ? raw.routines : [],
    clients: Array.isArray(raw.clients) ? raw.clients : [],
    campaigns: Array.isArray(raw.campaigns) ? raw.campaigns : [],
    carousels: Array.isArray(raw.carousels) ? raw.carousels : [],
    transactions: Array.isArray(raw.transactions) ? raw.transactions : [],
    processAnalyses: Array.isArray(raw.processAnalyses) ? raw.processAnalyses : [],
    processedMessageIds: Array.isArray(raw.processedMessageIds)
      ? raw.processedMessageIds
      : [],
    agents:
      Array.isArray(raw.agents) && raw.agents.length > 0 ? raw.agents : base.agents,
    activityLog: Array.isArray(raw.activityLog) ? raw.activityLog : [],
  };
}

/* ============================================================================
   VALIDAÇÃO RIGOROSA DE COERÊNCIA E TESTE REAL DE CREDENCIAIS
============================================================================ */

/**
 * Valida URLs HTTPS reais (rejeita textos aleatórios ou domínios sem formato válido).
 */
function isValidHttpsUrl(raw) {
  try {
    const s = String(raw || "").trim();
    if (!s || /\s/.test(s)) return false;
    const u = new URL(s);
    if (u.protocol !== "https:") return false;
    if (!u.hostname || !u.hostname.includes(".")) return false;
    return true;
  } catch {
    return false;
  }
}

/**
 * Valida dígito verificador de CPF brasileiro (11 dígitos).
 */
function isValidCpf(rawDigits) {
  const cpf = String(rawDigits || "").replace(/\D/g, "");
  if (cpf.length !== 11 || /^(\d)\1{10}$/.test(cpf)) return false;
  let sum = 0;
  for (let i = 0; i < 9; i++) sum += Number(cpf[i]) * (10 - i);
  let d1 = (sum * 10) % 11;
  if (d1 === 10) d1 = 0;
  if (d1 !== Number(cpf[9])) return false;
  sum = 0;
  for (let i = 0; i < 10; i++) sum += Number(cpf[i]) * (11 - i);
  let d2 = (sum * 10) % 11;
  if (d2 === 10) d2 = 0;
  return d2 === Number(cpf[10]);
}

/**
 * Valida dígito verificador de CNPJ brasileiro (14 dígitos).
 */
function isValidCnpj(rawDigits) {
  const cnpj = String(rawDigits || "").replace(/\D/g, "");
  if (cnpj.length !== 14 || /^(\d)\1{13}$/.test(cnpj)) return false;
  const calc = (base, weights) => {
    const sum = weights.reduce((acc, w, idx) => acc + Number(base[idx]) * w, 0);
    const rem = sum % 11;
    return rem < 2 ? 0 : 11 - rem;
  };
  const d1 = calc(cnpj, [5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2]);
  if (d1 !== Number(cnpj[12])) return false;
  const d2 = calc(cnpj, [6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2]);
  return d2 === Number(cnpj[13]);
}

/**
 * Valida se uma Chave PIX segue um dos 5 formatos oficiais do Banco Central:
 * CPF válido, CNPJ válido, E-mail válido, Telefone (+55/DDD) ou Chave Aleatória (UUID).
 */
function validatePixKeyFormat(raw) {
  const val = String(raw || "").trim();
  if (!val) return { ok: false, error: "Chave PIX vazia." };
  if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(val)) {
    return { ok: true, type: "Chave Aleatória (EVP)" };
  }
  if (/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(val)) {
    return { ok: true, type: "E-mail" };
  }
  const onlyDigits = val.replace(/\D/g, "");
  if (/^[\d.\-\/]+$/.test(val)) {
    if (onlyDigits.length === 11 && isValidCpf(onlyDigits)) {
      return { ok: true, type: "CPF" };
    }
    if (onlyDigits.length === 14 && isValidCnpj(onlyDigits)) {
      return { ok: true, type: "CNPJ" };
    }
  }
  if (
    /^\+?[\d\s()\-]+$/.test(val) &&
    ((onlyDigits.length === 13 && onlyDigits.startsWith("55")) ||
      (onlyDigits.length === 11 && /^[1-9]{2}9\d{8}$/.test(onlyDigits)))
  ) {
    return { ok: true, type: "Telefone" };
  }
  return {
    ok: false,
    error:
      "Chave PIX incoerente. Informe um CPF válido, CNPJ válido, E-mail, Celular com DDD (+55...) ou Chave Aleatória (UUID).",
  };
}

/**
 * Verifica a coerência e o formato mínimo real das credenciais de cada integração.
 */
function validateConnectionCoherence(key, conn = {}) {
  if (key === "whatsappBusinessApi") {
    const phoneId = String(conn.phoneNumberId || "").trim();
    const token = String(
      conn.accessToken || process.env.WHATSAPP_ACCESS_TOKEN || ""
    ).trim();
    const verifyToken = String(conn.verifyToken || "").trim();
    const lawyerPhone = String(conn.lawyerPersonalWhatsApp || "").trim();

    if (!/^\d{10,25}$/.test(phoneId)) {
      return {
        ok: false,
        error:
          "Phone Number ID inválido: deve conter apenas números (10 a 25 dígitos fornecidos pela Meta).",
      };
    }
    if (token.length < 30 || /\s/.test(token)) {
      return {
        ok: false,
        error:
          "Access Token da Meta inválido: cole o token real (mínimo 30 caracteres, sem espaços).",
      };
    }
    if (verifyToken.length < 4 || /\s/.test(verifyToken)) {
      return {
        ok: false,
        error: "Verify Token inválido (mínimo 4 caracteres, sem espaços).",
      };
    }
    if (lawyerPhone) {
      const digits = normalizePhone(lawyerPhone);
      if (digits.length < 10 || digits.length > 15) {
        return {
          ok: false,
          error:
            "WhatsApp pessoal da Dra. Jancieli inválido: informe com DDI e DDD (ex.: 5541999999999).",
        };
      }
    }
    return { ok: true };
  }

  if (key === "openai") {
    const apiKey = String(
      conn.apiKey ||
        process.env.ANTHROPIC_API_KEY ||
        process.env.CLAUDE_API_KEY ||
        process.env.APINEX_API_KEY ||
        process.env.GEMINI_API_KEY ||
        process.env.GROQ_API_KEY ||
        process.env.OPENAI_API_KEY ||
        ""
    ).trim();
    const provider = String(conn.provider || "").trim().toLowerCase();
    const model = String(conn.model || "").trim();

    if (!apiKey || /\s/.test(apiKey)) {
      return {
        ok: false,
        error: "Cole uma chave de API real sem espaços.",
      };
    }
    if (model.length < 3 || /\s/.test(model)) {
      return {
        ok: false,
        error: "Informe um nome de modelo válido (sem espaços).",
      };
    }

    if (provider === "claude") {
      if (!apiKey.startsWith("sk-ant-") || apiKey.length < 25) {
        return {
          ok: false,
          error:
            "Chave do Claude (Anthropic) incoerente: chaves oficiais começam com 'sk-ant-' e têm mais de 25 caracteres.",
        };
      }
    } else if (provider === "apinex") {
      if (!apiKey.startsWith("sk-") || apiKey.length < 20) {
        return {
          ok: false,
          error:
            "Chave do APInex incoerente: chaves reais do APInex começam com 'sk-apx-' (ou 'sk-') e têm pelo menos 20 caracteres.",
        };
      }
    } else if (provider === "gemini") {
      if (!apiKey.startsWith("AIza") || apiKey.length < 30) {
        return {
          ok: false,
          error:
            "Chave do Google Gemini incoerente: chaves do Google AI Studio começam com 'AIza' e têm cerca de 39 caracteres.",
        };
      }
    } else if (provider === "groq") {
      if (!apiKey.startsWith("gsk_") || apiKey.length < 30) {
        return {
          ok: false,
          error:
            "Chave do Groq incoerente: chaves reais começam com 'gsk_' e têm mais de 30 caracteres.",
        };
      }
    } else if (provider === "openai") {
      if (
        !apiKey.startsWith("sk-") ||
        apiKey.startsWith("sk-ant-") ||
        apiKey.startsWith("sk-apx-") ||
        apiKey.length < 20
      ) {
        return {
          ok: false,
          error:
            "Chave da OpenAI incoerente: chaves reais começam com 'sk-' e têm pelo menos 20 caracteres.",
        };
      }
    } else if (apiKey.length < 20) {
      return {
        ok: false,
        error: "Chave de API muito curta ou em formato inválido.",
      };
    }
    return { ok: true };
  }

  if (key === "googleCalendar") {
    const calendarId = String(conn.calendarId || "").trim();
    const token = String(
      conn.accessToken || process.env.GOOGLE_CALENDAR_ACCESS_TOKEN || ""
    ).trim();
    const webhookUrl = String(
      conn.webhookUrl || process.env.GOOGLE_CALENDAR_WEBHOOK_URL || ""
    ).trim();

    const validCalendarId =
      calendarId === "primary" ||
      /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(calendarId);
    if (!validCalendarId) {
      return {
        ok: false,
        error:
          "Calendar ID inválido: use 'primary' ou o e-mail/ID completo da agenda Google.",
      };
    }
    if (!token && !webhookUrl) {
      return {
        ok: false,
        error:
          "Informe o Google OAuth Access Token ou uma URL HTTPS de Webhook da Agenda.",
      };
    }
    if (token && (token.length < 25 || /\s/.test(token))) {
      return {
        ok: false,
        error:
          "Google Access Token inválido (mínimo 25 caracteres, sem espaços).",
      };
    }
    if (webhookUrl && !isValidHttpsUrl(webhookUrl)) {
      return {
        ok: false,
        error: "URL de Webhook da Agenda inválida: use um endereço completo https://...",
      };
    }
    return { ok: true };
  }

  if (key === "adsMeta") {
    const adAccountId = String(conn.adAccountId || "").trim();
    const token = String(
      conn.accessToken || process.env.META_ADS_ACCESS_TOKEN || ""
    ).trim();
    const webhookUrl = String(conn.webhookUrl || "").trim();

    if (!/^(act_)?\d{6,25}$/.test(adAccountId)) {
      return {
        ok: false,
        error:
          "Ad Account ID inválido: informe no formato 'act_1234567890' (ou apenas os números da conta).",
      };
    }
    if (token.length < 30 || /\s/.test(token)) {
      return {
        ok: false,
        error:
          "Meta Ads Access Token inválido: cole o token real da Meta (mínimo 30 caracteres, sem espaços).",
      };
    }
    if (webhookUrl && !isValidHttpsUrl(webhookUrl)) {
      return {
        ok: false,
        error: "URL de Webhook Social Media inválida: deve começar com https://",
      };
    }
    return { ok: true };
  }

  if (key === "financeiroPix") {
    const pix = String(conn.pixKeyHint || process.env.PIX_KEY || "").trim();
    const endpoint = String(
      conn.endpointUrl || process.env.FINANCE_WEBHOOK_URL || ""
    ).trim();

    if (!pix && !endpoint) {
      return {
        ok: false,
        error: "Informe uma Chave PIX válida ou uma URL HTTPS financeira.",
      };
    }
    if (pix) {
      const pixCheck = validatePixKeyFormat(pix);
      if (!pixCheck.ok) return pixCheck;
    }
    if (endpoint && !isValidHttpsUrl(endpoint)) {
      return {
        ok: false,
        error: "Endpoint financeiro inválido: informe uma URL completa começando com https://",
      };
    }
    return { ok: true };
  }

  return { ok: false, error: "Tipo de integração desconhecido." };
}

function hasRequiredConnectionFields(key, conn = {}) {
  return validateConnectionCoherence(key, conn).ok;
}

/**
 * Testa alcance real de uma URL HTTPS externa (rejeita domínios falsos/inexistentes).
 */
async function probeHttpsEndpoint(url) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 6000);
  try {
    const resp = await fetch(url, {
      method: "HEAD",
      signal: controller.signal,
    }).catch(() =>
      fetch(url, { method: "GET", signal: controller.signal })
    );
    clearTimeout(timer);
    if (resp && resp.status < 500) {
      return { ok: true, status: resp.status };
    }
    return {
      ok: false,
      error: `O servidor informado respondeu com erro HTTP ${resp?.status || 500}.`,
    };
  } catch (err) {
    clearTimeout(timer);
    return {
      ok: false,
      error: `Não foi possível alcançar a URL informada (${err?.message || "domínio inacessível"}).`,
    };
  }
}

/**
 * Executa a validação completa (coerência de formato + teste real na API externa).
 * Nenhuma conta é marcada como vinculada sem passar por esta verificação.
 */
async function verifyConnectionLive(db, key, candidateConn) {
  const formatCheck = validateConnectionCoherence(key, candidateConn);
  if (!formatCheck.ok) {
    return { ok: false, message: formatCheck.error };
  }

  const tempDb = hydrateDatabase(JSON.parse(JSON.stringify(db)));
  tempDb.connections[key] = candidateConn;
  const cfg = getEffectiveConfig(tempDb);

  if (key === "whatsappBusinessApi") {
    try {
      const resp = await fetch(
        `https://graph.facebook.com/v21.0/${encodeURIComponent(cfg.whatsappPhoneId)}`,
        { headers: { Authorization: `Bearer ${cfg.whatsappToken}` } }
      );
      const data = await resp.json().catch(() => ({}));
      if (resp.ok && data?.id) {
        return {
          ok: true,
          lastSyncLabel: `Verificado (${data.display_phone_number || cfg.whatsappPhoneId}) às ${nowTimeLabel()}`,
          message: `WhatsApp conectado e verificado na Meta! Número: ${
            data.display_phone_number || cfg.whatsappPhoneId
          }`,
        };
      }
      return {
        ok: false,
        message: `Meta recusou as credenciais (${resp.status}): ${
          data?.error?.message || "Verifique o Phone Number ID e o Access Token."
        }`,
      };
    } catch (err) {
      return { ok: false, message: `Erro de rede ao validar Meta WhatsApp: ${err.message}` };
    }
  }

  if (key === "openai") {
    try {
      const aiTest = await testAiProviderGeneration(cfg);
      if (aiTest.ok) {
        return {
          ok: true,
          resolvedProvider: aiTest.provider,
          resolvedModel: aiTest.model,
          lastSyncLabel: `${aiTest.label} às ${nowTimeLabel()}`,
          message: aiTest.message,
        };
      }
      return { ok: false, message: aiTest.message };
    } catch (err) {
      return { ok: false, message: `Erro de rede ao testar IA: ${err.message}` };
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
        if (resp.ok && data?.id) {
          return {
            ok: true,
            lastSyncLabel: `Google Calendar OK às ${nowTimeLabel()}`,
            message: `Google Calendar conectado: ${data.summary || cfg.calendarId}`,
          };
        }
        return {
          ok: false,
          message: `Google Calendar recusou (${resp.status}): ${
            data?.error?.message || "Token OAuth inválido ou expirado."
          }`,
        };
      } catch (err) {
        return { ok: false, message: `Erro de rede Google Calendar: ${err.message}` };
      }
    }
    if (cfg.calendarWebhookUrl) {
      const probe = await probeHttpsEndpoint(cfg.calendarWebhookUrl);
      if (!probe.ok) return { ok: false, message: probe.error };
      return {
        ok: true,
        lastSyncLabel: `Webhook verificado às ${nowTimeLabel()}`,
        message: "Webhook de agenda alcançável e validado com sucesso.",
      };
    }
    return {
      ok: false,
      message: "Informe o Access Token do Google Calendar ou uma URL HTTPS válida.",
    };
  }

  if (key === "adsMeta") {
    try {
      const acct = cfg.metaAdAccountId.startsWith("act_")
        ? cfg.metaAdAccountId
        : `act_${cfg.metaAdAccountId}`;
      const resp = await fetch(
        `https://graph.facebook.com/v21.0/${encodeURIComponent(
          acct
        )}?fields=id,name,account_status&access_token=${encodeURIComponent(
          cfg.metaAdsToken
        )}`
      );
      const data = await resp.json().catch(() => ({}));
      if (resp.ok && data?.id) {
        return {
          ok: true,
          normalizedAdAccountId: acct,
          lastSyncLabel: `Meta Ads OK (${data.name || acct}) às ${nowTimeLabel()}`,
          message: `Conta Meta Ads verificada com sucesso: ${data.name || acct}!`,
        };
      }
      return {
        ok: false,
        message: `Meta Ads recusou (${resp.status}): ${
          data?.error?.message || "Verifique o Ad Account ID e o Access Token."
        }`,
      };
    } catch (err) {
      return { ok: false, message: `Erro de rede Meta Ads: ${err.message}` };
    }
  }

  if (key === "financeiroPix") {
    const parts = [];
    if (cfg.pixKey) {
      const pixCheck = validatePixKeyFormat(cfg.pixKey);
      if (!pixCheck.ok) return { ok: false, message: pixCheck.error };
      parts.push(`PIX (${pixCheck.type})`);
    }
    if (cfg.financeWebhookUrl) {
      const probe = await probeHttpsEndpoint(cfg.financeWebhookUrl);
      if (!probe.ok) return { ok: false, message: probe.error };
      parts.push("Endpoint HTTPS OK");
    }
    return {
      ok: true,
      lastSyncLabel: `${parts.join(" + ")} às ${nowTimeLabel()}`,
      message: `Financeiro validado com sucesso (${parts.join(" + ")}).`,
    };
  }

  return { ok: false, message: "Conexão não encontrada." };
}

/* ============================================================================
   CAMADA DE PERSISTÊNCIA HÍBRIDA (MEMÓRIA + SUPABASE CLOUD + BACKUP JSON)
============================================================================ */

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
    const url = `${SUPABASE_URL}/rest/v1/${encodeURIComponent(SUPABASE_TABLE)}`;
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

  const selectedProvider =
    db.connections.openai.provider || process.env.AI_PROVIDER || "";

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
// EXIGE validação de coerência + teste real na API externa antes de vincular!
app.post("/api/connections", requireAuth, async (req, res) => {
  const db = loadDatabase();
  const { key, fields } = req.body || {};
  if (!key || !db.connections[key] || typeof fields !== "object") {
    return res.status(400).json({ ok: false, error: "Conexão inválida." });
  }

  const current = db.connections[key];

  // Desvincular conta explicitamente
  if (fields.connected === false) {
    const cleared = { ...current, connected: false, lastSync: "Desvinculado" };
    if ("apiKey" in cleared) cleared.apiKey = "";
    if ("accessToken" in cleared) cleared.accessToken = "";
    if ("appSecret" in cleared) cleared.appSecret = "";
    db.connections[key] = cleared;
    addLog(db, `Conta desvinculada: "${current.label}".`);
    saveDatabase(db);
    return res.json({
      ok: true,
      message: `"${current.label}" desvinculada.`,
      state: sanitizeStateForClient(db),
    });
  }

  const candidateConn = { ...current };
  for (const [k, v] of Object.entries(fields)) {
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
    candidateConn[k] = typeof v === "string" ? v.trim() : v;
  }

  const verification = await verifyConnectionLive(db, key, candidateConn);
  if (!verification.ok) {
    return res.status(400).json({
      ok: false,
      error: verification.message,
    });
  }

  if (verification.resolvedProvider) candidateConn.provider = verification.resolvedProvider;
  if (verification.resolvedModel) candidateConn.model = verification.resolvedModel;
  if (verification.normalizedAdAccountId) {
    candidateConn.adAccountId = verification.normalizedAdAccountId;
  }

  db.connections[key] = {
    ...candidateConn,
    connected: true,
    lastSync: verification.lastSyncLabel || `Verificado às ${nowTimeLabel()}`,
  };
  addLog(db, `Conta validada e vinculada: "${current.label}".`);
  saveDatabase(db);
  return res.json({
    ok: true,
    message: verification.message,
    state: sanitizeStateForClient(db),
  });
});

// Teste real de conectividade (usa a mesma validação rigorosa e só salva se a API confirmar)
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
    candidateConn[k] = typeof v === "string" ? v.trim() : v;
  }

  const verification = await verifyConnectionLive(db, key, candidateConn);
  if (!verification.ok) {
    return res.json({
      ok: false,
      message: verification.message,
    });
  }

  if (verification.resolvedProvider) candidateConn.provider = verification.resolvedProvider;
  if (verification.resolvedModel) candidateConn.model = verification.resolvedModel;
  if (verification.normalizedAdAccountId) {
    candidateConn.adAccountId = verification.normalizedAdAccountId;
  }

  db.connections[key] = {
    ...candidateConn,
    connected: true,
    lastSync: verification.lastSyncLabel || `Verificado às ${nowTimeLabel()}`,
  };
  addLog(db, `Conexão testada e vinculada: "${db.connections[key].label}".`);
  saveDatabase(db);

  return res.json({
    ok: true,
    message: verification.message,
    state: sanitizeStateForClient(db),
  });
});

/* ============================================================================
   ANALISADOR ECONÔMICO DE PROCESSOS PDF (200 A 400+ PÁGINAS — MAP-REDUCE + RAG)
============================================================================ */

// Etapa 1 (Map): extrai fatos jurídicos essenciais de um bloco limpo (~26 KB)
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

  const systemPrompt = `Você é o Analista Processual Sênior do escritório Jancieli Conhaqui Advocacia.
Você está analisando o bloco ${chunkIndex || 1} de ${totalChunks || 1} (páginas ${
    pageRange || "?"
  }) do processo "${fileName || "Processo.pdf"}".
Foco solicitado: ${focusArea || "Análise Jurídica Completa"}.
${customInstruction ? `Instrução específica da advogada: ${customInstruction}` : ""}

REGRAS DE ECONOMIA E PRECISÃO:
- Extraia em tópicos objetivos e densos APENAS o que tem relevância jurídica neste trecho: número do processo, juízo/vara, partes, advogados, datas marcantes, valores, pedidos principais, teses de defesa, provas/laudos/depoimentos, decisões/despachos/sentenças/acórdãos, prazos e nulidades ou prescrição.
- SEMPRE cite o número da página entre colchetes [p. X] ao lado de cada fato importante.
- Ignore burocracias sem valor (assinaturas digitais, juntadas vazias, custas simples).
- Seja fiel aos autos: nunca invente dado que não conste no texto.`;

  const ai = await callAiWithUsage(db, {
    systemPrompt,
    userPrompt: cleanText.slice(0, 32000),
    temperature: 0.15,
    maxTokens: 1100,
  });

  if (!ai.ok) {
    return res.status(ai.status || 502).json({
      ok: false,
      retryable: Boolean(ai.retryable),
      error: ai.error || "Falha ao analisar bloco do processo.",
    });
  }

  return res.json({
    ok: true,
    summary: ai.text,
    provider: ai.provider,
    model: ai.model,
    usage: {
      inputTokens: ai.inputTokens || 0,
      outputTokens: ai.outputTokens || 0,
    },
  });
});

// Etapa 2 (Reduce): consolida todos os blocos em um Dossiê Jurídico completo e compacto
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

  const summaries = Array.isArray(chunkSummaries) ? chunkSummaries : [];
  if (summaries.length === 0) {
    return res
      .status(400)
      .json({ ok: false, error: "Nenhum resumo de bloco recebido para consolidação." });
  }

  const combinedBlocks = summaries
    .map(
      (c, i) =>
        `=== BLOCO ${i + 1} (Páginas ${c.pageRange || "?"}) ===\n${String(
          c.summary || ""
        )}`
    )
    .join("\n\n")
    .slice(0, 60000);

  const systemPrompt = `Você é o Advogado Parecerista Sênior da Dra. Jancieli Conhaqui Advocacia.
Consolide os extratos abaixo do processo "${fileName || "Processo.pdf"}" (${
    analyzedPages || 0
  } de ${totalPages || 0} páginas analisadas) em um DOSSIÊ JURÍDICO EXECUTIVO claro, estruturado e pronto para atuação estratégica.
Foco: ${focusArea || "Análise Jurídica Completa"}.
${customInstruction ? `Instrução específica da Dra. Jancieli: ${customInstruction}` : ""}

ESTRUTURA OBRIGATÓRIA DO DOSSIÊ:
1. FICHA DO PROCESSO (Número, Vara/Tribunal, Classe, Partes, Valor da Causa, Fase Atual).
2. SÍNTESE CRONOLÓGICA DOS FATOS E ANDAMENTOS (com referências [p. X]).
3. PEDIDOS DO AUTOR x TESES DA DEFESA (principais controvérsias).
4. PROVAS, LAUDOS, AUDIÊNCIAS E DECISÕES RELEVANTES (sentença/acórdão/tutelas com [p. X]).
5. PONTOS CRÍTICOS, RISCOS, PRESCRIÇÃO/DECADÊNCIA E PRAZOS.
6. PRÓXIMOS PASSOS ESTRATÉGICOS RECOMENDADOS PARA A DRA. JANCIELI.

Seja rigoroso com as referências de página [p. X] e nunca invente informações ausentes nos extratos.`;

  const ai = await callAiWithUsage(db, {
    systemPrompt,
    userPrompt: combinedBlocks,
    temperature: 0.2,
    maxTokens: 2600,
  });

  if (!ai.ok) {
    return res.status(ai.status || 502).json({
      ok: false,
      retryable: Boolean(ai.retryable),
      error: ai.error || "Falha ao consolidar dossiê do processo.",
    });
  }

  const totalInputTokens =
    Number(tokenStats?.inputTokens || 0) + Number(ai.inputTokens || 0);
  const totalOutputTokens =
    Number(tokenStats?.outputTokens || 0) + Number(ai.outputTokens || 0);

  const record = {
    id: `proc-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
    fileName: String(fileName || "Processo.pdf"),
    createdAt: nowDateTimeLabel(),
    totalPages: Number(totalPages || 0),
    analyzedPages: Number(analyzedPages || 0),
    scannedPages: Number(scannedPages || 0),
    mode: mode === "full" ? "full" : "economy",
    focusArea: String(focusArea || "Análise Jurídica Completa"),
    analysis: ai.text,
    provider: ai.provider,
    model: ai.model,
    inputTokens: totalInputTokens,
    outputTokens: totalOutputTokens,
    charsSavedPct: Number(tokenStats?.charsSavedPct || 0),
    qaHistory: [],
  };

  if (!Array.isArray(db.processAnalyses)) db.processAnalyses = [];
  db.processAnalyses.unshift(record);
  if (db.processAnalyses.length > 40) {
    db.processAnalyses = db.processAnalyses.slice(0, 40);
  }

  addLog(
    db,
    `Processo analisado pela IA: "${record.fileName}" (${record.analyzedPages}/${record.totalPages} págs • ${
      totalInputTokens + totalOutputTokens
    } tokens).`
  );
  saveDatabase(db);

  return res.status(201).json({
    ok: true,
    record,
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