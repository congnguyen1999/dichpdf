import express from 'express';
import type { Request, Response } from 'express';
import path from 'node:path';
import fs from 'node:fs';
import { GoogleGenAI } from '@google/genai';
import { initializeApp, getApps, getApp } from 'firebase-admin/app';
import { getAuth } from 'firebase-admin/auth';
import { PDFDocument } from 'pdf-lib';

const PORT = Number(process.env['PORT'] || 3000);
const API_ONLY = process.env['API_ONLY'] === '1';
const GUEST_MAX_PAGES = 3;
const GUEST_WINDOW_MS = 10 * 60 * 1000;
const GUEST_MAX_REQUESTS_PER_WINDOW = 40;
const guestRateBuckets = new Map<string, { count: number; resetAt: number }>();

function checkGuestRateLimit(req: Request): boolean {
  const key = (req.ip || req.socket.remoteAddress || 'guest').slice(0, 64);
  const now = Date.now();
  const entry = guestRateBuckets.get(key);
  if (!entry || now >= entry.resetAt) {
    guestRateBuckets.set(key, { count: 1, resetAt: now + GUEST_WINDOW_MS });
    return true;
  }
  if (entry.count >= GUEST_MAX_REQUESTS_PER_WINDOW) {
    return false;
  }
  entry.count += 1;
  return true;
}

function readFirebaseProjectId(): string | undefined {
  try {
    const configPath = path.resolve(process.cwd(), 'firebase-applet-config.json');
    if (!fs.existsSync(configPath)) return undefined;
    const raw = JSON.parse(fs.readFileSync(configPath, 'utf-8')) as { projectId?: unknown };
    const projectId = typeof raw.projectId === 'string' ? raw.projectId.trim() : '';
    if (!projectId || projectId === 'remixed-project-id') return undefined;
    return projectId;
  } catch {
    return undefined;
  }
}

const FIREBASE_PROJECT_ID = readFirebaseProjectId();
const firebaseAdminApp = FIREBASE_PROJECT_ID
  ? (getApps().length ? getApp() : initializeApp({ projectId: FIREBASE_PROJECT_ID }))
  : null;

interface CallerAuth {
  isAuthenticated: boolean;
  uid?: string;
  email?: string;
}

async function resolveOptionalAuth(req: Request, res: Response): Promise<CallerAuth | null> {
  const authHeader = req.headers.authorization || '';
  const match = authHeader.match(/^Bearer\s+(.+)$/i);
  const idToken = match?.[1]?.trim() || '';
  if (!idToken) {
    return { isAuthenticated: false };
  }

  if (!firebaseAdminApp) {
    res.status(503).json({
      error: 'Máy chủ chưa được cấu hình Firebase Authentication.'
    });
    return null;
  }

  try {
    const decoded = await getAuth(firebaseAdminApp).verifyIdToken(idToken);
    if (!decoded.email_verified) {
      res.status(403).json({
        error: 'Email của tài khoản chưa được xác minh. Vui lòng sử dụng tài khoản Google đã xác minh.'
      });
      return null;
    }
    return { isAuthenticated: true, uid: decoded.uid, email: decoded.email };
  } catch {
    res.status(401).json({
      error: 'Phiên đăng nhập không hợp lệ hoặc đã hết hạn. Vui lòng đăng nhập lại.'
    });
    return null;
  }
}

async function verifyRequestAuth(req: Request, res: Response): Promise<{ uid: string; email?: string } | null> {
  const caller = await resolveOptionalAuth(req, res);
  if (!caller) return null;
  if (!caller.isAuthenticated || !caller.uid) {
    res.status(401).json({
      error: 'Vui lòng đăng nhập hoặc tạo tài khoản để sử dụng tính năng này.'
    });
    return null;
  }
  return { uid: caller.uid, email: caller.email };
}

const ALLOWED_MULTIMODAL_MIME_TYPES = new Set([
  'application/pdf',
  'image/png',
  'image/jpeg',
  'image/webp',
  'image/gif',
  'text/html',
  'text/plain'
]);

const VALID_MODELS = new Set([
  'gemini-helium',
  'gemini-3.5-flash-lite'
]);

function getGeminiApiKey(): string {
  return (process.env['GEMINI_API_KEY'] || '').trim();
}

function createAiClient(): GoogleGenAI {
  const apiKey = getGeminiApiKey();
  if (!apiKey) {
    throw new Error('Máy chủ chưa được cấu hình GEMINI_API_KEY. Vui lòng kiểm tra Settings > Secrets.');
  }
  return new GoogleGenAI({
    apiKey,
    httpOptions: {
      headers: { 'User-Agent': 'aistudio-build' }
    }
  });
}

function resolveModel(requested?: unknown): string {
  const raw = typeof requested === 'string' ? requested.trim() : '';
  if (VALID_MODELS.has(raw)) {
    return raw;
  }
  switch (raw) {
    case 'gemini-flash-lite-latest':
      return 'gemini-3.5-flash-lite';
    case 'gemini-3.6-flash-high':
    case 'gemini-3.6-flash':
    case 'gemini-flash-latest':
    case 'gemini-pro-latest':
    case 'gemini-2.5-flash':
    case 'gemini-2.5-pro':
    default:
      return 'gemini-helium';
  }
}

function stripBase64Prefix(raw: string): string {
  const idx = raw.indexOf(',');
  return idx !== -1 && raw.slice(0, idx).includes(';base64') ? raw.slice(idx + 1) : raw;
}

function estimateTokens(data: string, mimeType: string): number {
  if (mimeType === 'text/html' || mimeType === 'text/plain') {
    return Math.max(1, Math.ceil(data.length / 3.5));
  }
  const rawBytes = (data.length * 3) / 4;
  return Math.max(1, Math.ceil(rawBytes / 4));
}

function isHtmlIncomplete(html: string): boolean {
  if (!html || html.length < 50) return false;
  const trimmed = html.trim();
  if (/<[a-z!/][^>]*$/i.test(trimmed)) {
    return true;
  }
  const hasHtmlOpen = /<html/i.test(trimmed) || /<!DOCTYPE/i.test(trimmed) || /<body/i.test(trimmed);
  const hasHtmlClose = /<\/html\s*>/i.test(trimmed) || /<\/body\s*>/i.test(trimmed);
  return hasHtmlOpen && !hasHtmlClose;
}

function mergeContinuationHtml(existingHtml: string, continuationChunk: string): string {
  if (!continuationChunk) return existingHtml;
  let chunk = continuationChunk.trim();

  const codeBlockMatch = chunk.match(/^```(?:html|xml)?\s*\n?([\s\S]*?)(?:\n?```)?$/i);
  if (codeBlockMatch?.[1]) {
    chunk = codeBlockMatch[1].trim();
  } else {
    const innerMatch = chunk.match(/```(?:html|xml)?\s*\n?([\s\S]*?)(?:\n?```|$)/i);
    if (innerMatch?.[1]) {
      chunk = innerMatch[1].trim();
    }
  }

  const bodyMatch = chunk.match(/<body[^>]*>([\s\S]*)/i);
  if (bodyMatch?.[1]) {
    chunk = bodyMatch[1].trim();
  }

  const base = existingHtml
    .replace(/<\/body\s*>[\s\S]*<\/html\s*>/gi, '')
    .replace(/<\/html\s*>/gi, '')
    .replace(/<\/body\s*>/gi, '')
    .trimEnd();

  return `${base}\n${chunk}`;
}

function getErrorStatusAndMessage(err: unknown): { status: number; message: string } {
  const rawMessage = err instanceof Error ? err.message : String(err || 'Lỗi không xác định từ máy chủ Gemini.');
  if (/GEMINI_API_KEY|API_KEY_INVALID|API key not valid/i.test(rawMessage)) {
    return { status: 400, message: rawMessage };
  }
  if (/PERMISSION_DENIED|\b403\b/i.test(rawMessage)) {
    return { status: 403, message: rawMessage };
  }
  if (/RESOURCE_EXHAUSTED|\b429\b|quota|rate limit/i.test(rawMessage)) {
    return { status: 429, message: rawMessage };
  }
  if (/NOT_FOUND|\b404\b/i.test(rawMessage)) {
    return { status: 404, message: rawMessage };
  }
  return { status: 500, message: rawMessage };
}

interface IncomingInputPart {
  type?: string;
  text?: string;
  data?: string;
  mimeType?: string;
  mime_type?: string;
}

const app = express();
app.disable('x-powered-by');
app.use((_req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  next();
});
app.use(express.json({ limit: '100mb' }));

app.get('/api/gemini/status', (_req: Request, res: Response) => {
  res.json({
    configured: Boolean(getGeminiApiKey()),
    authRequired: false,
    guestMaxPages: GUEST_MAX_PAGES
  });
});

app.post('/api/gemini/test', async (req: Request, res: Response) => {
  const caller = await verifyRequestAuth(req, res);
  if (!caller) return;

  const startTime = Date.now();
  try {
    const ai = createAiClient();
    const interaction = await ai.interactions.create({
      model: 'gemini-3.5-flash-lite',
      input: 'Reply with OK.',
      store: false
    });
    const elapsed = ((Date.now() - startTime) / 1000).toFixed(2);
    const reply = (interaction.output_text || 'OK').trim().slice(0, 40);
    res.json({
      success: true,
      message: `Kết nối thành công tới Google Gemini API (${elapsed}s)! Phản hồi: "${reply}"`
    });
  } catch (err) {
    const { message } = getErrorStatusAndMessage(err);
    res.status(200).json({
      success: false,
      message: `Lỗi kết nối Google Gemini API: ${message}`
    });
  }
});

app.post('/api/gemini/count-tokens', async (req: Request, res: Response) => {
  const caller = await verifyRequestAuth(req, res);
  if (!caller) return;

  const body = req.body as { data?: unknown; mimeType?: unknown };
  const rawData = typeof body?.data === 'string' ? body.data : '';
  const mimeType = typeof body?.mimeType === 'string' ? body.mimeType : 'text/plain';

  if (!rawData) {
    res.status(400).json({ error: 'Thiếu dữ liệu cần đếm token.' });
    return;
  }

  const safeMime = ALLOWED_MULTIMODAL_MIME_TYPES.has(mimeType) ? mimeType : 'text/plain';

  try {
    const ai = createAiClient();
    const cleanData = safeMime === 'text/html' || safeMime === 'text/plain'
      ? rawData
      : stripBase64Prefix(rawData);
    const contentParts = safeMime === 'text/html' || safeMime === 'text/plain'
      ? [{ text: cleanData }]
      : [{ inlineData: { data: cleanData, mimeType: safeMime } }];
    const result = await ai.models.countTokens({
      model: 'gemini-2.5-flash',
      contents: [{ parts: contentParts as unknown as Record<string, unknown>[] }]
    });
    res.json({ totalTokens: result.totalTokens || estimateTokens(rawData, safeMime) });
  } catch {
    res.json({ totalTokens: estimateTokens(rawData, safeMime) });
  }
});

app.post('/api/gemini/generate', async (req: Request, res: Response) => {
  const caller = await resolveOptionalAuth(req, res);
  if (!caller) return;

  const isGuest = !caller.isAuthenticated;

  const body = req.body as {
    model?: unknown;
    systemInstruction?: unknown;
    parts?: unknown;
    useGoogleSearch?: unknown;
    responseFormat?: unknown;
    maxRounds?: unknown;
    checkIncompleteHtml?: unknown;
    continuationInstruction?: unknown;
    uploadedAsFileIfLarge?: unknown;
    pageNumber?: unknown;
    pageCount?: unknown;
  };

  if (!body || typeof body !== 'object') {
    res.status(400).json({ error: 'Yêu cầu không hợp lệ.' });
    return;
  }

  if (isGuest) {
    if (!checkGuestRateLimit(req)) {
      res.status(429).json({
        code: 'AUTH_REQUIRED_RATE_LIMIT',
        error: 'Bạn đã đạt giới hạn lượt thử của chế độ khách. Vui lòng đăng nhập hoặc tạo tài khoản miễn phí để dịch không giới hạn.'
      });
      return;
    }

    const reqPageNum = typeof body.pageNumber === 'number' && Number.isFinite(body.pageNumber)
      ? Math.floor(body.pageNumber)
      : undefined;
    const reqPageCount = typeof body.pageCount === 'number' && Number.isFinite(body.pageCount)
      ? Math.floor(body.pageCount)
      : undefined;

    if ((reqPageNum !== undefined && reqPageNum > GUEST_MAX_PAGES) || (reqPageCount !== undefined && reqPageCount > GUEST_MAX_PAGES)) {
      res.status(401).json({
        code: 'AUTH_REQUIRED_PAGE_LIMIT',
        error: `Khách chưa đăng nhập chỉ được dịch tối đa ${GUEST_MAX_PAGES} trang. Vui lòng đăng nhập hoặc tạo tài khoản miễn phí để dịch không giới hạn số trang.`
      });
      return;
    }
  }

  const rawParts = Array.isArray(body.parts) ? (body.parts as IncomingInputPart[]) : [];
  if (rawParts.length === 0) {
    res.status(400).json({ error: 'Thiếu nội dung đầu vào (parts).' });
    return;
  }

  const model = resolveModel(body.model);
  const systemInstruction = typeof body.systemInstruction === 'string' && body.systemInstruction.trim()
    ? body.systemInstruction
    : undefined;
  const useGoogleSearch = Boolean(body.useGoogleSearch);
  const checkIncompleteHtml = Boolean(body.checkIncompleteHtml);
  const maxRoundsRaw = typeof body.maxRounds === 'number' && Number.isFinite(body.maxRounds)
    ? Math.floor(body.maxRounds)
    : 1;
  const maxRounds = isGuest
    ? Math.max(1, Math.min(2, maxRoundsRaw))
    : Math.max(1, Math.min(8, maxRoundsRaw));
  const continuationInstruction = typeof body.continuationInstruction === 'string'
    ? body.continuationInstruction
    : 'Hãy viết tiếp chính xác từ vị trí bị dừng cho đến hết toàn bộ tài liệu gốc. KHÔNG lặp lại phần đã viết.';

  const responseFormat = body.responseFormat && typeof body.responseFormat === 'object'
    ? (body.responseFormat as Record<string, unknown>)
    : undefined;

  let ai: GoogleGenAI;
  try {
    ai = createAiClient();
  } catch (err) {
    const { status, message } = getErrorStatusAndMessage(err);
    res.status(status).json({ error: message });
    return;
  }

  const contentBlocks: Record<string, unknown>[] = [];
  for (const part of rawParts) {
    if (!part || typeof part !== 'object') continue;
    if (part.type === 'text' && typeof part.text === 'string') {
      contentBlocks.push({ type: 'text', text: part.text });
    } else if ((part.type === 'image' || part.type === 'document' || part.type === 'inlineData') && typeof part.data === 'string') {
      const mime = (part.mime_type || part.mimeType || '').trim();
      if (!ALLOWED_MULTIMODAL_MIME_TYPES.has(mime)) {
        res.status(400).json({ error: `Định dạng tệp không được hỗ trợ: ${mime || 'unknown'}` });
        return;
      }
      const cleanData = stripBase64Prefix(part.data);
      if (mime === 'text/html' || mime === 'text/plain') {
        let decodedText = cleanData;
        try {
          decodedText = Buffer.from(cleanData, 'base64').toString('utf-8');
        } catch {
          decodedText = cleanData;
        }
        contentBlocks.push({ type: 'text', text: decodedText });
      } else if (mime.startsWith('image/')) {
        contentBlocks.push({ type: 'image', mime_type: mime, data: cleanData });
      } else {
        if (isGuest && mime === 'application/pdf') {
          let pageCount = 0;
          try {
            const pdfDoc = await PDFDocument.load(Buffer.from(cleanData, 'base64'), {
              ignoreEncryption: true
            });
            pageCount = pdfDoc.getPageCount();
          } catch {
            res.status(400).json({ error: 'Tệp PDF không hợp lệ hoặc không thể đọc số trang.' });
            return;
          }
          if (pageCount > GUEST_MAX_PAGES) {
            res.status(401).json({
              code: 'AUTH_REQUIRED_PAGE_LIMIT',
              error: `Khách chưa đăng nhập chỉ được dịch tối đa ${GUEST_MAX_PAGES} trang. Tệp hiện có ${pageCount} trang — vui lòng đăng nhập hoặc tạo tài khoản miễn phí để dịch không giới hạn số trang.`
            });
            return;
          }
        }
        contentBlocks.push({ type: 'document', mime_type: mime, data: cleanData });
      }
    }
  }

  if (contentBlocks.length === 0) {
    res.status(400).json({ error: 'Không có khối nội dung hợp lệ để gửi tới Gemini.' });
    return;
  }

  try {
    let accumulatedText = '';
    let conversationInput: unknown = contentBlocks;

    for (let round = 1; round <= maxRounds; round++) {
      const requestPayload: Record<string, unknown> = {
        model,
        input: conversationInput,
        store: false,
        stream: false
      };
      if (systemInstruction) {
        requestPayload['system_instruction'] = systemInstruction;
      }
      if (useGoogleSearch) {
        requestPayload['tools'] = [{ type: 'google_search' }];
      }
      if (responseFormat) {
        requestPayload['response_format'] = responseFormat;
      }

      const interaction = (await ai.interactions.create(
        requestPayload as unknown as Parameters<typeof ai.interactions.create>[0]
      )) as { output_text?: string; steps?: unknown[] };

      const chunkText = interaction.output_text || '';
      if (!chunkText && round === 1) {
        res.status(502).json({
          error: 'Gemini không trả về kết quả (có thể do lỗi hệ thống hoặc bộ lọc). Vui lòng thử lại.'
        });
        return;
      }

      if (round === 1) {
        accumulatedText = chunkText;
      } else {
        accumulatedText = mergeContinuationHtml(accumulatedText, chunkText);
      }

      const shouldContinue =
        maxRounds > 1 &&
        round < maxRounds &&
        checkIncompleteHtml &&
        isHtmlIncomplete(accumulatedText);

      if (!shouldContinue) {
        break;
      }

      const priorTurns: Record<string, unknown>[] = Array.isArray(conversationInput) &&
        (conversationInput[0] as Record<string, unknown> | undefined)?.['type'] === 'user_input'
        ? [...(conversationInput as Record<string, unknown>[])]
        : [{ type: 'user_input', content: contentBlocks }];

      const prevSteps = Array.isArray(interaction.steps) ? (interaction.steps as unknown as Record<string, unknown>[]) : [];
      const snippetTail = chunkText.slice(-80).replace(/\n/g, ' ');
      priorTurns.push(...prevSteps);
      priorTurns.push({
        type: 'user_input',
        content: [{ type: 'text', text: `${continuationInstruction}\n(Vị trí dừng gần nhất: "...${snippetTail}...")` }]
      });
      conversationInput = priorTurns;
    }

    res.json({ text: accumulatedText });
  } catch (err) {
    const { status, message } = getErrorStatusAndMessage(err);
    res.status(status).json({ error: message });
  }
});

if (!API_ONLY) {
  const distDir = path.resolve(process.cwd(), 'dist', 'browser');
  const indexHtml = path.join(distDir, 'index.html');

  if (fs.existsSync(distDir)) {
    app.use(express.static(distDir));
    app.use((req: Request, res: Response, next) => {
      if (req.method !== 'GET' || req.path.startsWith('/api/')) {
        next();
        return;
      }
      if (fs.existsSync(indexHtml)) {
        res.sendFile(indexHtml);
        return;
      }
      next();
    });
  }
}

app.listen(PORT, API_ONLY ? '127.0.0.1' : '0.0.0.0', () => {
  console.log(`Server listening on http://${API_ONLY ? '127.0.0.1' : '0.0.0.0'}:${PORT}`);
});
