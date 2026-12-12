import 'dotenv/config';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';
import express, { type NextFunction, type Request, type Response } from 'express';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT || 3000);
const DATA_DIR = path.resolve(__dirname, 'data');
const DB_PATH = path.resolve(DATA_DIR, 'corretor.db');

fs.mkdirSync(DATA_DIR, { recursive: true });

const db = new DatabaseSync(DB_PATH);
db.exec(`
  PRAGMA journal_mode = WAL;
  PRAGMA foreign_keys = ON;

  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    created_at INTEGER NOT NULL
  );

  CREATE TABLE IF NOT EXISTS exam_templates (
    id TEXT PRIMARY KEY,
    owner_username TEXT NOT NULL,
    title TEXT NOT NULL,
    exam_code TEXT NOT NULL,
    discipline TEXT NOT NULL,
    class_name TEXT NOT NULL,
    max_score REAL NOT NULL,
    question_count INTEGER NOT NULL,
    questions_json TEXT NOT NULL,
    types_json TEXT NOT NULL,
    notes TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
  );

  CREATE INDEX IF NOT EXISTS idx_exam_templates_owner
    ON exam_templates (owner_username, updated_at DESC);

  CREATE TABLE IF NOT EXISTS exam_reports (
    id TEXT PRIMARY KEY,
    owner_username TEXT NOT NULL,
    exam_template_id TEXT NOT NULL DEFAULT '',
    exam_title TEXT NOT NULL,
    exam_code TEXT NOT NULL,
    discipline TEXT NOT NULL,
    class_name TEXT NOT NULL,
    student_number TEXT NOT NULL,
    student_name TEXT NOT NULL,
    detected_type TEXT NOT NULL,
    obj_correct_count INTEGER NOT NULL,
    open_correct_count INTEGER NOT NULL,
    obj_score REAL NOT NULL,
    open_score REAL NOT NULL,
    total_score REAL NOT NULL,
    max_score REAL NOT NULL,
    answers_json TEXT NOT NULL,
    open_answers_json TEXT NOT NULL,
    open_details_json TEXT NOT NULL,
    manual_adjusted INTEGER NOT NULL DEFAULT 0,
    timestamp_ms INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
  );

  CREATE INDEX IF NOT EXISTS idx_exam_reports_owner
    ON exam_reports (owner_username, timestamp_ms DESC);
`);

const SESSION_SECRET =
  process.env.SESSION_SECRET && process.env.SESSION_SECRET.trim().length >= 16
    ? process.env.SESSION_SECRET.trim()
    : crypto.randomBytes(32).toString('hex');

const TOKEN_TTL_MS = 1000 * 60 * 60 * 12; // 12 hours

interface SessionUser {
  username: string;
  displayName: string;
}

interface AuthenticatedRequest extends Request {
  authUser?: SessionUser;
}

function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

function verifyPasswordHash(password: string, storedHash: string): boolean {
  const parts = storedHash.split(':');
  if (parts.length !== 2) return false;
  const [salt, hexKey] = parts;
  if (!salt || !hexKey) return false;
  const expected = Buffer.from(hexKey, 'hex');
  const actual = crypto.scryptSync(password, salt, 64);
  if (expected.length !== actual.length) return false;
  return crypto.timingSafeEqual(expected, actual);
}

function safeStringEqual(a: string, b: string): boolean {
  const aHash = crypto.createHash('sha256').update(a).digest();
  const bHash = crypto.createHash('sha256').update(b).digest();
  return crypto.timingSafeEqual(aHash, bHash);
}

function createBearerToken(user: SessionUser): string {
  const payload = {
    username: user.username,
    displayName: user.displayName,
    exp: Date.now() + TOKEN_TTL_MS,
  };
  const encoded = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = crypto.createHmac('sha256', SESSION_SECRET).update(encoded).digest('base64url');
  return `${encoded}.${sig}`;
}

function verifyBearerToken(token: string): SessionUser | null {
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [encoded, sig] = parts;
  if (!encoded || !sig) return null;
  const expectedSig = crypto.createHmac('sha256', SESSION_SECRET).update(encoded).digest('base64url');
  if (!safeStringEqual(sig, expectedSig)) return null;
  try {
    const parsed = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8')) as {
      username?: string;
      displayName?: string;
      exp?: number;
    };
    if (!parsed.username || typeof parsed.exp !== 'number' || parsed.exp < Date.now()) {
      return null;
    }
    return {
      username: parsed.username,
      displayName: parsed.displayName || parsed.username,
    };
  } catch {
    return null;
  }
}

function getEnvAdminCredentials(): { username: string; password: string } | null {
  const envPass = (process.env.APP_ADMIN_PASSWORD || '').trim();
  if (!envPass) return null;
  const envUser = (process.env.APP_ADMIN_USER || 'thiagorocha').trim().toLowerCase();
  return { username: envUser, password: envPass };
}

function getUsersCount(): number {
  const row = db.prepare('SELECT COUNT(*) as total FROM users').get() as { total: number } | undefined;
  return Number(row?.total || 0);
}

function extractToken(req: Request): string | null {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) return null;
  const token = header.slice(7).trim();
  return token || null;
}

function requireAuth(req: AuthenticatedRequest, res: Response, next: NextFunction): void {
  const token = extractToken(req);
  const user = token ? verifyBearerToken(token) : null;
  if (!user) {
    res.status(401).json({ error: 'Sessão não autenticada. Faça login com usuário e senha.' });
    return;
  }
  req.authUser = user;
  next();
}

function normalizeUsername(raw: unknown): string {
  return String(raw || '').trim().toLowerCase();
}

function isValidUsername(username: string): boolean {
  return /^[a-z0-9._-]{3,40}$/.test(username);
}

function isValidId(id: string): boolean {
  return /^[a-zA-Z0-9_-]{1,128}$/.test(id);
}

interface QuestionSpec {
  type: 'obj' | 'open';
  points: number;
}

interface ExamTypeSpec {
  id: 'A' | 'B' | 'C' | 'D';
  keys: string[];
}

const VALID_TYPE_IDS = ['A', 'B', 'C', 'D'] as const;

function sanitizeExamInput(body: Record<string, unknown>) {
  const title = String(body.title || '').trim().slice(0, 140) || 'Avaliação sem título';
  const examCode = String(body.examCode || '').trim().toUpperCase().slice(0, 40) || 'PROVA-01';
  const discipline = String(body.discipline || '').trim().slice(0, 80) || 'Disciplina';
  const className = String(body.className || '').trim().slice(0, 60) || 'Turma';
  const notes = String(body.notes || '').trim().slice(0, 400);

  const rawQuestions = Array.isArray(body.questions) ? body.questions.slice(0, 40) : [];
  if (rawQuestions.length === 0) {
    rawQuestions.push({ type: 'obj', points: 1 });
  }

  const questions: QuestionSpec[] = rawQuestions.map((q) => {
    const item = (q && typeof q === 'object' ? q : {}) as Record<string, unknown>;
    const type: 'obj' | 'open' = item.type === 'open' ? 'open' : 'obj';
    const rawPts = Number(item.points ?? 0);
    const points = Number(Math.max(0, Math.min(100, Number.isFinite(rawPts) ? rawPts : 0)).toFixed(2));
    return { type, points };
  });

  const questionCount = questions.length;
  const maxScore = Number(
    Math.min(1000, questions.reduce((sum, q) => sum + q.points, 0)).toFixed(2),
  );

  const rawTypes = (body.types && typeof body.types === 'object' ? body.types : {}) as Record<
    string,
    { keys?: unknown }
  >;
  const types: Record<string, ExamTypeSpec> = {};
  for (const tid of VALID_TYPE_IDS) {
    const src = rawTypes[tid];
    if (!src) continue;
    const rawKeys = Array.isArray(src.keys) ? src.keys : [];
    const keys = questions.map((q, idx) => {
      const rawKey = String(rawKeys[idx] ?? (q.type === 'obj' ? 'A' : 'RESPOSTA')).trim();
      if (q.type === 'obj') {
        return ['A', 'B', 'C', 'D', 'E'].includes(rawKey) ? rawKey : 'A';
      }
      return rawKey.toUpperCase().slice(0, 32);
    });
    types[tid] = { id: tid, keys };
  }

  if (Object.keys(types).length === 0) {
    types.A = {
      id: 'A',
      keys: questions.map((q) => (q.type === 'obj' ? 'A' : 'RESPOSTA')),
    };
  }

  return {
    title,
    examCode,
    discipline,
    className,
    maxScore,
    questionCount,
    questions,
    types,
    notes,
  };
}

function sanitizeReportInput(body: Record<string, unknown>) {
  const rawId = String(body.id || '').trim();
  const id = isValidId(rawId) ? rawId : crypto.randomUUID();
  const examTemplateId = String(body.examTemplateId || '').trim().slice(0, 128);
  const examTitle = String(body.examTitle || '').trim().slice(0, 140) || 'Avaliação';
  const examCode = String(body.examCode || '').trim().toUpperCase().slice(0, 40) || 'PROVA-01';
  const discipline = String(body.discipline || '').trim().slice(0, 80) || 'Disciplina';
  const className = String(body.className || '').trim().slice(0, 60) || 'Turma';
  const studentNumber = String(body.studentNumber || '--').trim().slice(0, 12);
  const studentName = String(body.studentName || 'ALUNO').trim().slice(0, 80);
  const rawType = String(body.detectedType || 'A').trim().toUpperCase();
  const detectedType = ['A', 'B', 'C', 'D'].includes(rawType) ? rawType : 'A';

  const objCorrectCount = Math.max(0, Math.min(40, Math.trunc(Number(body.objCorrectCount || 0))));
  const openCorrectCount = Math.max(0, Math.min(40, Math.trunc(Number(body.openCorrectCount || 0))));
  const objScore = Number(Math.max(0, Math.min(1000, Number(body.objScore || 0))).toFixed(2));
  const openScore = Number(Math.max(0, Math.min(1000, Number(body.openScore || 0))).toFixed(2));
  const totalScore = Number(Math.max(0, Math.min(1000, Number(body.totalScore || 0))).toFixed(2));
  const maxScore = Number(Math.max(0, Math.min(1000, Number(body.maxScore || 10))).toFixed(2));

  const answers = (Array.isArray(body.answers) ? body.answers.slice(0, 40) : []).map((a) => {
    const s = String(a || '').toUpperCase();
    return ['A', 'B', 'C', 'D', 'E'].includes(s) ? s : null;
  });

  const openAnswers = (Array.isArray(body.openAnswers) ? body.openAnswers.slice(0, 40) : []).map((a) =>
    String(a || '').toUpperCase().slice(0, 40),
  );

  const openDetails = (Array.isArray(body.openDetails) ? body.openDetails.slice(0, 40) : []).map((d) => {
    const item = (d && typeof d === 'object' ? d : {}) as Record<string, unknown>;
    return {
      expectedNorm: String(item.expectedNorm || '').slice(0, 40),
      extractedNorm: String(item.extractedNorm || '').slice(0, 40),
      isCorrect: Boolean(item.isCorrect),
      score: Number(Number(item.score || 0).toFixed(2)),
      points: Number(Number(item.points || 0).toFixed(2)),
    };
  });

  const manualAdjusted = body.manualAdjusted ? 1 : 0;
  const timestampMs = Number.isFinite(Number(body.timestampMs))
    ? Math.trunc(Number(body.timestampMs))
    : Date.now();

  return {
    id,
    examTemplateId,
    examTitle,
    examCode,
    discipline,
    className,
    studentNumber,
    studentName,
    detectedType,
    objCorrectCount,
    openCorrectCount,
    objScore,
    openScore,
    totalScore,
    maxScore,
    answers,
    openAnswers,
    openDetails,
    manualAdjusted,
    timestampMs,
  };
}

function mapExamRow(row: Record<string, unknown>) {
  return {
    id: String(row.id),
    ownerUsername: String(row.owner_username),
    title: String(row.title),
    examCode: String(row.exam_code),
    discipline: String(row.discipline),
    className: String(row.class_name),
    maxScore: Number(row.max_score),
    questionCount: Number(row.question_count),
    questions: JSON.parse(String(row.questions_json || '[]')),
    types: JSON.parse(String(row.types_json || '{}')),
    notes: String(row.notes || ''),
    createdAtMs: Number(row.created_at),
    updatedAtMs: Number(row.updated_at),
  };
}

function mapReportRow(row: Record<string, unknown>) {
  return {
    id: String(row.id),
    ownerUsername: String(row.owner_username),
    examTemplateId: String(row.exam_template_id || ''),
    examTitle: String(row.exam_title),
    examCode: String(row.exam_code),
    discipline: String(row.discipline),
    className: String(row.class_name),
    studentNumber: String(row.student_number),
    studentName: String(row.student_name),
    detectedType: String(row.detected_type),
    objCorrectCount: Number(row.obj_correct_count),
    openCorrectCount: Number(row.open_correct_count),
    objScore: Number(row.obj_score),
    openScore: Number(row.open_score),
    totalScore: Number(row.total_score),
    maxScore: Number(row.max_score),
    answers: JSON.parse(String(row.answers_json || '[]')),
    openAnswers: JSON.parse(String(row.open_answers_json || '[]')),
    openDetails: JSON.parse(String(row.open_details_json || '[]')),
    manualAdjusted: Boolean(row.manual_adjusted),
    timestampMs: Number(row.timestamp_ms),
    createdAtMs: Number(row.created_at),
    updatedAtMs: Number(row.updated_at),
  };
}

async function startServer() {
  const app = express();
  app.use(express.json({ limit: '2mb' }));

  // Auth status
  app.get('/api/auth/status', (req: Request, res: Response) => {
    const token = extractToken(req);
    const user = token ? verifyBearerToken(token) : null;
    const envCreds = getEnvAdminCredentials();
    const needsSetup = !envCreds && getUsersCount() === 0;
    res.json({
      needsSetup,
      envConfigured: Boolean(envCreds),
      defaultUsername: envCreds ? envCreds.username : 'thiagorocha',
      authenticated: Boolean(user),
      user,
    });
  });

  // One-time initial user setup (only when no env password is set and no users exist yet)
  app.post('/api/auth/setup', (req: Request, res: Response) => {
    if (getEnvAdminCredentials() || getUsersCount() > 0) {
      res.status(409).json({ error: 'O usuário inicial já foi configurado. Use a tela de login.' });
      return;
    }
    const username = normalizeUsername(req.body?.username);
    const password = String(req.body?.password || '');
    const displayName = String(req.body?.displayName || username).trim().slice(0, 60) || username;

    if (!isValidUsername(username)) {
      res.status(400).json({ error: 'Usuário inválido. Use de 3 a 40 letras, números, ponto, hífen ou underline.' });
      return;
    }
    if (password.length < 4 || password.length > 128) {
      res.status(400).json({ error: 'A senha deve ter entre 4 e 128 caracteres.' });
      return;
    }

    const now = Date.now();
    const passwordHash = hashPassword(password);
    try {
      db.prepare(
        'INSERT INTO users (username, display_name, password_hash, created_at) VALUES (?, ?, ?, ?)',
      ).run(username, displayName, passwordHash, now);
    } catch {
      res.status(409).json({ error: 'Usuário já existe.' });
      return;
    }

    const user: SessionUser = { username, displayName };
    const token = createBearerToken(user);
    res.status(201).json({ token, user });
  });

  // Login with username and password
  app.post('/api/auth/login', (req: Request, res: Response) => {
    const username = normalizeUsername(req.body?.username);
    const password = String(req.body?.password || '');

    if (!username || !password) {
      res.status(400).json({ error: 'Informe o usuário e a senha.' });
      return;
    }

    const envCreds = getEnvAdminCredentials();
    if (envCreds && safeStringEqual(username, envCreds.username) && safeStringEqual(password, envCreds.password)) {
      const user: SessionUser = { username: envCreds.username, displayName: envCreds.username };
      res.json({ token: createBearerToken(user), user });
      return;
    }

    const row = db
      .prepare('SELECT username, display_name, password_hash FROM users WHERE username = ?')
      .get(username) as { username: string; display_name: string; password_hash: string } | undefined;

    if (!row || !verifyPasswordHash(password, row.password_hash)) {
      res.status(401).json({ error: 'Usuário ou senha incorretos.' });
      return;
    }

    const user: SessionUser = { username: row.username, displayName: row.display_name };
    res.json({ token: createBearerToken(user), user });
  });

  // Change password for authenticated DB user
  app.post('/api/auth/password', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const username = req.authUser!.username;
    const currentPassword = String(req.body?.currentPassword || '');
    const newPassword = String(req.body?.newPassword || '');

    if (newPassword.length < 4 || newPassword.length > 128) {
      res.status(400).json({ error: 'A nova senha deve ter entre 4 e 128 caracteres.' });
      return;
    }

    const row = db
      .prepare('SELECT username, password_hash FROM users WHERE username = ?')
      .get(username) as { username: string; password_hash: string } | undefined;

    if (!row) {
      res.status(400).json({ error: 'A senha gerenciada por variável de ambiente deve ser alterada nas configurações.' });
      return;
    }
    if (!verifyPasswordHash(currentPassword, row.password_hash)) {
      res.status(401).json({ error: 'Senha atual incorreta.' });
      return;
    }

    db.prepare('UPDATE users SET password_hash = ? WHERE username = ?').run(hashPassword(newPassword), username);
    res.json({ ok: true });
  });

  // Exam Templates CRUD
  app.get('/api/exams', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const rows = db
      .prepare('SELECT * FROM exam_templates WHERE owner_username = ? ORDER BY updated_at DESC LIMIT 200')
      .all(req.authUser!.username) as Record<string, unknown>[];
    res.json({ items: rows.map(mapExamRow) });
  });

  app.post('/api/exams', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const payload = sanitizeExamInput((req.body && typeof req.body === 'object' ? req.body : {}) as Record<string, unknown>);
    const id = crypto.randomUUID();
    const now = Date.now();

    db.prepare(
      `INSERT INTO exam_templates
       (id, owner_username, title, exam_code, discipline, class_name, max_score, question_count, questions_json, types_json, notes, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(
      id,
      req.authUser!.username,
      payload.title,
      payload.examCode,
      payload.discipline,
      payload.className,
      payload.maxScore,
      payload.questionCount,
      JSON.stringify(payload.questions),
      JSON.stringify(payload.types),
      payload.notes,
      now,
      now,
    );

    const created = db
      .prepare('SELECT * FROM exam_templates WHERE id = ? AND owner_username = ?')
      .get(id, req.authUser!.username) as Record<string, unknown>;
    res.status(201).json({ id, item: mapExamRow(created) });
  });

  app.put('/api/exams/:id', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const id = String(req.params.id || '');
    if (!isValidId(id)) {
      res.status(400).json({ error: 'Identificador de prova inválido.' });
      return;
    }
    const existing = db
      .prepare('SELECT id FROM exam_templates WHERE id = ? AND owner_username = ?')
      .get(id, req.authUser!.username);
    if (!existing) {
      res.status(404).json({ error: 'Prova não encontrada no banco.' });
      return;
    }

    const payload = sanitizeExamInput((req.body && typeof req.body === 'object' ? req.body : {}) as Record<string, unknown>);
    const now = Date.now();
    db.prepare(
      `UPDATE exam_templates
       SET title = ?, exam_code = ?, discipline = ?, class_name = ?, max_score = ?, question_count = ?, questions_json = ?, types_json = ?, notes = ?, updated_at = ?
       WHERE id = ? AND owner_username = ?`,
    ).run(
      payload.title,
      payload.examCode,
      payload.discipline,
      payload.className,
      payload.maxScore,
      payload.questionCount,
      JSON.stringify(payload.questions),
      JSON.stringify(payload.types),
      payload.notes,
      now,
      id,
      req.authUser!.username,
    );

    const updated = db
      .prepare('SELECT * FROM exam_templates WHERE id = ? AND owner_username = ?')
      .get(id, req.authUser!.username) as Record<string, unknown>;
    res.json({ item: mapExamRow(updated) });
  });

  app.delete('/api/exams/:id', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const id = String(req.params.id || '');
    if (!isValidId(id)) {
      res.status(400).json({ error: 'Identificador de prova inválido.' });
      return;
    }
    const result = db
      .prepare('DELETE FROM exam_templates WHERE id = ? AND owner_username = ?')
      .run(id, req.authUser!.username);
    if (result.changes === 0) {
      res.status(404).json({ error: 'Prova não encontrada.' });
      return;
    }
    res.json({ ok: true });
  });

  // Exam Reports CRUD
  app.get('/api/reports', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const examCodeFilter = String(req.query.examCode || '').trim().toUpperCase();
    let rows: Record<string, unknown>[];
    if (examCodeFilter && examCodeFilter !== 'ALL') {
      rows = db
        .prepare(
          'SELECT * FROM exam_reports WHERE owner_username = ? AND exam_code = ? ORDER BY timestamp_ms DESC LIMIT 500',
        )
        .all(req.authUser!.username, examCodeFilter) as Record<string, unknown>[];
    } else {
      rows = db
        .prepare('SELECT * FROM exam_reports WHERE owner_username = ? ORDER BY timestamp_ms DESC LIMIT 500')
        .all(req.authUser!.username) as Record<string, unknown>[];
    }
    res.json({ items: rows.map(mapReportRow) });
  });

  app.post('/api/reports/batch', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const rawItems = Array.isArray(req.body?.items) ? req.body.items.slice(0, 120) : [];
    if (rawItems.length === 0) {
      res.json({ savedCount: 0 });
      return;
    }

    const now = Date.now();
    const upsertStmt = db.prepare(`
      INSERT INTO exam_reports (
        id, owner_username, exam_template_id, exam_title, exam_code, discipline, class_name,
        student_number, student_name, detected_type, obj_correct_count, open_correct_count,
        obj_score, open_score, total_score, max_score, answers_json, open_answers_json,
        open_details_json, manual_adjusted, timestamp_ms, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(id) DO UPDATE SET
        exam_template_id = excluded.exam_template_id,
        exam_title = excluded.exam_title,
        exam_code = excluded.exam_code,
        discipline = excluded.discipline,
        class_name = excluded.class_name,
        student_number = excluded.student_number,
        student_name = excluded.student_name,
        detected_type = excluded.detected_type,
        obj_correct_count = excluded.obj_correct_count,
        open_correct_count = excluded.open_correct_count,
        obj_score = excluded.obj_score,
        open_score = excluded.open_score,
        total_score = excluded.total_score,
        max_score = excluded.max_score,
        answers_json = excluded.answers_json,
        open_answers_json = excluded.open_answers_json,
        open_details_json = excluded.open_details_json,
        manual_adjusted = excluded.manual_adjusted,
        timestamp_ms = excluded.timestamp_ms,
        updated_at = excluded.updated_at
      WHERE exam_reports.owner_username = excluded.owner_username
    `);

    db.exec('BEGIN');
    try {
      for (const raw of rawItems) {
        if (!raw || typeof raw !== 'object') continue;
        const p = sanitizeReportInput(raw as Record<string, unknown>);
        upsertStmt.run(
          p.id,
          req.authUser!.username,
          p.examTemplateId,
          p.examTitle,
          p.examCode,
          p.discipline,
          p.className,
          p.studentNumber,
          p.studentName,
          p.detectedType,
          p.objCorrectCount,
          p.openCorrectCount,
          p.objScore,
          p.openScore,
          p.totalScore,
          p.maxScore,
          JSON.stringify(p.answers),
          JSON.stringify(p.openAnswers),
          JSON.stringify(p.openDetails),
          p.manualAdjusted,
          p.timestampMs,
          now,
          now,
        );
      }
      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }

    res.status(201).json({ savedCount: rawItems.length });
  });

  app.put('/api/reports/:id', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const id = String(req.params.id || '');
    if (!isValidId(id)) {
      res.status(400).json({ error: 'Identificador de relatório inválido.' });
      return;
    }
    const existing = db
      .prepare('SELECT id FROM exam_reports WHERE id = ? AND owner_username = ?')
      .get(id, req.authUser!.username);
    if (!existing) {
      res.status(404).json({ error: 'Relatório não encontrado.' });
      return;
    }

    const p = sanitizeReportInput({
      ...((req.body && typeof req.body === 'object' ? req.body : {}) as Record<string, unknown>),
      id,
    });
    const now = Date.now();
    db.prepare(
      `UPDATE exam_reports SET
        exam_template_id = ?, exam_title = ?, exam_code = ?, discipline = ?, class_name = ?,
        student_number = ?, student_name = ?, detected_type = ?, obj_correct_count = ?,
        open_correct_count = ?, obj_score = ?, open_score = ?, total_score = ?, max_score = ?,
        answers_json = ?, open_answers_json = ?, open_details_json = ?, manual_adjusted = ?,
        timestamp_ms = ?, updated_at = ?
      WHERE id = ? AND owner_username = ?`,
    ).run(
      p.examTemplateId,
      p.examTitle,
      p.examCode,
      p.discipline,
      p.className,
      p.studentNumber,
      p.studentName,
      p.detectedType,
      p.objCorrectCount,
      p.openCorrectCount,
      p.objScore,
      p.openScore,
      p.totalScore,
      p.maxScore,
      JSON.stringify(p.answers),
      JSON.stringify(p.openAnswers),
      JSON.stringify(p.openDetails),
      p.manualAdjusted,
      p.timestampMs,
      now,
      id,
      req.authUser!.username,
    );

    const updated = db
      .prepare('SELECT * FROM exam_reports WHERE id = ? AND owner_username = ?')
      .get(id, req.authUser!.username) as Record<string, unknown>;
    res.json({ item: mapReportRow(updated) });
  });

  app.delete('/api/reports/:id', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const id = String(req.params.id || '');
    if (!isValidId(id)) {
      res.status(400).json({ error: 'Identificador de relatório inválido.' });
      return;
    }
    const result = db
      .prepare('DELETE FROM exam_reports WHERE id = ? AND owner_username = ?')
      .run(id, req.authUser!.username);
    if (result.changes === 0) {
      res.status(404).json({ error: 'Relatório não encontrado.' });
      return;
    }
    res.json({ ok: true });
  });

  app.delete('/api/reports', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const examCodeFilter = String(req.query.examCode || '').trim().toUpperCase();
    if (examCodeFilter && examCodeFilter !== 'ALL') {
      db.prepare('DELETE FROM exam_reports WHERE owner_username = ? AND exam_code = ?').run(
        req.authUser!.username,
        examCodeFilter,
      );
    } else {
      db.prepare('DELETE FROM exam_reports WHERE owner_username = ?').run(req.authUser!.username);
    }
    res.json({ ok: true });
  });

  // Serve LiteRT.js WebAssembly runtime locally without external CDN dependency
  const litertWasmDir = path.resolve(__dirname, 'node_modules/@litertjs/core/wasm');
  const distWasmDir = path.resolve(__dirname, 'dist/litert-wasm');
  const activeWasmDir = fs.existsSync(litertWasmDir) ? litertWasmDir : distWasmDir;
  if (fs.existsSync(activeWasmDir)) {
    app.use('/litert-wasm', express.static(activeWasmDir, {
      setHeaders: (res, filePath) => {
        if (filePath.endsWith('.wasm')) {
          res.setHeader('Content-Type', 'application/wasm');
        }
      },
    }));
  }

  // Serve external /modelo.tflite from public/, project root, data/, or dist/ (never fall back to index.html)
  app.get('/modelo.tflite', (_req: Request, res: Response) => {
    const candidates = [
      path.resolve(__dirname, 'public', 'modelo.tflite'),
      path.resolve(__dirname, 'modelo.tflite'),
      path.resolve(__dirname, 'data', 'modelo.tflite'),
      path.resolve(__dirname, 'dist', 'modelo.tflite'),
    ];
    const found = candidates.find((p) => fs.existsSync(p) && fs.statSync(p).isFile());
    if (!found) {
      res.status(404).json({ error: 'Arquivo /modelo.tflite não encontrado.' });
      return;
    }
    res.setHeader('Content-Type', 'application/octet-stream');
    res.setHeader('Cache-Control', 'no-cache');
    res.sendFile(found);
  });

  // Frontend middleware / static serving
  if (process.env.NODE_ENV !== 'production') {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.resolve(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Corretor Óptico server listening on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
