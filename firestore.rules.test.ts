import assert from 'node:assert/strict';

type QuestionSpec = { type: 'obj' | 'open'; points: number };
type AnswerTypeSpec = { id: 'A' | 'B' | 'C' | 'D'; keys: string[] };

interface ExamPayload {
  ownerId?: unknown;
  title?: unknown;
  examCode?: unknown;
  discipline?: unknown;
  className?: unknown;
  maxScore?: unknown;
  questionCount?: unknown;
  questions?: unknown;
  types?: unknown;
  notes?: unknown;
  createdAt?: unknown;
  updatedAt?: unknown;
  [extra: string]: unknown;
}

const ALLOWED_KEYS = [
  'ownerId',
  'title',
  'examCode',
  'discipline',
  'className',
  'maxScore',
  'questionCount',
  'questions',
  'types',
  'notes',
  'createdAt',
  'updatedAt',
];

const SERVER_TIME = Symbol('request.time');

function isValidId(id: unknown): id is string {
  return typeof id === 'string' && id.length >= 1 && id.length <= 128 && /^[a-zA-Z0-9_\-]+$/.test(id);
}

function simulatesRuleAllowCreate(
  auth: { uid: string; emailVerified: boolean } | null,
  examId: string,
  data: ExamPayload,
): boolean {
  if (!auth || !auth.emailVerified) return false;
  if (!isValidId(examId)) return false;
  const keys = Object.keys(data);
  if (!ALLOWED_KEYS.every((k) => keys.includes(k))) return false;
  if (!keys.every((k) => ALLOWED_KEYS.includes(k))) return false;
  if (!isValidId(data.ownerId) || data.ownerId !== auth.uid) return false;
  if (typeof data.title !== 'string' || data.title.length < 1 || data.title.length > 140) return false;
  if (typeof data.examCode !== 'string' || data.examCode.length < 1 || data.examCode.length > 40) return false;
  if (typeof data.discipline !== 'string' || data.discipline.length < 1 || data.discipline.length > 80) return false;
  if (typeof data.className !== 'string' || data.className.length < 1 || data.className.length > 60) return false;
  if (typeof data.maxScore !== 'number' || data.maxScore < 0 || data.maxScore > 1000) return false;
  if (!Number.isInteger(data.questionCount) || (data.questionCount as number) < 1 || (data.questionCount as number) > 40) return false;
  if (!Array.isArray(data.questions) || data.questions.length !== data.questionCount) return false;
  const q0 = data.questions[0] as QuestionSpec;
  if (!q0 || typeof q0 !== 'object' || (q0.type !== 'obj' && q0.type !== 'open') || typeof q0.points !== 'number') return false;
  if (!data.types || typeof data.types !== 'object' || Array.isArray(data.types)) return false;
  const typeKeys = Object.keys(data.types as Record<string, AnswerTypeSpec>);
  if (typeKeys.length < 1 || typeKeys.length > 4 || !typeKeys.every((k) => ['A', 'B', 'C', 'D'].includes(k))) return false;
  if (typeof data.notes !== 'string' || data.notes.length > 400) return false;
  if (data.createdAt !== SERVER_TIME || data.updatedAt !== SERVER_TIME) return false;
  return true;
}

const validPayload = (uid = 'teacher_1'): ExamPayload => ({
  ownerId: uid,
  title: 'Prova de Biologia',
  examCode: 'BIO-01',
  discipline: 'Biologia',
  className: '2B',
  maxScore: 10,
  questionCount: 1,
  questions: [{ type: 'obj', points: 10 }],
  types: { A: { id: 'A', keys: ['A'] } },
  notes: '',
  createdAt: SERVER_TIME,
  updatedAt: SERVER_TIME,
});

// Valid baseline passes
assert.equal(simulatesRuleAllowCreate({ uid: 'teacher_1', emailVerified: true }, 'exam_001', validPayload()), true);

// Dirty Dozen denials
assert.equal(simulatesRuleAllowCreate(null, 'exam_001', validPayload()), false);
assert.equal(simulatesRuleAllowCreate({ uid: 'teacher_1', emailVerified: false }, 'exam_001', validPayload()), false);
assert.equal(simulatesRuleAllowCreate({ uid: 'teacher_1', emailVerified: true }, 'exam_001', validPayload('other_uid')), false);
assert.equal(simulatesRuleAllowCreate({ uid: 'teacher_1', emailVerified: true }, 'exam_001', { ...validPayload(), isAdmin: true }), false);
assert.equal(simulatesRuleAllowCreate({ uid: 'teacher_1', emailVerified: true }, '../bad', validPayload()), false);
assert.equal(simulatesRuleAllowCreate({ uid: 'teacher_1', emailVerified: true }, 'exam_001', { ...validPayload(), title: 'X'.repeat(141) }), false);
assert.equal(simulatesRuleAllowCreate({ uid: 'teacher_1', emailVerified: true }, 'exam_001', { ...validPayload(), createdAt: '2026-01-01' }), false);
assert.equal(simulatesRuleAllowCreate({ uid: 'teacher_1', emailVerified: true }, 'exam_001', { ...validPayload(), questions: [{ type: 'essay', points: 10 }] }), false);
assert.equal(simulatesRuleAllowCreate({ uid: 'teacher_1', emailVerified: true }, 'exam_001', { ...validPayload(), types: { Z: { id: 'Z', keys: ['A'] } } }), false);
assert.equal(simulatesRuleAllowCreate({ uid: 'teacher_1', emailVerified: true }, 'exam_001', { ...validPayload(), questionCount: 5 }), false);
