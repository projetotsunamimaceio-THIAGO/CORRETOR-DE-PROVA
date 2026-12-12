import { initializeApp, getApps, getApp } from 'firebase/app';
import {
  getAuth,
  GoogleAuthProvider,
  onAuthStateChanged,
  signInWithPopup,
  signOut,
  type User,
} from 'firebase/auth';
import {
  getFirestore,
  collection,
  doc,
  getDocFromServer,
  getDocs,
  addDoc,
  updateDoc,
  deleteDoc,
  query,
  where,
  limit,
  serverTimestamp,
  type Timestamp,
} from 'firebase/firestore';
import firebaseConfig from '../firebase-applet-config.json';

const app = getApps().length ? getApp() : initializeApp(firebaseConfig);
export const db = getFirestore(app, firebaseConfig.firestoreDatabaseId);
export const auth = getAuth(app);
export const googleProvider = new GoogleAuthProvider();

enum OperationType {
  CREATE = 'create',
  UPDATE = 'update',
  DELETE = 'delete',
  LIST = 'list',
  GET = 'get',
  WRITE = 'write',
}

interface FirestoreErrorInfo {
  error: string;
  operationType: OperationType;
  path: string | null;
  authInfo: {
    userId?: string | null;
    email?: string | null;
    emailVerified?: boolean | null;
    isAnonymous?: boolean | null;
    tenantId?: string | null;
    providerInfo?: {
      providerId?: string | null;
      email?: string | null;
    }[];
  };
}

function handleFirestoreError(error: unknown, operationType: OperationType, path: string | null): never {
  const errInfo: FirestoreErrorInfo = {
    error: error instanceof Error ? error.message : String(error),
    authInfo: {
      userId: auth.currentUser?.uid,
      email: auth.currentUser?.email,
      emailVerified: auth.currentUser?.emailVerified,
      isAnonymous: auth.currentUser?.isAnonymous,
      tenantId: auth.currentUser?.tenantId,
      providerInfo:
        auth.currentUser?.providerData?.map((provider) => ({
          providerId: provider.providerId,
          email: provider.email,
        })) || [],
    },
    operationType,
    path,
  };
  console.error('Firestore Error: ', JSON.stringify(errInfo));
  throw new Error(JSON.stringify(errInfo));
}

async function testConnection(): Promise<void> {
  try {
    await getDocFromServer(doc(db, 'test', 'connection'));
  } catch (error) {
    if (error instanceof Error && error.message.includes('the client is offline')) {
      console.error('Please check your Firebase configuration.');
    }
  }
}

if (typeof window !== 'undefined') {
  testConnection();
}

export interface ExamQuestionSpec {
  type: 'obj' | 'open';
  points: number;
}

export interface ExamTypeSpec {
  id: 'A' | 'B' | 'C' | 'D';
  keys: string[];
}

export interface ExamTemplateRecord {
  id: string;
  ownerId: string;
  title: string;
  examCode: string;
  discipline: string;
  className: string;
  maxScore: number;
  questionCount: number;
  questions: ExamQuestionSpec[];
  types: Record<string, ExamTypeSpec>;
  notes: string;
  createdAtMs: number;
  updatedAtMs: number;
}

export interface ExamTemplateInput {
  title: string;
  examCode: string;
  discipline: string;
  className: string;
  questions: ExamQuestionSpec[];
  types: Record<string, ExamTypeSpec>;
  notes?: string;
}

const VALID_TYPE_IDS = ['A', 'B', 'C', 'D'] as const;

function sanitizeExamPayload(input: ExamTemplateInput) {
  const title = String(input.title || '').trim().slice(0, 140) || 'Avaliação sem título';
  const examCode = String(input.examCode || '').trim().toUpperCase().slice(0, 40) || 'PROVA-01';
  const discipline = String(input.discipline || '').trim().slice(0, 80) || 'Disciplina';
  const className = String(input.className || '').trim().slice(0, 60) || 'Turma';
  const notes = String(input.notes || '').trim().slice(0, 400);

  const rawQuestions = Array.isArray(input.questions) ? input.questions.slice(0, 40) : [];
  if (rawQuestions.length === 0) {
    rawQuestions.push({ type: 'obj', points: 1 });
  }

  const questions: ExamQuestionSpec[] = rawQuestions.map((q) => {
    const type: 'obj' | 'open' = q && q.type === 'open' ? 'open' : 'obj';
    const rawPts = Number(q?.points ?? 0);
    const points = Number(Math.max(0, Math.min(100, Number.isFinite(rawPts) ? rawPts : 0)).toFixed(2));
    return { type, points };
  });

  const questionCount = questions.length;
  const maxScore = Number(
    Math.min(1000, questions.reduce((sum, q) => sum + q.points, 0)).toFixed(2),
  );

  const types: Record<string, ExamTypeSpec> = {};
  for (const tid of VALID_TYPE_IDS) {
    const src = input.types?.[tid];
    if (!src) continue;
    const keys = questions.map((q, idx) => {
      const rawKey = String(src.keys?.[idx] ?? (q.type === 'obj' ? 'A' : 'RESPOSTA')).trim();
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

function toMillis(val: unknown): number {
  if (!val) return Date.now();
  if (typeof (val as Timestamp).toMillis === 'function') {
    return (val as Timestamp).toMillis();
  }
  return Date.now();
}

const COLLECTION_NAME = 'examTemplates';

export async function listExamTemplates(): Promise<ExamTemplateRecord[]> {
  const uid = auth.currentUser?.uid;
  if (!uid) return [];
  try {
    const q = query(
      collection(db, COLLECTION_NAME),
      where('ownerId', '==', uid),
      limit(100),
    );
    const snap = await getDocs(q);
    const items: ExamTemplateRecord[] = snap.docs.map((d) => {
      const data = d.data();
      return {
        id: d.id,
        ownerId: String(data.ownerId || uid),
        title: String(data.title || ''),
        examCode: String(data.examCode || ''),
        discipline: String(data.discipline || ''),
        className: String(data.className || ''),
        maxScore: Number(data.maxScore || 0),
        questionCount: Number(data.questionCount || 0),
        questions: Array.isArray(data.questions) ? data.questions : [],
        types: (data.types && typeof data.types === 'object') ? data.types : {},
        notes: String(data.notes || ''),
        createdAtMs: toMillis(data.createdAt),
        updatedAtMs: toMillis(data.updatedAt),
      };
    });
    items.sort((a, b) => b.updatedAtMs - a.updatedAtMs);
    return items;
  } catch (error) {
    handleFirestoreError(error, OperationType.LIST, COLLECTION_NAME);
  }
}

export async function createExamTemplate(input: ExamTemplateInput): Promise<string> {
  const uid = auth.currentUser?.uid;
  if (!uid) throw new Error('Faça login com sua conta Google antes de salvar no banco.');
  const payload = sanitizeExamPayload(input);
  try {
    const ref = await addDoc(collection(db, COLLECTION_NAME), {
      ownerId: uid,
      ...payload,
      createdAt: serverTimestamp(),
      updatedAt: serverTimestamp(),
    });
    return ref.id;
  } catch (error) {
    handleFirestoreError(error, OperationType.CREATE, COLLECTION_NAME);
  }
}

export async function updateExamTemplate(examId: string, input: ExamTemplateInput): Promise<void> {
  const uid = auth.currentUser?.uid;
  if (!uid) throw new Error('Faça login com sua conta Google antes de editar no banco.');
  if (!/^[a-zA-Z0-9_\-]+$/.test(examId)) {
    throw new Error('Identificador de gabarito inválido.');
  }
  const payload = sanitizeExamPayload(input);
  const path = `${COLLECTION_NAME}/${examId}`;
  try {
    await updateDoc(doc(db, COLLECTION_NAME, examId), {
      ...payload,
      updatedAt: serverTimestamp(),
    });
  } catch (error) {
    handleFirestoreError(error, OperationType.UPDATE, path);
  }
}

export async function deleteExamTemplate(examId: string): Promise<void> {
  const uid = auth.currentUser?.uid;
  if (!uid) throw new Error('Faça login com sua conta Google antes de apagar.');
  if (!/^[a-zA-Z0-9_\-]+$/.test(examId)) {
    throw new Error('Identificador de gabarito inválido.');
  }
  const path = `${COLLECTION_NAME}/${examId}`;
  try {
    await deleteDoc(doc(db, COLLECTION_NAME, examId));
  } catch (error) {
    handleFirestoreError(error, OperationType.DELETE, path);
  }
}

export async function signInWithGoogleBank(): Promise<User> {
  const cred = await signInWithPopup(auth, googleProvider);
  return cred.user;
}

export async function signOutBank(): Promise<void> {
  await signOut(auth);
}

export interface FirebaseBankBridge {
  ready: boolean;
  user: {
    uid: string;
    displayName: string;
    email: string;
    emailVerified: boolean;
  } | null;
  signIn: () => Promise<void>;
  signOut: () => Promise<void>;
  list: () => Promise<ExamTemplateRecord[]>;
  create: (input: ExamTemplateInput) => Promise<string>;
  update: (examId: string, input: ExamTemplateInput) => Promise<void>;
  remove: (examId: string) => Promise<void>;
  onAuthChange: (cb: (state: { ready: boolean; user: FirebaseBankBridge['user'] }) => void) => () => void;
}

declare global {
  interface Window {
    firebaseBank?: FirebaseBankBridge;
  }
}

let currentUserSnapshot: FirebaseBankBridge['user'] = null;
let authReadyState = false;
const listeners = new Set<(state: { ready: boolean; user: FirebaseBankBridge['user'] }) => void>();

onAuthStateChanged(auth, (user) => {
  authReadyState = true;
  currentUserSnapshot = user
    ? {
        uid: user.uid,
        displayName: user.displayName || user.email || 'Professor',
        email: user.email || '',
        emailVerified: user.emailVerified,
      }
    : null;
  listeners.forEach((cb) => cb({ ready: authReadyState, user: currentUserSnapshot }));
});

if (typeof window !== 'undefined') {
  window.firebaseBank = {
    get ready() {
      return authReadyState;
    },
    get user() {
      return currentUserSnapshot;
    },
    async signIn() {
      await signInWithGoogleBank();
    },
    async signOut() {
      await signOutBank();
    },
    list: listExamTemplates,
    create: createExamTemplate,
    update: updateExamTemplate,
    remove: deleteExamTemplate,
    onAuthChange(cb) {
      listeners.add(cb);
      if (authReadyState) {
        cb({ ready: authReadyState, user: currentUserSnapshot });
      }
      return () => {
        listeners.delete(cb);
      };
    },
  };
  window.dispatchEvent(new CustomEvent('firebaseBankReady'));
}
