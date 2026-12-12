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
  ownerUsername: string;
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

export interface OpenDetailRecord {
  expectedNorm: string;
  extractedNorm: string;
  isCorrect: boolean;
  score: number;
  points: number;
}

export interface ExamReportInput {
  id?: string;
  examTemplateId?: string;
  examTitle: string;
  examCode: string;
  discipline: string;
  className: string;
  studentNumber: string;
  studentName: string;
  detectedType: string;
  objCorrectCount: number;
  openCorrectCount: number;
  objScore: number;
  openScore: number;
  totalScore: number;
  maxScore: number;
  answers: (string | null)[];
  openAnswers: string[];
  openDetails: OpenDetailRecord[];
  manualAdjusted?: boolean;
  timestampMs?: number;
}

export interface ExamReportRecord extends ExamReportInput {
  id: string;
  ownerUsername: string;
  examTemplateId: string;
  manualAdjusted: boolean;
  timestampMs: number;
  createdAtMs: number;
  updatedAtMs: number;
}

export interface AuthState {
  ready: boolean;
  needsSetup: boolean;
  envConfigured: boolean;
  defaultUsername: string;
  user: {
    username: string;
    displayName: string;
  } | null;
}

export interface ServerBankBridge {
  readonly state: AuthState;
  readonly ready: boolean;
  readonly user: AuthState['user'];
  refreshStatus: () => Promise<AuthState>;
  setupUser: (username: string, password: string, displayName?: string) => Promise<void>;
  login: (username: string, password: string) => Promise<void>;
  logout: () => void;
  changePassword: (currentPassword: string, newPassword: string) => Promise<void>;
  listExams: () => Promise<ExamTemplateRecord[]>;
  createExam: (input: ExamTemplateInput) => Promise<string>;
  updateExam: (examId: string, input: ExamTemplateInput) => Promise<void>;
  removeExam: (examId: string) => Promise<void>;
  listReports: (examCode?: string) => Promise<ExamReportRecord[]>;
  saveReportsBatch: (items: ExamReportInput[]) => Promise<number>;
  updateReport: (reportId: string, item: ExamReportInput) => Promise<void>;
  removeReport: (reportId: string) => Promise<void>;
  clearReports: (examCode?: string) => Promise<void>;
  onAuthChange: (cb: (state: AuthState) => void) => () => void;
}

declare global {
  interface Window {
    serverBank?: ServerBankBridge;
  }
}

let bearerToken: string | null = null;
let authState: AuthState = {
  ready: false,
  needsSetup: false,
  envConfigured: false,
  defaultUsername: 'thiagorocha',
  user: null,
};

const listeners = new Set<(state: AuthState) => void>();

function notifyListeners() {
  const snapshot: AuthState = {
    ...authState,
    user: authState.user ? { ...authState.user } : null,
  };
  listeners.forEach((cb) => cb(snapshot));
}

async function apiRequest<T>(url: string, options: RequestInit = {}): Promise<T> {
  const headers = new Headers(options.headers || {});
  if (options.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }
  if (bearerToken) {
    headers.set('Authorization', `Bearer ${bearerToken}`);
  }

  const res = await fetch(url, { ...options, headers });
  const text = await res.text();
  let data: Record<string, unknown> = {};
  if (text) {
    try {
      data = JSON.parse(text) as Record<string, unknown>;
    } catch {
      data = {};
    }
  }

  if (!res.ok) {
    if (res.status === 401 && bearerToken) {
      bearerToken = null;
      authState = { ...authState, user: null };
      notifyListeners();
    }
    const msg = typeof data.error === 'string' ? data.error : `Erro na requisição (${res.status})`;
    throw new Error(msg);
  }

  return data as T;
}

async function refreshStatus(): Promise<AuthState> {
  try {
    const data = await apiRequest<{
      needsSetup: boolean;
      envConfigured: boolean;
      defaultUsername: string;
      authenticated: boolean;
      user: AuthState['user'];
    }>('/api/auth/status');

    authState = {
      ready: true,
      needsSetup: Boolean(data.needsSetup),
      envConfigured: Boolean(data.envConfigured),
      defaultUsername: data.defaultUsername || 'thiagorocha',
      user: data.authenticated ? data.user : null,
    };
  } catch {
    authState = {
      ready: true,
      needsSetup: false,
      envConfigured: false,
      defaultUsername: 'thiagorocha',
      user: null,
    };
  }
  notifyListeners();
  return authState;
}

const bridge: ServerBankBridge = {
  get state() {
    return authState;
  },
  get ready() {
    return authState.ready;
  },
  get user() {
    return authState.user;
  },
  refreshStatus,
  async setupUser(username: string, password: string, displayName?: string) {
    const data = await apiRequest<{ token: string; user: NonNullable<AuthState['user']> }>('/api/auth/setup', {
      method: 'POST',
      body: JSON.stringify({ username, password, displayName }),
    });
    bearerToken = data.token;
    authState = {
      ...authState,
      ready: true,
      needsSetup: false,
      user: data.user,
    };
    notifyListeners();
  },
  async login(username: string, password: string) {
    const data = await apiRequest<{ token: string; user: NonNullable<AuthState['user']> }>('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ username, password }),
    });
    bearerToken = data.token;
    authState = {
      ...authState,
      ready: true,
      needsSetup: false,
      user: data.user,
    };
    notifyListeners();
  },
  logout() {
    bearerToken = null;
    authState = {
      ...authState,
      ready: true,
      user: null,
    };
    notifyListeners();
  },
  async changePassword(currentPassword: string, newPassword: string) {
    await apiRequest<{ ok: boolean }>('/api/auth/password', {
      method: 'POST',
      body: JSON.stringify({ currentPassword, newPassword }),
    });
  },
  async listExams() {
    const data = await apiRequest<{ items: ExamTemplateRecord[] }>('/api/exams');
    return Array.isArray(data.items) ? data.items : [];
  },
  async createExam(input: ExamTemplateInput) {
    const data = await apiRequest<{ id: string }>('/api/exams', {
      method: 'POST',
      body: JSON.stringify(input),
    });
    return data.id;
  },
  async updateExam(examId: string, input: ExamTemplateInput) {
    await apiRequest<{ item: ExamTemplateRecord }>(`/api/exams/${encodeURIComponent(examId)}`, {
      method: 'PUT',
      body: JSON.stringify(input),
    });
  },
  async removeExam(examId: string) {
    await apiRequest<{ ok: boolean }>(`/api/exams/${encodeURIComponent(examId)}`, {
      method: 'DELETE',
    });
  },
  async listReports(examCode?: string) {
    const qs = examCode && examCode !== 'ALL' ? `?examCode=${encodeURIComponent(examCode)}` : '';
    const data = await apiRequest<{ items: ExamReportRecord[] }>(`/api/reports${qs}`);
    return Array.isArray(data.items) ? data.items : [];
  },
  async saveReportsBatch(items: ExamReportInput[]) {
    const data = await apiRequest<{ savedCount: number }>('/api/reports/batch', {
      method: 'POST',
      body: JSON.stringify({ items }),
    });
    return Number(data.savedCount || 0);
  },
  async updateReport(reportId: string, item: ExamReportInput) {
    await apiRequest<{ item: ExamReportRecord }>(`/api/reports/${encodeURIComponent(reportId)}`, {
      method: 'PUT',
      body: JSON.stringify(item),
    });
  },
  async removeReport(reportId: string) {
    await apiRequest<{ ok: boolean }>(`/api/reports/${encodeURIComponent(reportId)}`, {
      method: 'DELETE',
    });
  },
  async clearReports(examCode?: string) {
    const qs = examCode && examCode !== 'ALL' ? `?examCode=${encodeURIComponent(examCode)}` : '';
    await apiRequest<{ ok: boolean }>(`/api/reports${qs}`, {
      method: 'DELETE',
    });
  },
  onAuthChange(cb) {
    listeners.add(cb);
    if (authState.ready) {
      cb({
        ...authState,
        user: authState.user ? { ...authState.user } : null,
      });
    }
    return () => {
      listeners.delete(cb);
    };
  },
};

if (typeof window !== 'undefined') {
  window.serverBank = bridge;
  refreshStatus().finally(() => {
    window.dispatchEvent(new CustomEvent('serverBankReady'));
  });
}
