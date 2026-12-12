import {
  loadLiteRt,
  loadAndCompile,
  Tensor,
  type CompiledModel,
  type DType,
  type TypedArray,
} from '@litertjs/core';

export type TflitePolarity = 'mnist_invert' | 'white_bg_0_1' | 'signed_norm';
export type TfliteLabelPreset = 'auto' | 'alpha_26' | 'alnum_09az_36' | 'alnum_az09_36' | 'digits_10' | 'custom';
export type TfliteLoadStatus = 'idle' | 'loading' | 'ready' | 'not_found' | 'error';

export interface TfliteModelMeta {
  sourceLabel: string;
  inputShape: number[];
  outputShape: number[];
  inputDtype: DType;
  height: number;
  width: number;
  channels: number;
  layout: 'NHWC' | 'NCHW' | 'HW' | 'FLAT';
  numClasses: number;
  byteSize: number;
}

export interface TfliteEngineState {
  status: TfliteLoadStatus;
  message: string;
  meta: TfliteModelMeta | null;
  polarity: TflitePolarity;
  labelPreset: TfliteLabelPreset;
  customLabels: string;
}

export interface TflitePrediction {
  ch: string;
  confidence: number;
  rawLabel: string;
}

export interface TfliteEngineBridge {
  readonly state: TfliteEngineState;
  isReady: () => boolean;
  loadFromUrl: (url?: string) => Promise<boolean>;
  loadFromFile: (file: File) => Promise<boolean>;
  unload: () => void;
  setConfig: (cfg: Partial<{ polarity: TflitePolarity; labelPreset: TfliteLabelPreset; customLabels: string }>) => void;
  classifyGlyph: (
    grayInk: Uint8Array,
    bin: Uint8Array,
    iw: number,
    ih: number,
    minX: number,
    maxX: number,
    minY: number,
    maxY: number,
    ocrMode: 'ALL' | 'ALPHA' | 'DIGIT',
  ) => Promise<TflitePrediction | null>;
  onChange: (cb: (state: TfliteEngineState) => void) => () => void;
}

declare global {
  interface Window {
    tfliteEngine?: TfliteEngineBridge;
  }
}

const DEFAULT_MODEL_URL = '/modelo.tflite';
const LABEL_PRESETS: Record<string, string> = {
  digits_10: '0123456789',
  alpha_26: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
  alpha_27: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ ',
  alnum_09az_36: '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ',
  alnum_az09_36: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789',
  alnum_37: '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ ',
  emnist_47: '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZABDEFGHNQRT',
  emnist_62: '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZABCDEFGHIJKLMNOPQRSTUVWXYZ',
};

let liteRtInitPromise: Promise<void> | null = null;
let compiledModel: CompiledModel | null = null;
let currentMeta: TfliteModelMeta | null = null;

let engineState: TfliteEngineState = {
  status: 'idle',
  message: 'Aguardando verificação de /modelo.tflite...',
  meta: null,
  polarity: 'mnist_invert',
  labelPreset: 'auto',
  customLabels: '',
};

const listeners = new Set<(state: TfliteEngineState) => void>();

function notify() {
  const snapshot: TfliteEngineState = {
    ...engineState,
    meta: engineState.meta ? { ...engineState.meta } : null,
  };
  listeners.forEach((cb) => cb(snapshot));
  if (typeof window !== 'undefined') {
    window.dispatchEvent(new CustomEvent('tfliteEngineStateChange', { detail: snapshot }));
  }
}

async function ensureLiteRtReady(): Promise<void> {
  if (!liteRtInitPromise) {
    liteRtInitPromise = (async () => {
      try {
        await loadLiteRt('/litert-wasm/');
      } catch {
        // Fallback if static /litert-wasm/ is not served in a standalone static preview
        await loadLiteRt('https://cdn.jsdelivr.net/npm/@litertjs/core@2.6.0/wasm/');
      }
    })().catch((err) => {
      liteRtInitPromise = null;
      throw err;
    });
  }
  await liteRtInitPromise;
}

function isValidTfliteBytes(bytes: Uint8Array): boolean {
  if (bytes.length < 32) return false;
  // Reject HTML SPA fallback pages accidentally returned with HTTP 200
  const headText = new TextDecoder().decode(bytes.slice(0, 24)).trim().toLowerCase();
  if (headText.startsWith('<!doctype') || headText.startsWith('<html')) {
    return false;
  }
  // TFLite FlatBuffer magic identifier at bytes 4..7 is normally 'TFL3'
  const magic = String.fromCharCode(bytes[4], bytes[5], bytes[6], bytes[7]);
  return magic === 'TFL3' || bytes.length >= 64;
}

function parseModelMeta(model: CompiledModel, sourceLabel: string, byteSize: number): TfliteModelMeta {
  const inDetails = model.getInputDetails();
  const outDetails = model.getOutputDetails();
  if (!inDetails.length || !outDetails.length) {
    throw new Error('O modelo .tflite não possui tensores de entrada ou saída válidos.');
  }

  const input = inDetails[0];
  const output = outDetails[0];
  const inputShape = Array.from(input.shape).map((n) => (n > 0 ? n : 1));
  const outputShape = Array.from(output.shape).map((n) => (n > 0 ? n : 1));

  let height = 28;
  let width = 28;
  let channels = 1;
  let layout: TfliteModelMeta['layout'] = 'NHWC';

  if (inputShape.length === 4) {
    // Detect NCHW ([1, 1|3, H, W]) vs NHWC ([1, H, W, 1|3])
    if ((inputShape[1] === 1 || inputShape[1] === 3) && inputShape[2] >= 8 && inputShape[3] >= 8) {
      layout = 'NCHW';
      channels = inputShape[1];
      height = inputShape[2];
      width = inputShape[3];
    } else {
      layout = 'NHWC';
      height = inputShape[1];
      width = inputShape[2];
      channels = inputShape[3];
    }
  } else if (inputShape.length === 3) {
    layout = 'HW';
    height = inputShape[1];
    width = inputShape[2];
    channels = 1;
  } else if (inputShape.length === 2) {
    layout = 'FLAT';
    const side = Math.round(Math.sqrt(inputShape[1]));
    height = side > 0 ? side : 28;
    width = side > 0 ? side : 28;
    channels = 1;
  }

  const numClasses = outputShape[outputShape.length - 1] || 0;

  return {
    sourceLabel,
    inputShape,
    outputShape,
    inputDtype: input.dtype,
    height,
    width,
    channels,
    layout,
    numClasses,
    byteSize,
  };
}

function resolveLabelsForModel(numClasses: number): string {
  const preset = engineState.labelPreset;
  if (preset === 'custom') {
    return engineState.customLabels.toUpperCase();
  }
  if (preset !== 'auto' && LABEL_PRESETS[preset]) {
    return LABEL_PRESETS[preset];
  }
  if (numClasses === 10) return LABEL_PRESETS.digits_10;
  if (numClasses === 26) return LABEL_PRESETS.alpha_26;
  if (numClasses === 27) return LABEL_PRESETS.alpha_27;
  if (numClasses === 36) return LABEL_PRESETS.alnum_09az_36;
  if (numClasses === 37) return LABEL_PRESETS.alnum_37;
  if (numClasses === 47) return LABEL_PRESETS.emnist_47;
  if (numClasses === 62) return LABEL_PRESETS.emnist_62;
  return LABEL_PRESETS.alnum_09az_36;
}

async function compileModelBytes(bytes: Uint8Array, sourceLabel: string): Promise<boolean> {
  if (!isValidTfliteBytes(bytes)) {
    throw new Error(`O arquivo em ${sourceLabel} não é um binário .tflite válido.`);
  }
  await ensureLiteRtReady();
  const nextModel = await loadAndCompile(bytes, { accelerator: 'wasm' });
  const nextMeta = parseModelMeta(nextModel, sourceLabel, bytes.byteLength);

  if (compiledModel && !compiledModel.deleted) {
    compiledModel.delete();
  }
  compiledModel = nextModel;
  currentMeta = nextMeta;

  const kb = Math.max(1, Math.round(bytes.byteLength / 1024));
  engineState = {
    ...engineState,
    status: 'ready',
    meta: nextMeta,
    message: `Modelo carregado (${sourceLabel} · ${kb} KB · entrada [${nextMeta.inputShape.join('×')}] · ${nextMeta.numClasses} classes).`,
  };
  notify();
  return true;
}

function buildInputTensor(
  grayInk: Uint8Array,
  bin: Uint8Array,
  iw: number,
  ih: number,
  minX: number,
  maxX: number,
  minY: number,
  maxY: number,
  meta: TfliteModelMeta,
): Tensor {
  const th = meta.height;
  const tw = meta.width;
  const chCount = meta.channels;
  const gw = Math.max(1, maxX - minX + 1);
  const gh = Math.max(1, maxY - minY + 1);

  const margin = Math.max(2, Math.round(Math.min(tw, th) * 0.14));
  const innerW = Math.max(4, tw - margin * 2);
  const innerH = Math.max(4, th - margin * 2);
  const scale = Math.min(innerW / gw, innerH / gh);
  const dw = Math.max(1, Math.round(gw * scale));
  const dh = Math.max(1, Math.round(gh * scale));
  const offX = Math.floor((tw - dw) / 2);
  const offY = Math.floor((th - dh) / 2);

  // Render cropped glyph onto white-background canvas and scale smoothly to (tw, th)
  const srcCanvas = document.createElement('canvas');
  srcCanvas.width = gw;
  srcCanvas.height = gh;
  const sCtx = srcCanvas.getContext('2d');
  if (sCtx) {
    const img = sCtx.createImageData(gw, gh);
    for (let y = 0; y < gh; y++) {
      for (let x = 0; x < gw; x++) {
        const sIdx = (minY + y) * iw + (minX + x);
        const v = bin[sIdx] ? grayInk[sIdx] : 255;
        const p = (y * gw + x) * 4;
        img.data[p] = v;
        img.data[p + 1] = v;
        img.data[p + 2] = v;
        img.data[p + 3] = 255;
      }
    }
    sCtx.putImageData(img, 0, 0);
  }

  const dstCanvas = document.createElement('canvas');
  dstCanvas.width = tw;
  dstCanvas.height = th;
  const dCtx = dstCanvas.getContext('2d');
  let sampled: Uint8ClampedArray;
  if (dCtx) {
    dCtx.fillStyle = '#FFFFFF';
    dCtx.fillRect(0, 0, tw, th);
    dCtx.imageSmoothingEnabled = true;
    dCtx.drawImage(srcCanvas, offX, offY, dw, dh);
    sampled = dCtx.getImageData(0, 0, tw, th).data;
  } else {
    sampled = new Uint8ClampedArray(tw * th * 4).fill(255);
  }

  const pixelCount = tw * th;
  const totalLen = pixelCount * chCount;
  const polarity = engineState.polarity;

  const mapPixel = (whiteBgGray: number): number => {
    const ink01 = (255 - whiteBgGray) / 255;
    if (polarity === 'mnist_invert') {
      return ink01; // 0 = paper, 1 = ink
    }
    if (polarity === 'signed_norm') {
      return whiteBgGray / 127.5 - 1.0; // -1 = ink, +1 = paper
    }
    return whiteBgGray / 255; // 0 = ink, 1 = paper
  };

  let typed: TypedArray;
  if (meta.inputDtype === 'uint8') {
    const arr = new Uint8Array(totalLen);
    for (let y = 0; y < th; y++) {
      for (let x = 0; x < tw; x++) {
        const pxIdx = y * tw + x;
        const g = sampled[pxIdx * 4];
        const val = polarity === 'mnist_invert' ? 255 - g : g;
        if (meta.layout === 'NCHW') {
          for (let c = 0; c < chCount; c++) arr[c * pixelCount + pxIdx] = val;
        } else {
          for (let c = 0; c < chCount; c++) arr[pxIdx * chCount + c] = val;
        }
      }
    }
    typed = arr;
  } else if (meta.inputDtype === 'int8') {
    const arr = new Int8Array(totalLen);
    for (let y = 0; y < th; y++) {
      for (let x = 0; x < tw; x++) {
        const pxIdx = y * tw + x;
        const g = sampled[pxIdx * 4];
        const u = polarity === 'mnist_invert' ? 255 - g : g;
        const val = u - 128;
        if (meta.layout === 'NCHW') {
          for (let c = 0; c < chCount; c++) arr[c * pixelCount + pxIdx] = val;
        } else {
          for (let c = 0; c < chCount; c++) arr[pxIdx * chCount + c] = val;
        }
      }
    }
    typed = arr;
  } else {
    const arr = new Float32Array(totalLen);
    for (let y = 0; y < th; y++) {
      for (let x = 0; x < tw; x++) {
        const pxIdx = y * tw + x;
        const g = sampled[pxIdx * 4];
        const val = mapPixel(g);
        if (meta.layout === 'NCHW') {
          for (let c = 0; c < chCount; c++) arr[c * pixelCount + pxIdx] = val;
        } else {
          for (let c = 0; c < chCount; c++) arr[pxIdx * chCount + c] = val;
        }
      }
    }
    typed = arr;
  }

  return new Tensor(typed, meta.inputShape);
}

function toProbabilities(raw: TypedArray): Float32Array {
  const n = raw.length;
  const probs = new Float32Array(n);
  let sum = 0;
  let allNonNeg = true;
  let maxVal = -Infinity;
  for (let i = 0; i < n; i++) {
    const v = Number(raw[i]);
    if (v < 0) allNonNeg = false;
    if (v > maxVal) maxVal = v;
    sum += v;
  }
  if (allNonNeg && sum > 0.98 && sum < 1.02) {
    for (let i = 0; i < n; i++) probs[i] = Number(raw[i]);
    return probs;
  }
  let expSum = 0;
  for (let i = 0; i < n; i++) {
    const e = Math.exp(Number(raw[i]) - maxVal);
    probs[i] = e;
    expSum += e;
  }
  const denom = expSum > 0 ? expSum : 1;
  for (let i = 0; i < n; i++) probs[i] /= denom;
  return probs;
}

const bridge: TfliteEngineBridge = {
  get state() {
    return engineState;
  },
  isReady() {
    return Boolean(compiledModel && !compiledModel.deleted && engineState.status === 'ready');
  },
  async loadFromUrl(url = DEFAULT_MODEL_URL) {
    engineState = {
      ...engineState,
      status: 'loading',
      message: `Verificando modelo em ${url}...`,
    };
    notify();

    try {
      const res = await fetch(url, { cache: 'no-store' });
      const contentType = (res.headers.get('content-type') || '').toLowerCase();
      if (!res.ok || contentType.includes('text/html')) {
        engineState = {
          ...engineState,
          status: 'not_found',
          meta: null,
          message: `Nenhum arquivo encontrado em ${url}. Adicione public/modelo.tflite ou carregue um arquivo local.`,
        };
        notify();
        return false;
      }
      const buf = await res.arrayBuffer();
      return await compileModelBytes(new Uint8Array(buf), url);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Erro desconhecido ao carregar o modelo .tflite.';
      engineState = {
        ...engineState,
        status: 'error',
        meta: null,
        message: msg,
      };
      notify();
      return false;
    }
  },
  async loadFromFile(file: File) {
    engineState = {
      ...engineState,
      status: 'loading',
      message: `Carregando ${file.name}...`,
    };
    notify();

    try {
      const buf = await file.arrayBuffer();
      return await compileModelBytes(new Uint8Array(buf), file.name);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Não foi possível compilar o arquivo .tflite selecionado.';
      engineState = {
        ...engineState,
        status: 'error',
        meta: null,
        message: msg,
      };
      notify();
      return false;
    }
  },
  unload() {
    if (compiledModel && !compiledModel.deleted) {
      compiledModel.delete();
    }
    compiledModel = null;
    currentMeta = null;
    engineState = {
      ...engineState,
      status: 'idle',
      meta: null,
      message: 'Modelo .tflite descarregado.',
    };
    notify();
  },
  setConfig(cfg) {
    engineState = {
      ...engineState,
      ...cfg,
    };
    notify();
  },
  async classifyGlyph(grayInk, bin, iw, ih, minX, maxX, minY, maxY, ocrMode) {
    if (!compiledModel || compiledModel.deleted || !currentMeta) return null;
    const labels = resolveLabelsForModel(currentMeta.numClasses);
    let inputTensor: Tensor | null = null;
    let outputs: Tensor[] = [];

    try {
      inputTensor = buildInputTensor(grayInk, bin, iw, ih, minX, maxX, minY, maxY, currentMeta);
      outputs = await compiledModel.run([inputTensor]);
      if (!outputs || outputs.length === 0) return null;

      const hostOut = await outputs[0].moveTo('wasm');
      try {
        const rawArr = hostOut.toTypedArray();
        const probs = toProbabilities(rawArr);

        let bestIdx = -1;
        let bestProb = -1;
        for (let i = 0; i < probs.length; i++) {
          const ch = (labels[i] || '').toUpperCase();
          if (!ch || ch === ' ') continue;
          if (ocrMode === 'ALPHA' && !/^[A-Z]$/.test(ch)) continue;
          if (ocrMode === 'DIGIT' && !/^[0-9]$/.test(ch)) continue;
          if (ocrMode === 'ALL' && !/^[A-Z0-9]$/.test(ch)) continue;
          if (probs[i] > bestProb) {
            bestProb = probs[i];
            bestIdx = i;
          }
        }

        if (bestIdx < 0) return null;
        return {
          ch: labels[bestIdx].toUpperCase(),
          confidence: bestProb,
          rawLabel: labels[bestIdx],
        };
      } finally {
        if (hostOut !== outputs[0] && !hostOut.deleted) {
          hostOut.delete();
        }
      }
    } catch (err) {
      console.warn('Erro na inferência TFLite:', err);
      return null;
    } finally {
      if (inputTensor && !inputTensor.deleted) inputTensor.delete();
      for (const t of outputs) {
        if (t && !t.deleted) t.delete();
      }
    }
  },
  onChange(cb) {
    listeners.add(cb);
    cb({
      ...engineState,
      meta: engineState.meta ? { ...engineState.meta } : null,
    });
    return () => {
      listeners.delete(cb);
    };
  },
};

if (typeof window !== 'undefined') {
  window.tfliteEngine = bridge;
  window.dispatchEvent(new CustomEvent('tfliteEngineReady'));
  // Auto-probe /modelo.tflite once on startup
  void bridge.loadFromUrl(DEFAULT_MODEL_URL);
}
